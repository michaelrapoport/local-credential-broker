"""FastAPI server strictly bound to loopback for token vending and auth-injecting proxy."""

from __future__ import annotations

import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ValidationError

from broker.audit import AuditLogger, redact_secrets
from broker.config import LOOPBACK_HOSTS, BrokerConfig, save_config
from broker.iam_vender import IAM_CREDENTIALS_HOST, IAMTokenVender, IAMVenderError
from broker.policy import (
    AuthError,
    PolicyError,
    RateLimitError,
    SlidingWindowRateLimiter,
    authenticate_client,
    authorize_proxy_request,
    authorize_token_request,
)
from broker.primary_auth import PrimaryAuthProvider
from broker.proxy import (
    GEMINI_HOST,
    ProxySSRFError,
    ProxyUpstreamError,
    StreamingReverseProxy,
    build_gemini_url,
    build_vertex_url,
)


class TokenVendRequest(BaseModel):
    """Optional scope subset and TTL request payload for POST /v1/tokens."""

    scopes: list[str] | None = None
    ttl_seconds: int | None = None


class TokenVendResponse(BaseModel):
    """Mode A short-lived access token response."""

    access_token: str
    expires_at: str
    token_type: str = "Bearer"


def _extract_client_token(request: Request) -> str | None:
    broker_header = request.headers.get("x-broker-token")
    if broker_header:
        return broker_header.strip()

    auth_header = request.headers.get("authorization")
    if auth_header:
        parts = auth_header.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()

    return None


def _error_response(status_code: int, error: str, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "detail": redact_secrets(detail)},
    )


def create_app(
    config: BrokerConfig,
    *,
    primary_auth: PrimaryAuthProvider | None = None,
    vender: IAMTokenVender | None = None,
    proxy: StreamingReverseProxy | None = None,
    http_client: httpx.AsyncClient | None = None,
    audit_logger: AuditLogger | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    config_path: str | Path | None = None,
) -> FastAPI:
    """Create the FastAPI application with strict loopback validation."""
    if config.listen.host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to create server with non-loopback host: {config.listen.host!r}"
        )

    owns_client = http_client is None
    shared_client = http_client

    resolved_primary_auth = primary_auth or PrimaryAuthProvider(
        scopes=config.primary_auth.scopes
    )
    resolved_vender = vender or IAMTokenVender(
        primary_auth=resolved_primary_auth,
        http_client=shared_client,
    )
    resolved_proxy = proxy or StreamingReverseProxy(
        primary_auth=resolved_primary_auth,
        vender=resolved_vender,
        http_client=shared_client,
    )
    resolved_audit = audit_logger or AuditLogger(config.audit.path)
    resolved_limiter = rate_limiter or SlidingWindowRateLimiter()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if vender is None:
            await resolved_vender.aclose()
        if proxy is None:
            await resolved_proxy.aclose()
        if owns_client and shared_client is not None:
            await shared_client.aclose()

    app = FastAPI(
        title="local-credential-broker",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    app.state.config = config
    app.state.vender = resolved_vender
    app.state.audit = resolved_audit
    app.state.limiter = resolved_limiter

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/tokens", response_model=TokenVendResponse)
    async def vend_token(request: Request) -> JSONResponse | TokenVendResponse:
        started = time.monotonic()
        profile_name: str | None = None
        target_host = IAM_CREDENTIALS_HOST

        try:
            raw_token = _extract_client_token(request)
            profile_name, profile = authenticate_client(raw_token, config)
            resolved_limiter.check_and_consume(profile_name, profile.rate_limit_rpm)

            raw_body = await request.body()
            if raw_body.strip():
                try:
                    payload_obj: Any = json.loads(raw_body)
                    vend_req = TokenVendRequest.model_validate(payload_obj)
                except (ValueError, ValidationError) as exc:
                    raise ValueError("Invalid token request JSON body") from exc
            else:
                vend_req = TokenVendRequest()

            scopes, ttl = authorize_token_request(
                profile,
                requested_scopes=vend_req.scopes,
                requested_ttl=vend_req.ttl_seconds,
            )

            assert profile.target_service_account is not None
            vended = await resolved_vender.get_access_token(
                profile_name=profile_name,
                target_sa=profile.target_service_account,
                scopes=scopes,
                ttl_seconds=ttl,
            )
            elapsed_ms = (time.monotonic() - started) * 1000.0
            resolved_audit.log(
                profile=profile_name,
                action="vend_token",
                status=200,
                target_host=target_host,
                latency_ms=elapsed_ms,
            )
            return TokenVendResponse(
                access_token=vended.access_token,
                expires_at=vended.expires_at.isoformat(),
            )
        except AuthError as exc:
            resolved_audit.log(
                profile=profile_name,
                action="vend_token",
                status=401,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(401, "unauthorized", str(exc))
        except PolicyError as exc:
            resolved_audit.log(
                profile=profile_name,
                action="vend_token",
                status=403,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(403, "forbidden", str(exc))
        except RateLimitError as exc:
            resolved_audit.log(
                profile=profile_name,
                action="vend_token",
                status=429,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(429, "rate_limited", str(exc))
        except ValueError as exc:
            resolved_audit.log(
                profile=profile_name,
                action="vend_token",
                status=400,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(400, "bad_request", str(exc))
        except IAMVenderError as exc:
            resolved_audit.log(
                profile=profile_name,
                action="vend_token",
                status=502,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(502, "bad_gateway", str(exc))

    @app.post("/v1/admin/kill/{profile_name}")
    async def kill_profile(profile_name: str) -> JSONResponse:
        started = time.monotonic()
        profile = config.profiles.get(profile_name)
        if profile is None:
            return _error_response(
                404, "not_found", f"Profile '{profile_name}' does not exist"
            )

        profile.enabled = False
        evicted = resolved_vender.invalidate_profile(profile_name)
        if config_path is not None:
            save_config(config, config_path)

        resolved_audit.log(
            profile=profile_name,
            action="kill_profile",
            status=200,
            target_host=config.listen.host,
            latency_ms=(time.monotonic() - started) * 1000.0,
        )
        return JSONResponse(
            status_code=200,
            content={
                "status": "revoked",
                "profile": profile_name,
                "evicted_tokens": evicted,
            },
        )

    async def _handle_proxy(
        *,
        request: Request,
        action: str,
        default_host: str,
        region: str | None,
        path: str,
    ) -> StreamingResponse | JSONResponse:
        started = time.monotonic()
        profile_name: str | None = None
        target_host = default_host

        try:
            raw_token = _extract_client_token(request)
            profile_name, profile = authenticate_client(raw_token, config)
            resolved_limiter.check_and_consume(profile_name, profile.rate_limit_rpm)

            if region is not None:
                target_url = build_vertex_url(region, path, request.url.query)
            else:
                target_url = build_gemini_url(path, request.url.query)
            target_host = target_url.host

            body_bytes = await request.body()
            authorize_proxy_request(profile, target_url.path, body_bytes)

            response = await resolved_proxy.forward(
                target_url=target_url,
                method=request.method,
                incoming_headers=request.headers,
                body_bytes=body_bytes,
                profile_name=profile_name,
                profile=profile,
            )
            resolved_audit.log(
                profile=profile_name,
                action=action,
                status=response.status_code,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
            )
            return response
        except AuthError as exc:
            resolved_audit.log(
                profile=profile_name,
                action=action,
                status=401,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(401, "unauthorized", str(exc))
        except PolicyError as exc:
            resolved_audit.log(
                profile=profile_name,
                action=action,
                status=403,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(403, "forbidden", str(exc))
        except RateLimitError as exc:
            resolved_audit.log(
                profile=profile_name,
                action=action,
                status=429,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(429, "rate_limited", str(exc))
        except ProxySSRFError as exc:
            resolved_audit.log(
                profile=profile_name,
                action=action,
                status=400,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(400, "invalid_proxy_target", str(exc))
        except ProxyUpstreamError as exc:
            resolved_audit.log(
                profile=profile_name,
                action=action,
                status=502,
                target_host=target_host,
                latency_ms=(time.monotonic() - started) * 1000.0,
                detail=str(exc),
            )
            return _error_response(502, "bad_gateway", str(exc))

    @app.api_route(
        "/proxy/vertex/{region}/{path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        response_model=None,
    )
    async def proxy_vertex(
        request: Request, region: str, path: str
    ) -> StreamingResponse | JSONResponse:
        return await _handle_proxy(
            request=request,
            action="proxy_vertex",
            default_host=f"{region}-aiplatform.googleapis.com",
            region=region,
            path=path,
        )

    @app.api_route(
        "/proxy/gemini/{path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        response_model=None,
    )
    async def proxy_gemini(
        request: Request, path: str
    ) -> StreamingResponse | JSONResponse:
        return await _handle_proxy(
            request=request,
            action="proxy_gemini",
            default_host=GEMINI_HOST,
            region=None,
            path=path,
        )

    return app
