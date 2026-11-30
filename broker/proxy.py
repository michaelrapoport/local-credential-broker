"""Streaming httpx reverse proxy with strict Google host allowlist and SSRF guard."""

from __future__ import annotations

import re
from typing import Mapping
from urllib.parse import unquote

import httpx
from fastapi.responses import StreamingResponse

from broker.config import ProfileConfig
from broker.iam_vender import IAMTokenVender, IAMVenderError
from broker.primary_auth import PrimaryAuthError, PrimaryAuthProvider

GEMINI_HOST = "generativelanguage.googleapis.com"
_REGION_RE = re.compile(r"^[a-z0-9-]+$")
_VERTEX_HOST_RE = re.compile(r"^[a-z0-9-]+-aiplatform\.googleapis\.com$")

_STRIP_REQUEST_HEADERS = frozenset(
    {
        "authorization",
        "x-broker-token",
        "x-goog-api-key",
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "cookie",
    }
)

_STRIP_RESPONSE_HEADERS = frozenset(
    {
        "authorization",
        "www-authenticate",
        "set-cookie",
        "set-cookie2",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


class ProxySSRFError(Exception):
    """Raised when a proxy target region, host, or path fails SSRF validation."""


class ProxyUpstreamError(Exception):
    """Raised when forwarding to Google upstream API fails."""


def _validate_and_normalize_path(raw_path: str) -> str:
    """Validate proxy path against traversal, scheme injection, and query smuggling."""
    decoded_once = unquote(raw_path)
    decoded_twice = unquote(decoded_once)

    for candidate in (raw_path, decoded_once, decoded_twice):
        if any(ch in candidate for ch in ("\x00", "\r", "\n", "\\", "?", "#", "@")):
            raise ProxySSRFError("Disallowed control or smuggling character in path")
        if "://" in candidate:
            raise ProxySSRFError("Absolute URL scheme is not allowed in proxy path")

        stripped = candidate.lstrip("/")
        segments = stripped.split("/") if stripped else []
        if any(seg in (".", "..") for seg in segments):
            raise ProxySSRFError("Path traversal segment is not allowed in proxy path")

    normalized_segments = [seg for seg in raw_path.split("/") if seg]
    return "/" + "/".join(normalized_segments)


def _validate_query(raw_query: str) -> bytes:
    if any(ch in raw_query for ch in ("\x00", "\r", "\n")):
        raise ProxySSRFError("Disallowed control character in query string")
    return raw_query.encode("utf-8")


def build_vertex_url(region: str, path: str, query: str = "") -> httpx.URL:
    """Construct an allowlisted Vertex AI regional URL with strict SSRF checks."""
    if not _REGION_RE.fullmatch(region):
        raise ProxySSRFError(f"Invalid Vertex AI region: {region!r}")

    host = f"{region}-aiplatform.googleapis.com"
    if not _VERTEX_HOST_RE.fullmatch(host):
        raise ProxySSRFError(f"Host {host!r} failed Vertex AI allowlist check")

    normalized_path = _validate_and_normalize_path(path)
    query_bytes = _validate_query(query)
    return httpx.URL(scheme="https", host=host, path=normalized_path, query=query_bytes)


def build_gemini_url(path: str, query: str = "") -> httpx.URL:
    """Construct an allowlisted Gemini API URL with strict SSRF checks."""
    normalized_path = _validate_and_normalize_path(path)
    query_bytes = _validate_query(query)
    return httpx.URL(
        scheme="https", host=GEMINI_HOST, path=normalized_path, query=query_bytes
    )


def sanitize_outbound_headers(
    incoming_headers: Mapping[str, str],
    upstream_token: str,
) -> dict[str, str]:
    """Strip local auth/hop-by-hop headers and inject upstream Bearer token."""
    cleaned = {
        k: v
        for k, v in incoming_headers.items()
        if k.lower() not in _STRIP_REQUEST_HEADERS
    }
    cleaned["Authorization"] = f"Bearer {upstream_token}"
    return cleaned


def sanitize_response_headers(
    upstream_headers: Mapping[str, str],
) -> dict[str, str]:
    """Strip hop-by-hop and auth/cookie headers from upstream responses."""
    return {
        k: v
        for k, v in upstream_headers.items()
        if k.lower() not in _STRIP_RESPONSE_HEADERS
    }


class StreamingReverseProxy:
    """Async streaming reverse proxy for Vertex AI and Gemini APIs."""

    def __init__(
        self,
        *,
        primary_auth: PrimaryAuthProvider,
        vender: IAMTokenVender,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._primary_auth = primary_auth
        self._vender = vender
        self._external_client = http_client is not None
        self._http_client = http_client

    async def _get_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=httpx.Timeout(60.0))
        return self._http_client

    async def aclose(self) -> None:
        """Close internally managed httpx client, if any."""
        if not self._external_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    async def _get_upstream_token(
        self,
        profile_name: str,
        profile: ProfileConfig,
    ) -> str:
        if profile.target_service_account:
            try:
                vended = await self._vender.get_access_token(
                    profile_name=profile_name,
                    target_sa=profile.target_service_account,
                    scopes=profile.allowed_scopes,
                    ttl_seconds=profile.max_ttl_seconds,
                )
                return vended.access_token
            except IAMVenderError as exc:
                raise ProxyUpstreamError(
                    "Failed to obtain impersonated upstream token"
                ) from exc

        try:
            return await self._primary_auth.get_token()
        except PrimaryAuthError as exc:
            raise ProxyUpstreamError(
                "Failed to obtain primary upstream token"
            ) from exc

    async def forward(
        self,
        *,
        target_url: httpx.URL,
        method: str,
        incoming_headers: Mapping[str, str],
        body_bytes: bytes,
        profile_name: str,
        profile: ProfileConfig,
    ) -> StreamingResponse:
        """Forward a request to a validated Google API URL and stream the response."""
        upstream_token = await self._get_upstream_token(profile_name, profile)
        outbound_headers = sanitize_outbound_headers(incoming_headers, upstream_token)

        client = await self._get_client()
        request = client.build_request(
            method=method,
            url=target_url,
            headers=outbound_headers,
            content=body_bytes if body_bytes else None,
        )

        try:
            upstream_resp = await client.send(request, stream=True)
        except httpx.HTTPError as exc:
            raise ProxyUpstreamError(
                f"Upstream proxy connection error: {type(exc).__name__}"
            ) from exc

        safe_headers = sanitize_response_headers(upstream_resp.headers)
        media_type = upstream_resp.headers.get("content-type")

        async def _stream_chunks():
            try:
                async for chunk in upstream_resp.aiter_raw():
                    yield chunk
            finally:
                await upstream_resp.aclose()

        return StreamingResponse(
            _stream_chunks(),
            status_code=upstream_resp.status_code,
            headers=safe_headers,
            media_type=media_type,
        )
