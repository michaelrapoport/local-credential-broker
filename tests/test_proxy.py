"""Unit and mocked integration tests for SSRF guards and streaming reverse proxy."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import respx

from broker.audit import AuditLogger
from broker.config import BrokerConfig, ListenConfig, ProfileConfig, hash_token
from broker.iam_vender import IAMTokenVender
from broker.primary_auth import PrimaryAuthProvider
from broker.proxy import ProxySSRFError, build_gemini_url, build_vertex_url
from broker.server import create_app


class _FakeCredentials:
    def __init__(self, token: str = "ya29.fake-primary-proxy-token") -> None:
        self.token = token
        self.valid = True

    def refresh(self, _request: object) -> None:
        self.valid = True


def test_ssrf_url_builder_allows_valid_and_blocks_malicious_targets() -> None:
    vertex_url = build_vertex_url(
        "us-central1",
        "v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent",
        "alt=sse",
    )
    assert vertex_url.scheme == "https"
    assert vertex_url.host == "us-central1-aiplatform.googleapis.com"
    assert (
        vertex_url.path
        == "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent"
    )
    assert vertex_url.query == b"alt=sse"

    gemini_url = build_gemini_url("v1beta/models/gemini-2.5-flash:generateContent")
    assert gemini_url.scheme == "https"
    assert gemini_url.host == "generativelanguage.googleapis.com"

    # Malicious regions
    for bad_region in (
        "us-central1.evil.com",
        "127.0.0.1",
        "us-central1@evil.com",
        "../evil",
        "US_CENTRAL1",
    ):
        with pytest.raises(ProxySSRFError):
            build_vertex_url(bad_region, "v1/models/gemini-2.5-flash:generateContent")

    # Path traversal / query smuggling / scheme injection
    for bad_path in (
        "../../secret",
        "v1/%2e%2e/secret",
        "v1/%252e%252e/secret",
        "https://evil.com/steal",
        "v1/models/gemini-2.5-flash?evil=1",
        "v1/models/gemini-2.5-flash#frag",
        "v1/models/@evil.com",
        "v1\\models\\gemini",
        "v1/models\r\nX-Injected: true",
    ):
        with pytest.raises(ProxySSRFError):
            build_vertex_url("us-central1", bad_path)
        with pytest.raises(ProxySSRFError):
            build_gemini_url(bad_path)


@pytest.mark.asyncio
async def test_streaming_sse_proxy_vertex_and_gemini(tmp_path: Path) -> None:
    local_token = "local-proxy-capability-token"
    sa = "proxy-sa@test-project.iam.gserviceaccount.com"
    cfg = BrokerConfig(
        listen=ListenConfig(host="127.0.0.1", port=8787),
        profiles={
            "agent-proxy": ProfileConfig(
                token_sha256=hash_token(local_token),
                mode="proxy",
                target_service_account=sa,
                allowed_vertex_models=["gemini-2.5-flash"],
            )
        },
    )

    creds = _FakeCredentials()
    primary = PrimaryAuthProvider(
        credentials_loader=lambda _s: creds,
        request_factory=lambda: object(),
    )

    iam_url = f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:generateAccessToken"
    vertex_target = (
        "https://us-central1-aiplatform.googleapis.com/v1/projects/my-proj/"
        "locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
    )
    gemini_target = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        "gemini-2.5-flash:generateContent"
    )

    sse_chunks = [
        b'data: {"text":"Hello "}\n\n',
        b'data: {"text":"World"}\n\n',
    ]

    with respx.mock(assert_all_called=True) as mock_router:
        exp = (
            (datetime.now(timezone.utc) + timedelta(seconds=900))
            .isoformat()
            .replace("+00:00", "Z")
        )
        mock_router.post(iam_url).mock(
            return_value=httpx.Response(
                200,
                json={"accessToken": "ya29.fake-upstream-vended", "expireTime": exp},
            )
        )

        async def vertex_handler(request: httpx.Request) -> httpx.Response:
            # Verify local client credentials are stripped and real token injected
            assert request.headers["Authorization"] == "Bearer ya29.fake-upstream-vended"
            assert "x-broker-token" not in request.headers
            assert "x-goog-api-key" not in request.headers

            async def _gen():
                for chunk in sse_chunks:
                    yield chunk

            return httpx.Response(
                200,
                headers={
                    "content-type": "text/event-stream",
                    "set-cookie": "session=secret-should-be-stripped",
                    "x-upstream-id": "vertex-ok",
                },
                stream=_gen(),
            )

        def gemini_handler(request: httpx.Request) -> httpx.Response:
            assert request.headers["Authorization"] == "Bearer ya29.fake-upstream-vended"
            return httpx.Response(200, json={"candidates": [{"text": "ok"}]})

        mock_router.post(vertex_target).mock(side_effect=vertex_handler)
        mock_router.post(gemini_target).mock(side_effect=gemini_handler)

        async with httpx.AsyncClient() as upstream_client:
            vender = IAMTokenVender(primary_auth=primary, http_client=upstream_client)
            audit = AuditLogger(tmp_path / "audit.jsonl")
            app = create_app(
                cfg,
                primary_auth=primary,
                vender=vender,
                http_client=upstream_client,
                audit_logger=audit,
            )

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8787"
            ) as client:
                # 1. Vertex SSE streaming pass-through
                resp = await client.post(
                    "/proxy/vertex/us-central1/v1/projects/my-proj/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
                    headers={
                        "x-broker-token": local_token,
                        "x-goog-api-key": "AIzaFakeClientDummyKey12345",
                    },
                    json={"contents": [{"role": "user", "parts": [{"text": "hi"}]}]},
                )
                assert resp.status_code == 200
                assert resp.headers["x-upstream-id"] == "vertex-ok"
                assert "set-cookie" not in resp.headers
                assert resp.content == b"".join(sse_chunks)

                # 2. Gemini pass-through
                resp_gem = await client.post(
                    "/proxy/gemini/v1beta/models/gemini-2.5-flash:generateContent",
                    headers={"Authorization": f"Bearer {local_token}"},
                    json={"contents": []},
                )
                assert resp_gem.status_code == 200
                assert resp_gem.json() == {"candidates": [{"text": "ok"}]}

                # 3. Disallowed model blocked at policy layer (403)
                resp_bad_model = await client.post(
                    "/proxy/gemini/v1beta/models/gemini-2.5-pro:generateContent",
                    headers={"x-broker-token": local_token},
                    json={"contents": []},
                )
                assert resp_bad_model.status_code == 403

                # 4. Path smuggling blocked (400)
                resp_ssrf = await client.post(
                    "/proxy/vertex/us-central1/v1/%2e%2e/models/gemini-2.5-flash:generateContent",
                    headers={"x-broker-token": local_token},
                    json={},
                )
                assert resp_ssrf.status_code == 400
