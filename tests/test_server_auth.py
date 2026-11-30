"""Integration tests for FastAPI server auth, kill switch, audit redaction, and CLI."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from broker.audit import AuditLogger, redact_secrets
from broker.config import BrokerConfig, ListenConfig, ProfileConfig, hash_token, load_config
from broker.iam_vender import IAMTokenVender
from broker.main import app as cli_app
from broker.policy import SlidingWindowRateLimiter
from broker.primary_auth import PrimaryAuthProvider
from broker.server import create_app


class _FakeCredentials:
    def __init__(self) -> None:
        self.token = "ya29.fake-primary-server-token"
        self.valid = True

    def refresh(self, _request: object) -> None:
        self.valid = True


def test_audit_redaction_strips_all_secret_formats(tmp_path: Path) -> None:
    sample = (
        "Failed auth Bearer ya29.fake-secret-bearer-token "
        "key=AIzaFakeKeyForTestingPurposesOnly999 "
        "refresh=1//0gFakeRefreshTokenForTestOnly"
    )
    redacted = redact_secrets(sample)
    assert "ya29.fake-secret-bearer-token" not in redacted
    assert "AIzaFakeKeyForTestingPurposesOnly999" not in redacted
    assert "1//0gFakeRefreshTokenForTestOnly" not in redacted
    assert "Bearer [REDACTED]" in redacted
    assert "[REDACTED_API_KEY]" in redacted
    assert "[REDACTED_REFRESH_TOKEN]" in redacted

    audit_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(audit_file)
    logger.log(
        profile="sandbox",
        action="vend_token",
        status=502,
        target_host="iamcredentials.googleapis.com",
        latency_ms=12.345,
        detail="Rejected token ya29.fake-token-abc and AIzaFakeTestKeyXYZ123",
    )

    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["profile"] == "sandbox"
    assert "ya29.fake-token-abc" not in parsed["detail"]
    assert "AIzaFakeTestKeyXYZ123" not in parsed["detail"]


def test_create_app_refuses_non_loopback() -> None:
    cfg = BrokerConfig.model_construct(
        listen=ListenConfig.model_construct(host="0.0.0.0", port=8787),
        profiles={},
    )
    with pytest.raises(ValueError, match="non-loopback"):
        create_app(cfg)


@pytest.mark.asyncio
async def test_server_endpoints_auth_vend_kill_ratelimit_and_audit(tmp_path: Path) -> None:
    token_ok = "client-token-valid-123"
    token_proxy_only = "client-token-proxy-only-456"
    sa = "vender-sa@test-project.iam.gserviceaccount.com"
    audit_path = tmp_path / "audit.jsonl"

    cfg = BrokerConfig(
        listen=ListenConfig(host="127.0.0.1", port=8787),
        profiles={
            "sandbox": ProfileConfig(
                token_sha256=hash_token(token_ok),
                mode="both",
                target_service_account=sa,
                allowed_scopes=["https://www.googleapis.com/auth/cloud-platform"],
                max_ttl_seconds=600,
                rate_limit_rpm=2,
            ),
            "proxy-only": ProfileConfig(
                token_sha256=hash_token(token_proxy_only),
                mode="proxy",
                target_service_account=sa,
            ),
        },
    )

    primary = PrimaryAuthProvider(
        credentials_loader=lambda _s: _FakeCredentials(),
        request_factory=lambda: object(),
    )
    iam_url = f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:generateAccessToken"

    with respx.mock() as mock_router:
        exp = (
            (datetime.now(timezone.utc) + timedelta(seconds=600))
            .isoformat()
            .replace("+00:00", "Z")
        )

        def iam_responder(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            # Verify TTL was clamped from 3600 -> 600
            assert body["lifetime"] == "600s"
            return httpx.Response(
                200,
                json={"accessToken": "ya29.fake-vended-server", "expireTime": exp},
            )

        mock_router.post(iam_url).mock(side_effect=iam_responder)

        async with httpx.AsyncClient() as upstream_client:
            vender = IAMTokenVender(primary_auth=primary, http_client=upstream_client)
            audit = AuditLogger(audit_path)
            limiter = SlidingWindowRateLimiter()
            app = create_app(
                cfg,
                primary_auth=primary,
                vender=vender,
                http_client=upstream_client,
                audit_logger=audit,
                rate_limiter=limiter,
            )

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8787"
            ) as client:
                # 1. /healthz unauthenticated & minimal
                health = await client.get("/healthz")
                assert health.status_code == 200
                assert health.json() == {"status": "ok"}

                # 2. Missing / invalid auth -> 401
                unauth = await client.post("/v1/tokens")
                assert unauth.status_code == 401

                bad_auth = await client.post(
                    "/v1/tokens",
                    headers={"Authorization": "Bearer wrong-token"},
                )
                assert bad_auth.status_code == 401

                # 3. Proxy-only profile cannot vend -> 403
                forbidden_mode = await client.post(
                    "/v1/tokens",
                    headers={"Authorization": f"Bearer {token_proxy_only}"},
                )
                assert forbidden_mode.status_code == 403

                # 4. Scope escalation -> 403 (consumes 1 RPM slot)
                escalation = await client.post(
                    "/v1/tokens",
                    headers={"Authorization": f"Bearer {token_ok}"},
                    json={"scopes": ["https://www.googleapis.com/auth/admin.directory.user"]},
                )
                assert escalation.status_code == 403

                # 5. Valid vend with TTL clamping (3600 -> 600) -> 200 (consumes 2nd RPM slot)
                vend_ok = await client.post(
                    "/v1/tokens",
                    headers={"Authorization": f"Bearer {token_ok}"},
                    json={"ttl_seconds": 3600},
                )
                assert vend_ok.status_code == 200
                vend_body = vend_ok.json()
                assert vend_body["access_token"] == "ya29.fake-vended-server"
                assert vend_body["token_type"] == "Bearer"
                assert "refresh_token" not in vend_body

                # 6. Rate limit exceeded on 3rd call -> 429
                rate_limited = await client.post(
                    "/v1/tokens",
                    headers={"Authorization": f"Bearer {token_ok}"},
                )
                assert rate_limited.status_code == 429

                # 7. Kill switch disables profile and evicts cache
                kill_resp = await client.post("/v1/admin/kill/sandbox")
                assert kill_resp.status_code == 200
                assert kill_resp.json()["evicted_tokens"] == 1

                kill_missing = await client.post("/v1/admin/kill/does-not-exist")
                assert kill_missing.status_code == 404

                # Subsequent request with killed profile returns 403 even after limiter reset
                limiter.reset("sandbox")
                after_kill = await client.post(
                    "/v1/tokens",
                    headers={"Authorization": f"Bearer {token_ok}"},
                )
                assert after_kill.status_code == 403

    # Verify audit log recorded events and never leaked client or upstream secrets
    audit_text = audit_path.read_text(encoding="utf-8")
    assert token_ok not in audit_text
    assert "ya29.fake-vended-server" not in audit_text
    assert "ya29.fake-primary-server-token" not in audit_text
    records = [json.loads(line) for line in audit_text.strip().splitlines()]
    actions = [r["action"] for r in records]
    assert "vend_token" in actions
    assert "kill_profile" in actions


def test_cli_init_add_status_and_revoke(tmp_path: Path) -> None:
    runner = CliRunner()
    cfg_path = tmp_path / "broker.yaml"

    # Non-loopback host rejected at init-config
    bad_init = runner.invoke(
        cli_app,
        ["init-config", "--config", str(cfg_path), "--host", "0.0.0.0"],
    )
    assert bad_init.exit_code == 1
    assert not cfg_path.exists()

    # Valid init-config
    ok_init = runner.invoke(
        cli_app,
        ["init-config", "--config", str(cfg_path), "--host", "127.0.0.1", "--port", "8787"],
    )
    assert ok_init.exit_code == 0
    assert cfg_path.exists()

    # add-profile prints raw token once and stores only SHA-256 digest
    add_res = runner.invoke(
        cli_app,
        [
            "add-profile",
            "dev-agent",
            "--config",
            str(cfg_path),
            "--sa",
            "dev@proj.iam.gserviceaccount.com",
            "--max-ttl",
            "600",
            "--rpm",
            "20",
            "--model",
            "gemini-2.5-flash",
        ],
    )
    assert add_res.exit_code == 0
    raw_yaml = cfg_path.read_text(encoding="utf-8")
    loaded = load_config(cfg_path)
    assert "dev-agent" in loaded.profiles
    assert loaded.profiles["dev-agent"].enabled is True
    assert loaded.profiles["dev-agent"].allowed_vertex_models == ["gemini-2.5-flash"]

    # Raw token is printed in CLI output, NOT stored in broker.yaml
    output_lines = [line.strip() for line in add_res.stdout.splitlines() if line.strip()]
    printed_token = output_lines[-1]
    assert printed_token not in raw_yaml
    assert hash_token(printed_token) == loaded.profiles["dev-agent"].token_sha256

    # status command displays profile without leaking token hash
    status_res = runner.invoke(cli_app, ["status", "--config", str(cfg_path)])
    assert status_res.exit_code == 0
    assert "dev-agent" in status_res.stdout
    assert loaded.profiles["dev-agent"].token_sha256 not in status_res.stdout

    # revoke-profile disables profile in config
    revoke_res = runner.invoke(
        cli_app,
        ["revoke-profile", "dev-agent", "--config", str(cfg_path), "--no-notify"],
    )
    assert revoke_res.exit_code == 0
    assert load_config(cfg_path).profiles["dev-agent"].enabled is False
