"""Unit tests for config validation, client auth, policy checks, and rate limiting."""

from __future__ import annotations

import hmac
from pathlib import Path

import pytest
from pydantic import ValidationError

from broker.config import (
    BrokerConfig,
    ListenConfig,
    ProfileConfig,
    hash_token,
    load_config,
    save_config,
)
from broker.policy import (
    AuthError,
    PolicyError,
    RateLimitError,
    SlidingWindowRateLimiter,
    authenticate_client,
    authorize_proxy_request,
    authorize_token_request,
)


def _make_config(
    *,
    raw_token: str = "test-local-token-abc123",
    enabled: bool = True,
    mode: str = "both",
    max_ttl_seconds: int = 900,
    rate_limit_rpm: int = 30,
    allowed_scopes: list[str] | None = None,
    allowed_vertex_models: list[str] | None = None,
    max_request_bytes: int | None = None,
    target_service_account: str | None = "sa@proj.iam.gserviceaccount.com",
) -> BrokerConfig:
    return BrokerConfig(
        listen=ListenConfig(host="127.0.0.1", port=8787),
        profiles={
            "sandbox": ProfileConfig(
                token_sha256=hash_token(raw_token),
                enabled=enabled,
                mode=mode,  # type: ignore[arg-type]
                target_service_account=target_service_account,
                allowed_scopes=allowed_scopes
                or ["https://www.googleapis.com/auth/cloud-platform"],
                max_ttl_seconds=max_ttl_seconds,
                rate_limit_rpm=rate_limit_rpm,
                allowed_vertex_models=allowed_vertex_models or [],
                max_request_bytes=max_request_bytes,
            )
        },
    )


def test_listen_config_rejects_non_loopback() -> None:
    assert ListenConfig(host="127.0.0.1").host == "127.0.0.1"
    assert ListenConfig(host="::1").host == "::1"

    for bad_host in ("0.0.0.0", "192.168.1.5", "localhost", "10.0.0.1"):
        with pytest.raises(ValidationError):
            ListenConfig(host=bad_host)


def test_profile_config_ttl_and_digest_validation() -> None:
    digest = hash_token("my-secret-local-token")
    prof = ProfileConfig(token_sha256=digest, max_ttl_seconds=600)
    assert prof.max_ttl_seconds == 600

    with pytest.raises(ValidationError):
        ProfileConfig(token_sha256=digest, max_ttl_seconds=30)

    with pytest.raises(ValidationError):
        ProfileConfig(token_sha256=digest, max_ttl_seconds=3601)

    with pytest.raises(ValidationError):
        ProfileConfig(token_sha256="not-a-sha256")


def test_config_save_and_load_yaml_and_json(tmp_path: Path) -> None:
    cfg = _make_config()
    yaml_path = tmp_path / "broker.yaml"
    save_config(cfg, yaml_path)
    loaded_yaml = load_config(yaml_path)
    assert loaded_yaml == cfg

    json_path = tmp_path / "broker.json"
    save_config(cfg, json_path)
    loaded_json = load_config(json_path)
    assert loaded_json == cfg


def test_authenticate_client_uses_constant_time_compare(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str]] = []
    real_compare = hmac.compare_digest

    def tracked_compare(a: str, b: str) -> bool:
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(hmac, "compare_digest", tracked_compare)

    cfg = BrokerConfig(
        profiles={
            "first": ProfileConfig(token_sha256=hash_token("token-1")),
            "second": ProfileConfig(token_sha256=hash_token("token-2")),
        }
    )

    name, profile = authenticate_client("token-1", cfg)
    assert name == "first"
    assert profile.enabled is True
    # Compares against every profile rather than short-circuiting on first match.
    assert len(calls) == 2

    with pytest.raises(AuthError):
        authenticate_client("wrong-token", cfg)

    with pytest.raises(AuthError):
        authenticate_client(None, cfg)


def test_disabled_profile_rejected() -> None:
    cfg = _make_config(raw_token="tok-disabled", enabled=False)
    with pytest.raises(PolicyError, match="disabled"):
        authenticate_client("tok-disabled", cfg)


def test_authorize_token_request_scope_subset_and_ttl_clamping() -> None:
    cfg = _make_config(
        allowed_scopes=[
            "https://www.googleapis.com/auth/cloud-platform",
            "https://www.googleapis.com/auth/devstorage.read_only",
        ],
        max_ttl_seconds=900,
    )
    prof = cfg.profiles["sandbox"]

    # Defaults when omitted
    scopes, ttl = authorize_token_request(prof, None, None)
    assert scopes == prof.allowed_scopes
    assert ttl == 900

    # Subset allowed, TTL clamped down from 3600 -> 900
    scopes, ttl = authorize_token_request(
        prof,
        ["https://www.googleapis.com/auth/devstorage.read_only"],
        3600,
    )
    assert scopes == ["https://www.googleapis.com/auth/devstorage.read_only"]
    assert ttl == 900

    # TTL below 60 clamped up to 60
    _, ttl_low = authorize_token_request(prof, None, 15)
    assert ttl_low == 60

    # Non-positive TTL rejected
    with pytest.raises(PolicyError, match="positive"):
        authorize_token_request(prof, None, 0)

    # Scope escalation rejected
    with pytest.raises(PolicyError, match="exceed"):
        authorize_token_request(
            prof, ["https://www.googleapis.com/auth/admin.directory.user"], 300
        )


def test_authorize_proxy_request_model_allowlist_and_size_cap() -> None:
    cfg = _make_config(
        mode="proxy",
        allowed_vertex_models=["gemini-2.5-flash"],
        max_request_bytes=64,
    )
    prof = cfg.profiles["sandbox"]

    # Allowed model in path
    authorize_proxy_request(
        prof,
        "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
        b'{"contents":[]}',
    )

    # Disallowed model in path
    with pytest.raises(PolicyError, match="allowed_vertex_models"):
        authorize_proxy_request(
            prof,
            "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent",
            b"{}",
        )

    # Disallowed model in body even if path omits it
    with pytest.raises(PolicyError, match="allowed_vertex_models"):
        authorize_proxy_request(
            prof,
            "/v1/projects/p/locations/us-central1/endpoints/1:predict",
            b'{"model":"gemini-2.5-pro"}',
        )

    # Missing model when allowlist is configured
    with pytest.raises(PolicyError, match="could not be identified"):
        authorize_proxy_request(prof, "/v1/projects/p/locations/us-central1/models", b"{}")

    # Payload exceeding max_request_bytes
    with pytest.raises(PolicyError, match="exceeds profile limit"):
        authorize_proxy_request(
            prof,
            "/v1beta/models/gemini-2.5-flash:generateContent",
            b"x" * 65,
        )


def test_sliding_window_rate_limiter() -> None:
    now = [1000.0]
    limiter = SlidingWindowRateLimiter(clock=lambda: now[0])

    limiter.check_and_consume("p1", 2)
    now[0] += 10.0
    limiter.check_and_consume("p1", 2)

    with pytest.raises(RateLimitError):
        limiter.check_and_consume("p1", 2)

    # Other profile unaffected
    limiter.check_and_consume("p2", 2)

    # Advance past 60s from first call (1000.0 -> 1060.1)
    now[0] = 1060.1
    limiter.check_and_consume("p1", 2)
