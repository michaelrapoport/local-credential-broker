"""Client authentication, authorization policies, and per-profile RPM rate limiting."""

from __future__ import annotations

import hmac
import json
import re
import threading
import time
from collections import deque
from typing import Callable

from broker.config import BrokerConfig, ProfileConfig, hash_token

_MODEL_PATH_RE = re.compile(
    r"(?:^|/)models/([A-Za-z0-9._-]+?)(?::[A-Za-z0-9_]+)?(?:/|$)"
)


class AuthError(Exception):
    """Raised when client credentials are missing or invalid (HTTP 401)."""


class PolicyError(Exception):
    """Raised when an authenticated profile violates broker policy (HTTP 403)."""


class RateLimitError(Exception):
    """Raised when a profile exceeds its configured RPM limit (HTTP 429)."""


def authenticate_client(
    raw_token: str | None,
    config: BrokerConfig,
) -> tuple[str, ProfileConfig]:
    """Verify a raw local client token via SHA-256 and constant-time comparison."""
    if not raw_token or not raw_token.strip():
        raise AuthError("Missing client capability token")

    candidate_digest = hash_token(raw_token.strip())

    matched_name: str | None = None
    matched_profile: ProfileConfig | None = None

    # Compare against all profiles without short-circuiting early on match position.
    for name, profile in config.profiles.items():
        if hmac.compare_digest(candidate_digest, profile.token_sha256):
            matched_name = name
            matched_profile = profile

    if matched_name is None or matched_profile is None:
        raise AuthError("Invalid client capability token")

    if not matched_profile.enabled:
        raise PolicyError(f"Profile '{matched_name}' is disabled")

    return matched_name, matched_profile


def authorize_token_request(
    profile: ProfileConfig,
    requested_scopes: list[str] | None = None,
    requested_ttl: int | None = None,
) -> tuple[list[str], int]:
    """Validate scope subset and clamp TTL for Mode A token vending."""
    if profile.mode not in ("vend", "both"):
        raise PolicyError("Profile is not permitted to vend tokens")

    if not profile.target_service_account:
        raise PolicyError("Profile has no target_service_account configured")

    allowed_set = set(profile.allowed_scopes)
    if not requested_scopes:
        effective_scopes = list(profile.allowed_scopes)
    else:
        cleaned_scopes = [s.strip() for s in requested_scopes if s and s.strip()]
        if not cleaned_scopes:
            raise PolicyError("Requested scopes cannot be empty")
        disallowed = [s for s in cleaned_scopes if s not in allowed_set]
        if disallowed:
            raise PolicyError(
                f"Requested scopes exceed profile policy: {', '.join(disallowed)}"
            )
        effective_scopes = list(dict.fromkeys(cleaned_scopes))

    if requested_ttl is None:
        effective_ttl = profile.max_ttl_seconds
    elif requested_ttl <= 0:
        raise PolicyError("ttl_seconds must be a positive integer")
    else:
        effective_ttl = max(60, min(requested_ttl, profile.max_ttl_seconds))

    return effective_scopes, effective_ttl


def _normalize_model_name(raw_model: str) -> str:
    cleaned = raw_model.strip()
    if "/models/" in cleaned:
        cleaned = cleaned.split("/models/")[-1]
    elif cleaned.startswith("models/"):
        cleaned = cleaned[len("models/") :]
    if ":" in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    return cleaned


def _extract_models(target_path: str, body_bytes: bytes | None) -> list[str]:
    models: list[str] = []
    match = _MODEL_PATH_RE.search(target_path)
    if match:
        models.append(match.group(1))

    if body_bytes:
        try:
            payload = json.loads(body_bytes)
        except (ValueError, UnicodeDecodeError):
            payload = None
        if isinstance(payload, dict):
            raw_model = payload.get("model")
            if isinstance(raw_model, str) and raw_model.strip():
                models.append(_normalize_model_name(raw_model))

    return list(dict.fromkeys(models))


def authorize_proxy_request(
    profile: ProfileConfig,
    target_path: str,
    body_bytes: bytes | None = None,
) -> None:
    """Validate proxy mode, optional payload size cap, and vertex/gemini model allowlist."""
    if profile.mode not in ("proxy", "both"):
        raise PolicyError("Profile is not permitted to use the proxy")

    if profile.max_request_bytes is not None and body_bytes is not None:
        if len(body_bytes) > profile.max_request_bytes:
            raise PolicyError(
                f"Request body size ({len(body_bytes)} bytes) exceeds "
                f"profile limit ({profile.max_request_bytes} bytes)"
            )

    if profile.allowed_vertex_models:
        allowed_models = set(profile.allowed_vertex_models)
        requested_models = _extract_models(target_path, body_bytes)
        if not requested_models:
            raise PolicyError(
                "Target model could not be identified for model allowlist check"
            )
        for model in requested_models:
            if model not in allowed_models:
                raise PolicyError(
                    f"Model '{model}' is not in allowed_vertex_models"
                )


class SlidingWindowRateLimiter:
    """In-memory per-profile 60-second sliding-window RPM rate limiter."""

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.monotonic
        self._windows: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check_and_consume(self, profile_name: str, limit_rpm: int) -> None:
        """Record a request timestamp or raise RateLimitError if RPM is exceeded."""
        now = self._clock()
        cutoff = now - 60.0

        with self._lock:
            window = self._windows.setdefault(profile_name, deque())
            while window and window[0] <= cutoff:
                window.popleft()

            if len(window) >= limit_rpm:
                raise RateLimitError(
                    f"Rate limit exceeded for profile '{profile_name}' ({limit_rpm} RPM)"
                )

            window.append(now)

    def reset(self, profile_name: str | None = None) -> None:
        """Clear rate-limit history for one profile or all profiles."""
        with self._lock:
            if profile_name is None:
                self._windows.clear()
            else:
                self._windows.pop(profile_name, None)
