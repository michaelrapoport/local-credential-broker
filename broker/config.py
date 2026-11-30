"""Pydantic configuration models and secure YAML/JSON persistence."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

LOOPBACK_HOSTS = ("127.0.0.1", "::1")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DEFAULT_CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"


class ListenConfig(BaseModel):
    """Network bind settings, strictly constrained to loopback addresses."""

    host: str = "127.0.0.1"
    port: int = Field(default=8787, ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def validate_loopback_host(cls, value: str) -> str:
        normalized = value.strip()
        if normalized not in LOOPBACK_HOSTS:
            raise ValueError(
                f"listen.host must be a loopback address ({', '.join(LOOPBACK_HOSTS)}); "
                f"got {value!r}"
            )
        return normalized


class PrimaryAuthConfig(BaseModel):
    """Primary host credential acquisition settings."""

    mode: Literal["adc", "oauth_keyring"] = "adc"
    scopes: list[str] = Field(default_factory=lambda: [DEFAULT_CLOUD_PLATFORM_SCOPE])


class AuditConfig(BaseModel):
    """Audit logging settings."""

    path: str = "audit.jsonl"


class ProfileConfig(BaseModel):
    """Per-client authorization policy and rate limits."""

    token_sha256: str
    enabled: bool = True
    mode: Literal["vend", "proxy", "both"] = "both"
    target_service_account: str | None = None
    allowed_scopes: list[str] = Field(
        default_factory=lambda: [DEFAULT_CLOUD_PLATFORM_SCOPE]
    )
    max_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    rate_limit_rpm: int = Field(default=30, ge=1, le=10000)
    allowed_vertex_models: list[str] = Field(default_factory=list)
    max_request_bytes: int | None = Field(default=None, ge=1)

    @field_validator("token_sha256")
    @classmethod
    def validate_token_sha256(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SHA256_HEX_RE.fullmatch(cleaned):
            raise ValueError("token_sha256 must be a 64-character hex SHA-256 digest")
        return cleaned

    @field_validator("allowed_scopes")
    @classmethod
    def validate_allowed_scopes(cls, value: list[str]) -> list[str]:
        cleaned = [s.strip() for s in value if s.strip()]
        if not cleaned:
            raise ValueError("allowed_scopes must contain at least one scope")
        return cleaned


class BrokerConfig(BaseModel):
    """Root broker daemon configuration."""

    listen: ListenConfig = Field(default_factory=ListenConfig)
    primary_auth: PrimaryAuthConfig = Field(default_factory=PrimaryAuthConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    profiles: dict[str, ProfileConfig] = Field(default_factory=dict)


def hash_token(raw_token: str) -> str:
    """Return lowercase SHA-256 hex digest for a local client capability token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_client_token() -> str:
    """Generate a high-entropy 32-byte random local client capability token."""
    return secrets.token_urlsafe(32)


def load_config(path: str | Path) -> BrokerConfig:
    """Load and validate a YAML or JSON broker configuration file."""
    config_path = Path(path)
    raw_text = config_path.read_text(encoding="utf-8")
    if config_path.suffix.lower() == ".json":
        data = json.loads(raw_text)
    else:
        data = yaml.safe_load(raw_text) or {}
    return BrokerConfig.model_validate(data)


def save_config(config: BrokerConfig, path: str | Path) -> None:
    """Serialize broker configuration to YAML or JSON and apply 0600 permissions."""
    config_path = Path(path)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = config.model_dump(mode="json")

    if config_path.suffix.lower() == ".json":
        serialized = json.dumps(payload, indent=2) + "\n"
    else:
        serialized = yaml.safe_dump(payload, sort_keys=False)

    config_path.write_text(serialized, encoding="utf-8")
    try:
        os.chmod(config_path, 0o600)
    except OSError:
        pass
