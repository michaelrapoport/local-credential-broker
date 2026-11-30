"""Append-only JSONL structured audit logger with secret redaction."""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), "Bearer [REDACTED]"),
    (re.compile(r"ya29\.[A-Za-z0-9\-_]+"), "[REDACTED_ACCESS_TOKEN]"),
    (re.compile(r"AIza[0-9A-Za-z\-_]+"), "[REDACTED_API_KEY]"),
    (re.compile(r"1//[0-9A-Za-z\-_]+"), "[REDACTED_REFRESH_TOKEN]"),
)


def redact_secrets(text: str) -> str:
    """Strip Bearer tokens, Google OAuth tokens, API keys, and refresh tokens."""
    result = text
    for pattern, replacement in _REDACTION_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {str(k): _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


class AuditLogger:
    """Thread-safe append-only JSONL audit log writer."""

    def __init__(self, path: str | Path = "audit.jsonl") -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def log(
        self,
        *,
        profile: str | None,
        action: str,
        status: int,
        target_host: str,
        latency_ms: float,
        detail: str | None = None,
    ) -> dict[str, Any]:
        """Write a single sanitized metadata-only audit entry to the JSONL log."""
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "profile": profile or "anonymous",
            "action": action,
            "status": status,
            "target_host": target_host,
            "latency_ms": round(latency_ms, 3),
        }
        if detail is not None:
            record["detail"] = redact_secrets(detail)

        sanitized = _sanitize_value(record)
        line = json.dumps(sanitized, separators=(",", ":")) + "\n"

        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)

        return sanitized
