"""Primary host credential loader using google-auth ADC."""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Sequence

import google.auth
import google_auth_httplib2
import httplib2

from broker.config import DEFAULT_CLOUD_PLATFORM_SCOPE


class PrimaryAuthError(Exception):
    """Raised when primary host credentials cannot be loaded or refreshed."""


def _default_credentials_loader(scopes: Sequence[str]) -> Any:
    credentials, _project = google.auth.default(scopes=list(scopes))
    return credentials


def _default_request_factory() -> google_auth_httplib2.Request:
    return google_auth_httplib2.Request(httplib2.Http())


class PrimaryAuthProvider:
    """Loads and refreshes the broker's primary Google Cloud credentials."""

    def __init__(
        self,
        scopes: Sequence[str] | None = None,
        credentials_loader: Callable[[Sequence[str]], Any] | None = None,
        request_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.scopes = list(scopes or [DEFAULT_CLOUD_PLATFORM_SCOPE])
        self._credentials_loader = credentials_loader or _default_credentials_loader
        self._request_factory = request_factory or _default_request_factory
        self._credentials: Any = None
        self._lock = asyncio.Lock()

    async def get_token(self) -> str:
        """Return a valid primary Google OAuth access token, refreshing if needed."""
        async with self._lock:
            if self._credentials is None:
                try:
                    self._credentials = await asyncio.to_thread(
                        self._credentials_loader, self.scopes
                    )
                except Exception as exc:
                    raise PrimaryAuthError(
                        "Failed to load primary Google credentials"
                    ) from exc

            if not getattr(self._credentials, "valid", False) or not getattr(
                self._credentials, "token", None
            ):
                try:
                    request = self._request_factory()
                    await asyncio.to_thread(self._credentials.refresh, request)
                except Exception as exc:
                    raise PrimaryAuthError(
                        "Failed to refresh primary Google credentials"
                    ) from exc

            token = getattr(self._credentials, "token", None)
            if not token:
                raise PrimaryAuthError(
                    "Primary Google credentials did not produce an access token"
                )
            return str(token)
