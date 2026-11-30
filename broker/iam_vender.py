"""Google IAM Credentials API generateAccessToken client with per-key lock & TTL cache."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Sequence

import httpx

from broker.primary_auth import PrimaryAuthError, PrimaryAuthProvider

IAM_CREDENTIALS_HOST = "iamcredentials.googleapis.com"
DEFAULT_SAFETY_MARGIN_SECONDS = 60
_SA_EMAIL_RE = re.compile(r"^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+$")

CacheKey = tuple[str, str, tuple[str, ...]]


class IAMVenderError(Exception):
    """Raised when IAM Credentials token vending fails upstream."""


@dataclass(frozen=True, slots=True)
class VendedToken:
    """Short-lived access token returned to downstream clients."""

    access_token: str
    expires_at: datetime


class IAMTokenVender:
    """Vends short-lived GCP access tokens via IAM generateAccessToken with caching."""

    def __init__(
        self,
        primary_auth: PrimaryAuthProvider,
        http_client: httpx.AsyncClient | None = None,
        safety_margin_seconds: int = DEFAULT_SAFETY_MARGIN_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._primary_auth = primary_auth
        self._external_client = http_client is not None
        self._http_client = http_client
        self.safety_margin_seconds = safety_margin_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))

        self._cache: dict[CacheKey, VendedToken] = {}
        self._key_locks: dict[CacheKey, asyncio.Lock] = {}
        self._locks_guard = asyncio.Lock()
        self._profile_generations: dict[str, int] = {}

    async def _get_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=httpx.Timeout(15.0))
        return self._http_client

    async def aclose(self) -> None:
        """Close the internally managed httpx client, if any."""
        if not self._external_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    async def _get_key_lock(self, key: CacheKey) -> asyncio.Lock:
        async with self._locks_guard:
            lock = self._key_locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._key_locks[key] = lock
            return lock

    def _is_fresh(self, entry: VendedToken) -> bool:
        now = self._clock()
        margin = timedelta(seconds=self.safety_margin_seconds)
        return (entry.expires_at - margin) > now

    def invalidate_profile(self, profile_name: str) -> int:
        """Immediately evict all cached tokens belonging to a profile."""
        self._profile_generations[profile_name] = (
            self._profile_generations.get(profile_name, 0) + 1
        )
        keys_to_delete = [k for k in self._cache if k[0] == profile_name]
        for key in keys_to_delete:
            del self._cache[key]
        return len(keys_to_delete)

    async def get_access_token(
        self,
        *,
        profile_name: str,
        target_sa: str,
        scopes: Sequence[str],
        ttl_seconds: int,
    ) -> VendedToken:
        """Return a cached or freshly minted IAM impersonation access token."""
        if not _SA_EMAIL_RE.fullmatch(target_sa):
            raise IAMVenderError("Invalid target_service_account format")

        normalized_scopes = tuple(sorted(dict.fromkeys(scopes)))
        cache_key: CacheKey = (profile_name, target_sa, normalized_scopes)

        cached = self._cache.get(cache_key)
        if cached is not None and self._is_fresh(cached):
            return cached

        key_lock = await self._get_key_lock(cache_key)
        async with key_lock:
            # Re-check cache after acquiring per-key lock (thundering-herd protection).
            cached = self._cache.get(cache_key)
            if cached is not None and self._is_fresh(cached):
                return cached

            generation_before = self._profile_generations.get(profile_name, 0)
            token = await self._fetch_iam_token(
                target_sa=target_sa,
                scopes=list(normalized_scopes),
                ttl_seconds=ttl_seconds,
            )

            # Do not repopulate cache if kill switch fired while request was in flight.
            if self._profile_generations.get(profile_name, 0) == generation_before:
                self._cache[cache_key] = token
            return token

    async def _fetch_iam_token(
        self,
        *,
        target_sa: str,
        scopes: list[str],
        ttl_seconds: int,
    ) -> VendedToken:
        try:
            primary_token = await self._primary_auth.get_token()
        except PrimaryAuthError as exc:
            raise IAMVenderError("Primary host authentication failed") from exc

        url = (
            f"https://{IAM_CREDENTIALS_HOST}/v1/projects/-/serviceAccounts/"
            f"{target_sa}:generateAccessToken"
        )
        client = await self._get_client()

        try:
            response = await client.post(
                url,
                headers={
                    "Authorization": f"Bearer {primary_token}",
                    "Content-Type": "application/json",
                },
                json={
                    "scope": scopes,
                    "lifetime": f"{ttl_seconds}s",
                },
            )
        except httpx.HTTPError as exc:
            raise IAMVenderError(
                f"Upstream IAM request failed: {type(exc).__name__}"
            ) from exc

        if response.status_code != 200:
            raise IAMVenderError(
                f"Upstream IAM generateAccessToken returned status {response.status_code}"
            )

        try:
            data = response.json()
            access_token = data["accessToken"]
            expire_raw = data["expireTime"]
        except (ValueError, KeyError, TypeError) as exc:
            raise IAMVenderError(
                "Upstream IAM response missing required token fields"
            ) from exc

        if not isinstance(access_token, str) or not access_token:
            raise IAMVenderError("Upstream IAM returned an empty accessToken")

        try:
            expires_at = datetime.fromisoformat(
                str(expire_raw).replace("Z", "+00:00")
            )
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise IAMVenderError("Upstream IAM returned an invalid expireTime") from exc

        return VendedToken(access_token=access_token, expires_at=expires_at)
