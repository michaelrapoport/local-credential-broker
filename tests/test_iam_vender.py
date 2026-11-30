"""Unit and mocked integration tests for IAMTokenVender."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import respx

from broker.iam_vender import IAMTokenVender, IAMVenderError
from broker.primary_auth import PrimaryAuthProvider


class _FakeCredentials:
    def __init__(self, token: str = "ya29.fake-primary-token", valid: bool = True) -> None:
        self.token = token
        self.valid = valid
        self.refresh_calls = 0

    def refresh(self, _request: object) -> None:
        self.refresh_calls += 1
        self.token = f"ya29.fake-refreshed-{self.refresh_calls}"
        self.valid = True


@pytest.mark.asyncio
async def test_primary_auth_refreshes_when_invalid() -> None:
    creds = _FakeCredentials(token="ya29.stale", valid=False)
    provider = PrimaryAuthProvider(
        credentials_loader=lambda _scopes: creds,
        request_factory=lambda: object(),
    )

    token = await provider.get_token()
    assert token == "ya29.fake-refreshed-1"
    assert creds.refresh_calls == 1

    # Second call reuses valid token without extra refresh
    token2 = await provider.get_token()
    assert token2 == "ya29.fake-refreshed-1"
    assert creds.refresh_calls == 1


@pytest.mark.asyncio
async def test_iam_vender_caching_safety_margin_and_kill_switch() -> None:
    now = [datetime(2026, 11, 29, 8, 0, 0, tzinfo=timezone.utc)]
    creds = _FakeCredentials()
    primary = PrimaryAuthProvider(
        credentials_loader=lambda _scopes: creds,
        request_factory=lambda: object(),
    )

    sa = "vertex-sandbox@test-project.iam.gserviceaccount.com"
    iam_url = f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:generateAccessToken"

    with respx.mock(assert_all_called=True) as mock_router:
        call_counter = [0]

        def responder(request: httpx.Request) -> httpx.Response:
            call_counter[0] += 1
            assert request.headers["Authorization"] == "Bearer ya29.fake-primary-token"
            exp = (now[0] + timedelta(seconds=900)).isoformat().replace("+00:00", "Z")
            return httpx.Response(
                200,
                json={
                    "accessToken": f"ya29.fake-vended-{call_counter[0]}",
                    "expireTime": exp,
                },
            )

        route = mock_router.post(iam_url).mock(side_effect=responder)

        async with httpx.AsyncClient() as client:
            vender = IAMTokenVender(
                primary_auth=primary,
                http_client=client,
                clock=lambda: now[0],
            )

            t1 = await vender.get_access_token(
                profile_name="sandbox",
                target_sa=sa,
                scopes=["https://www.googleapis.com/auth/cloud-platform"],
                ttl_seconds=900,
            )
            assert t1.access_token == "ya29.fake-vended-1"
            assert route.call_count == 1

            # Cache hit well before 60s margin
            now[0] += timedelta(seconds=800)
            t2 = await vender.get_access_token(
                profile_name="sandbox",
                target_sa=sa,
                scopes=["https://www.googleapis.com/auth/cloud-platform"],
                ttl_seconds=900,
            )
            assert t2.access_token == "ya29.fake-vended-1"
            assert route.call_count == 1

            # Advance into the 60s safety margin (840s elapsed out of 900s -> 60s left)
            now[0] += timedelta(seconds=45)
            t3 = await vender.get_access_token(
                profile_name="sandbox",
                target_sa=sa,
                scopes=["https://www.googleapis.com/auth/cloud-platform"],
                ttl_seconds=900,
            )
            assert t3.access_token == "ya29.fake-vended-2"
            assert route.call_count == 2

            # Kill-switch eviction forces re-fetch
            evicted = vender.invalidate_profile("sandbox")
            assert evicted == 1
            t4 = await vender.get_access_token(
                profile_name="sandbox",
                target_sa=sa,
                scopes=["https://www.googleapis.com/auth/cloud-platform"],
                ttl_seconds=900,
            )
            assert t4.access_token == "ya29.fake-vended-3"
            assert route.call_count == 3


@pytest.mark.asyncio
async def test_iam_vender_per_key_lock_prevents_thundering_herd() -> None:
    now = datetime(2026, 11, 29, 8, 0, 0, tzinfo=timezone.utc)
    creds = _FakeCredentials()
    primary = PrimaryAuthProvider(
        credentials_loader=lambda _scopes: creds,
        request_factory=lambda: object(),
    )

    sa = "herd-test@test-project.iam.gserviceaccount.com"
    iam_url = f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:generateAccessToken"

    with respx.mock(assert_all_called=True) as mock_router:
        async def slow_responder(_request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(0.05)
            exp = (now + timedelta(seconds=900)).isoformat().replace("+00:00", "Z")
            return httpx.Response(
                200,
                json={"accessToken": "ya29.fake-herd-token", "expireTime": exp},
            )

        route = mock_router.post(iam_url).mock(side_effect=slow_responder)

        async with httpx.AsyncClient() as client:
            vender = IAMTokenVender(
                primary_auth=primary,
                http_client=client,
                clock=lambda: now,
            )

            results = await asyncio.gather(
                *[
                    vender.get_access_token(
                        profile_name="sandbox",
                        target_sa=sa,
                        scopes=["https://www.googleapis.com/auth/cloud-platform"],
                        ttl_seconds=900,
                    )
                    for _ in range(10)
                ]
            )

            assert len(results) == 10
            assert all(r.access_token == "ya29.fake-herd-token" for r in results)
            assert route.call_count == 1


@pytest.mark.asyncio
async def test_iam_vender_rejects_bad_sa_and_upstream_error_hides_secret() -> None:
    creds = _FakeCredentials(token="ya29.super-secret-primary-do-not-leak")
    primary = PrimaryAuthProvider(
        credentials_loader=lambda _scopes: creds,
        request_factory=lambda: object(),
    )

    sa = "bad-sa@test-project.iam.gserviceaccount.com"
    iam_url = f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:generateAccessToken"

    with respx.mock() as mock_router:
        mock_router.post(iam_url).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Permission denied"}})
        )

        async with httpx.AsyncClient() as client:
            vender = IAMTokenVender(primary_auth=primary, http_client=client)

            with pytest.raises(IAMVenderError, match="Invalid target_service_account"):
                await vender.get_access_token(
                    profile_name="sandbox",
                    target_sa="../other-sa@proj.iam.gserviceaccount.com",
                    scopes=["https://www.googleapis.com/auth/cloud-platform"],
                    ttl_seconds=300,
                )

            with pytest.raises(IAMVenderError) as exc_info:
                await vender.get_access_token(
                    profile_name="sandbox",
                    target_sa=sa,
                    scopes=["https://www.googleapis.com/auth/cloud-platform"],
                    ttl_seconds=300,
                )
            assert "super-secret-primary" not in str(exc_info.value)
