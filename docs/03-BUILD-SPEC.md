# LLM Build Specification: Local Credential Broker

## 1. Tech Stack

- **Language:** Python 3.11+
- **Web / Proxy Server:** `fastapi`, `uvicorn`, `httpx` (async streaming)
- **CLI:** `typer`, `rich`
- **Google Auth / IAM:** `google-auth`, `google-auth-httplib2` (or direct REST call to IAM Credentials v1 `generateAccessToken` using `google-auth` authorized session)
- **Validation:** `pydantic` v2, `pyyaml`
- **Testing:** `pytest`, `pytest-asyncio`, `respx` (mocking `httpx` upstream calls)

> Verify exact installed library APIs (`google.auth`, `fastapi`, `httpx`) before implementing.

## 2. Phased Implementation Plan

### Phase 1: Project Scaffolding & Config/Policy Models
1. Create `pyproject.toml` with console script `lcb = "broker.main:app"`.
2. Implement `broker/config.py`:
   - Pydantic models: `BrokerConfig`, `ListenConfig`, `ProfileConfig`.
   - Validate `listen.host in ("127.0.0.1", "::1")`.
   - Validate `max_ttl_seconds` between `60` and `3600` (Google IAM `generateAccessToken` max lifetime is 3600s by default).
3. Implement `broker/audit.py`:
   - Append-only JSONL logger writing `{ timestamp, profile, action, status, target_host, latency_ms }`.
   - Include a redaction filter stripping any string matching `Bearer ...`, `ya29....`, `AIza...`, or `1//...`.

### Phase 2: Policy Engine & Rate Limiter
1. Implement `broker/policy.py`:
   - `authenticate_client(raw_token, config) -> ProfileConfig` using SHA-256 + `hmac.compare_digest`.
   - `authorize_token_request(profile, requested_scopes, requested_ttl)` validating scope subset and TTL bounds.
   - `authorize_proxy_request(profile, target_path, body_bytes)` validating model allowlist if configured.
   - In-memory sliding-window or token-bucket RPM limiter per profile.

### Phase 3: IAM Token Vender & Primary Auth
1. Implement `broker/primary_auth.py`:
   - Obtain primary Google credentials via `google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])` and refresh when needed.
2. Implement `broker/iam_vender.py`:
   - Call `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:generateAccessToken` with `{ scope, lifetime: f"{ttl}s" }`.
   - Cache keyed by `(profile_name, target_sa, tuple(sorted(scopes)))` with an `asyncio.Lock` per key (prevents thundering-herd token requests) and a 60-second safety margin before expiry.
   - Provide `invalidate_profile(profile_name)` for kill-switch eviction.

### Phase 4: Streaming Reverse Proxy & FastAPI Server
1. Implement `broker/proxy.py`:
   - Build target URL strictly from validated region (`^[a-z0-9-]+$`) + path normalization (reject `..` or query smuggling).
   - Fetch valid token (from IAM vender if `target_service_account` is set, else primary auth).
   - Stream upstream response via `httpx.AsyncClient.stream(...)` into FastAPI `StreamingResponse` (critical for Gemini SSE streaming).
2. Implement `broker/server.py`:
   - Wire `/healthz`, `/v1/tokens`, `/proxy/vertex/{region}/{path:path}`, and `/proxy/gemini/{path:path}`.
   - Return clean JSON errors (`401`, `403`, `429`, `502`) without stack traces or upstream credentials.

### Phase 5: CLI Management & Tests
1. Implement `broker/main.py`:
   - `lcb init-config` — writes starter config with `0600` permissions.
   - `lcb add-profile <name>` — generates a 32-byte random local token, prints it **once**, stores its SHA-256 hash.
   - `lcb revoke-profile <name>` — sets `enabled: false` in config and signals running server (or prompts restart).
   - `lcb serve` — launches `uvicorn` bound strictly to `127.0.0.1`.
2. Write unit & integration tests (`tests/`):
   - Test constant-time token verification, disabled profile rejection, scope escalation rejection, TTL clamping, and RPM rate-limiting.
   - Test IAM vender caching + lock deduplication + kill-switch eviction with mocked HTTP responses.
   - Test streaming SSE proxy pass-through and SSRF/host-injection path rejection.

## 3. Acceptance Criteria

- [ ] `pytest` passes all unit and mocked integration tests.
- [ ] Starting the server with a non-loopback host (`0.0.0.0`) fails fast at config validation.
- [ ] Downstream callers receive only short-lived `access_token`s or proxied responses—never refresh tokens or SA keys.
- [ ] Audit log records every vend/proxy call with zero leaked credentials.

## 4. Guardrails for the Implementing LLM

- **Do NOT** store plaintext local client tokens in `broker.yaml`; store SHA-256 digests only.
- **Do NOT** forward arbitrary user-supplied target URLs in the proxy (SSRF prevention); construct upstream URLs strictly from allowlisted Google API hosts.
- **Do NOT** implement custom cryptography or bypass GCP IAM checks; rely exclusively on Google IAM Credentials API and standard TLS.
- **Do NOT** log request/response bodies containing prompts or tokens by default in the audit log (metadata only).
