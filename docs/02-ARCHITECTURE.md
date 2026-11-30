# Software Architecture: Local Credential Broker

## 1. System Context

```mermaid
flowchart TB
    subgraph LocalHost["Local Workstation (127.0.0.1 Only)"]
        ToolA["Sandboxed Agent / Container"] -->|"Local Bearer Token (Profile A)"| Broker["local-credential-broker Daemon"]
        ToolB["Local CLI Script"] -->|"Local Bearer Token (Profile B)"| Broker
        Broker --> Policy["Policy & Rate-Limit Engine"]
        Broker --> Cache["In-Memory Token Cache"]
        Broker --> Audit["Structured JSONL Audit Log"]
        Broker -->|"Reads primary auth"| PrimaryAuth["Primary Host Credential (ADC / Keyring)"]
    end

    Broker -->|"Mode A: generateAccessToken"| IAM["Google IAM Credentials API"]
    Broker -->|"Mode B: Proxied API Request + Real Auth"| Vertex["Vertex AI / Gemini API"]
```

## 2. Mode A vs Mode B Flows

```mermaid
sequenceDiagram
    participant T as Local Tool
    participant B as Broker (127.0.0.1)
    participant P as Policy Engine
    participant G as Google IAM / API

    Note over T,G: Mode A — Short-Lived Token Vending
    T->>B: POST /v1/tokens (Authorization: Bearer <local-client-token>)
    B->>P: Verify client token, profile, rate limit, scope subset
    P-->>B: Allowed (target SA, scopes, ttl=900s)
    B->>G: POST iamcredentials.googleapis.com/.../serviceAccounts/{SA}:generateAccessToken
    G-->>B: { accessToken, expireTime }
    B->>B: Cache token in memory, emit audit event (no secret logged)
    B-->>T: 200 { access_token, expires_at }

    Note over T,G: Mode B — Auth-Injecting Proxy
    T->>B: POST /proxy/vertex/... (x-broker-token: <local-client-token>)
    B->>P: Verify profile, model allowlist, rate limit
    B->>G: Forward request with real Bearer token (streamed)
    G-->>B: SSE / JSON response
    B-->>T: Stream response back (upstream auth headers stripped)
```

## 3. Target Repository Layout

```text
local-credential-broker/
├── pyproject.toml
├── README.md
├── docs/
│   ├── 01-CONCEPT.md
│   ├── 02-ARCHITECTURE.md
│   └── 03-BUILD-SPEC.md
├── broker/
│   ├── __init__.py
│   ├── main.py                  # Typer CLI (serve, init-config, add-profile, revoke-profile, status)
│   ├── server.py                # FastAPI app bound strictly to 127.0.0.1
│   ├── config.py                # Pydantic config & profile loader
│   ├── policy.py                # Profile auth, scope intersection, model allowlist, token-bucket rate limiter
│   ├── iam_vender.py            # Google IAM Credentials generateAccessToken client + in-memory TTL cache
│   ├── proxy.py                 # Streaming httpx reverse proxy for Vertex AI / Gemini API
│   ├── audit.py                 # JSONL structured logger with secret redaction
│   └── primary_auth.py          # Loads host primary credentials via google-auth
└── tests/
    ├── test_policy.py
    ├── test_iam_vender.py
    ├── test_proxy.py
    └── test_server_auth.py
```

## 4. Configuration & API Contracts

### 4.1 Broker Policy Config (`broker.yaml` / `broker.json`)
Stored with `0600` permissions. Client tokens are stored as **SHA-256 hashes** (salted/constant-time compared), never plaintext in config after generation:

```yaml
listen:
  host: "127.0.0.1"
  port: 8787

primary_auth:
  mode: "adc" # or "oauth_keyring"

profiles:
  sandbox-gemini:
    token_sha256: "<sha256-hex>"
    enabled: true
    mode: "both" # "vend" | "proxy" | "both"
    target_service_account: "vertex-sandbox@my-project.iam.gserviceaccount.com"
    allowed_scopes:
      - "https://www.googleapis.com/auth/cloud-platform"
    max_ttl_seconds: 900
    rate_limit_rpm: 30
    allowed_vertex_models:
      - "gemini-2.5-flash"
      - "gemini-2.5-pro"
```

### 4.2 HTTP Endpoints
- `GET /healthz`: Unauthenticated liveness probe (`{ "status": "ok" }`) — exposes zero config or profile info.
- `POST /v1/tokens`:
  - Auth: `Authorization: Bearer <local-client-token>`
  - Body (optional): `{ "scopes": [...], "ttl_seconds": 600 }` (must be subset of profile `allowed_scopes` and `<= max_ttl_seconds`)
  - Response: `{ "access_token": "...", "expires_at": "2026-...", "token_type": "Bearer" }`
- `POST /v1/admin/kill/{profile}` (or CLI `broker revoke-profile <name>`): Immediately invalidates profile and evicts cached tokens.
- `ANY /proxy/vertex/{path:path}`: Streaming reverse proxy to `https://{region}-aiplatform.googleapis.com/{path}`, validating allowed models in request path/body and injecting upstream Bearer token.

## 5. Security Controls

- **Strict Loopback Enforcement:** Startup refuses any bind address other than `127.0.0.1` or `::1` unless `--unsafe-allow-non-loopback` (which should remain unsupported or explicitly blocked by default).
- **Hashed Local Tokens:** Client capability tokens are 32-byte random secrets shown once on `add-profile` and verified using `hmac.compare_digest` against stored SHA-256 hashes.
- **No Upstream Credential Leakage:** Response headers from upstream (`Set-Cookie`, any auth echo) and request `Authorization` headers are sanitized before logging or returning.
- **Bounded Memory Cache:** Cache entries expire `60s` prior to actual `expireTime` to prevent clock-skew 401s.
- **Host Header / SSRF Guard:** Proxy only forwards to strictly allowlisted Google API hostnames (`*.googleapis.com` matching validated region pattern `^[a-z0-9-]+-aiplatform\.googleapis\.com$` or `generativelanguage.googleapis.com`).
