# Concept Document: Local Credential Broker

## 1. Problem Statement

Local developer machines increasingly run dozens of semi-trusted tools: experimental CLI scripts, MCP servers, local containers, and multi-agent sandboxes. Giving every process direct read access to:
- Long-lived OAuth `refresh_token` files (`application_default_credentials.json`),
- Long-lived Service Account private key JSON files, or
- Raw Gemini API keys

creates significant security and operational risks:
1. **Unbounded Blast Radius:** A leaked or exfiltrated refresh token / SA key remains valid indefinitely until manually revoked.
2. **Over-Privileged Access:** Developers often use a single broad credential across all local tools.
3. **No Per-Tool Telemetry or Kill Switch:** It is hard to tell which local tool burned quota or to revoke access for one tool without rotating credentials everywhere.

## 2. Core Concept

`local-credential-broker` runs as a dedicated, user-owned local daemon bound strictly to `127.0.0.1` (or a POSIX Unix domain socket / Windows named pipe). It supports two complementary modes:

### Mode A: Short-Lived Token Vending (`POST /v1/tokens`)
1. A downstream tool authenticates to the local broker using a short, revocable **local client token** assigned to its profile (e.g., `profile: "sandbox-reader"`).
2. The broker validates the profile policy (allowed target Service Account, allowed OAuth scopes, max TTL e.g. 900s, rate limit).
3. The broker calls Google Cloud’s official **IAM Credentials API** (`projects/-/serviceAccounts/{SA}:generateAccessToken`) using the broker's primary credential.
4. The broker caches the short-lived `access_token` in memory until near expiry and returns **only** `{ access_token, expire_time }`—never the underlying refresh token or SA key.

### Mode B: Auth-Injecting Reverse Proxy (`ALL /proxy/gemini/*`, `ALL /proxy/vertex/*`)
1. Sandboxed tools point their `baseUrl` to `http://127.0.0.1:<port>/proxy/vertex` or `/proxy/gemini` using a dummy/local token.
2. The broker strips the local auth header, enforces request policies (model allowlist, max requests/min, optional payload size cap), injects the real Google OAuth `Authorization: Bearer ...` (or `x-goog-api-key`) upstream, and streams the response back.
3. The downstream tool **never sees any Google token at all**.

## 3. Useful Circumstances ("When to Use")

| Circumstance | How the Broker Helps |
|---|---|
| **Untrusted / Experimental Agent Sandboxes** | Agents inside Docker/WSL receive a 15-minute scoped token or proxy URL rather than host ADC files. |
| **Multi-Tool Quota & Audit Visibility** | Local JSONL audit log records which local profile made requests, which models/scopes were requested, and timestamps. |
| **Instant Per-Tool Kill Switch** | Disable a misbehaving local script by revoking its broker profile without invalidating your primary GCP login. |
| **Least-Privilege Local Dev** | Map different local tools to different target GCP Service Accounts (e.g., `vertex-readonly@`, `storage-writer@`) via IAM impersonation. |

## 4. Security Boundaries & Non-Goals

- **Requires Valid GCP IAM Permissions:** Mode A relies on official Google Cloud IAM Service Account Impersonation (`roles/iam.serviceAccountTokenCreator`). The primary identity MUST legitimately hold permission to impersonate the target service account.
- **No Privilege Escalation:** The broker enforces stricter local rules *on top of* GCP IAM; it cannot grant GCP permissions the primary identity or target service account lacks.
- **Local-Only Binding:** Must never bind to `0.0.0.0` or expose unauthenticated endpoints on LAN.
- **Non-Goals:** Multi-tenant remote SaaS hosting, bypassing GCP org policies (e.g., `iam.disableServiceAccountKeyCreation`—in fact, this design avoids SA keys in downstream tools), or replacing enterprise BeyondCorp / VPC Service Controls.
