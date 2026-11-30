# Local Credential Broker (`local-credential-broker`)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python >= 3.11](https://img.shields.io/badge/Python-%3E%3D3.11-3776AB.svg)](https://www.python.org/)

A local loopback (`127.0.0.1`) credential-vending daemon and streaming auth-injecting Vertex AI / Gemini reverse proxy. It isolates your primary Google Cloud credential in a single process and issues **short-lived, narrowly scoped access tokens** (via Google Cloud IAM Credentials API `generateAccessToken`) or proxies API requests—so local scripts, AI agents, and sandboxed containers never touch long-lived refresh tokens, service account private keys, or raw API keys.

## Why This Exists

Giving every local script, MCP server, or sandboxed container direct access to `~/.config/gcloud` or service account keys creates an unbounded blast radius and zero per-tool telemetry. `local-credential-broker` inserts a policy-enforced local broker with short TTLs (`60s–3600s`), per-profile model allowlists, sliding-window rate limits, redacted JSONL audit logs, and an instant kill switch.

## Features

- **Mode A — Short-Lived Token Vending (`POST /v1/tokens`):** Mints scoped tokens via Google Cloud IAM `generateAccessToken` with per-key async lock deduplication and a 60s expiry safety margin.
- **Mode B — Streaming Auth-Injecting Reverse Proxy (`/proxy/vertex/{region}/*`, `/proxy/gemini/*`):** Streams SSE/JSON responses while enforcing model allowlists, request size caps, and strict Google API hostname validation (SSRF defense).
- **Per-Profile Security:** SHA-256 hashed capability tokens (`hmac.compare_digest`), sliding-window RPM rate limits, and `/v1/admin/kill/{profile}` cache eviction.
- **Redacted Audit Logging:** Append-only `audit.jsonl` strips `Bearer`, `ya29.`, `AIza`, and `1//` tokens automatically.

## Installation & Quick Start

```bash
git clone https://github.com/michaelrapoport/local-credential-broker.git
cd local-credential-broker
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m pytest -v
```

*(On Windows PowerShell, use `.venv\Scripts\python.exe` and `.\.venv\Scripts\lcb.exe`.)*

### Configure & Run

```bash
# 1. Create starter config (0600 permissions)
lcb init-config --config broker.yaml

# 2. Add a sandbox profile (prints the capability token once)
lcb add-profile sandbox-gemini \
  --config broker.yaml \
  --sa vertex-sandbox@my-project.iam.gserviceaccount.com \
  --max-ttl 900 \
  --rpm 30 \
  --model gemini-2.5-flash

# 3. Start the loopback broker
lcb serve --config broker.yaml
```

See [examples/broker.example.yaml](examples/broker.example.yaml) for a full YAML reference.

### Using the Broker

```bash
# Mode A: Vend a short-lived token
curl -s -X POST http://127.0.0.1:8787/v1/tokens \
  -H "Authorization: Bearer $LCB_CLIENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ttl_seconds": 600}'

# Mode B: Proxy a Vertex AI call without exposing any Google token to the caller
curl -N -X POST \
  "http://127.0.0.1:8787/proxy/vertex/us-central1/v1/projects/my-project/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent" \
  -H "x-broker-token: $LCB_CLIENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"contents":[{"role":"user","parts":[{"text":"Hello"}]}]}'
```

## CLI & HTTP Reference

| CLI Command | Description |
|---|---|
| `lcb init-config` | Write a starter `broker.yaml` with `0600` permissions. |
| `lcb add-profile <name>` | Generate a 32-byte capability token (shown once) and store its SHA-256 hash. |
| `lcb revoke-profile <name>` | Disable a profile in config. |
| `lcb status` | Display configured profiles, limits, and active status. |
| `lcb serve` | Start the FastAPI server strictly on `127.0.0.1` (or `::1`). |

## Documentation

- [Concept & Use Cases](docs/01-CONCEPT.md)
- [Software Architecture](docs/02-ARCHITECTURE.md)
- [Build Specification](docs/03-BUILD-SPEC.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Support & Donations

If you find this project helpful and want to support ongoing open-source work:

- **Cash / Card (GitHub Sponsors):** [https://github.com/sponsors/michaelrapoport](https://github.com/sponsors/michaelrapoport)
- **Crypto:**
  - **Bitcoin (BTC):** `19ZDZWMcUYhwPaHSft7ghB1cuYctBA4VYS`
  - **Ethereum (ETH):** `0xEa467B363C4169eE5FcF2878afA2a97Bd75CB915`
  - **Solana (SOL):** `HwPfCHhCJPXCuTjYYBPqJFSX5TdsREhbCSkUjYdj1Vxq`
  - **Tezos (XTZ):** `tz1bWf2GpN49cxUujBs2rDd852bbDgjKbWWo`

## Author & License

- **Author:** **Michael Rapoport** — [michaelrapoport@gmail.com](mailto:michaelrapoport@gmail.com) · [github.com/michaelrapoport](https://github.com/michaelrapoport)
- **License:** [MIT License](LICENSE) — Copyright (c) 2026 Michael Rapoport
