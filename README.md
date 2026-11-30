![local-credential-broker banner](assets/banner.png)

# local-credential-broker

**A local loopback (`127.0.0.1`) Google Cloud credential-vending daemon and auth-injecting Vertex AI / Gemini reverse proxy.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python >= 3.11](https://img.shields.io/badge/Python-%3E%3D3.11-3776AB.svg)](https://www.python.org/)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa.svg)](https://github.com/sponsors/michaelrapoport)

`local-credential-broker` keeps your primary Google Cloud credentials inside one isolated local process and hands downstream scripts, containers, and AI coding agents either **short-lived IAM access tokens** or an **auth-injecting streaming proxy**—so untrusted or experimental local tools never touch refresh tokens, service account private keys, or API keys.

---

## What Makes It Different

- **Least-Privilege Local Blast Radius:** Downstream tools authenticate with revocable local capability tokens stored strictly as SHA-256 digests and verified with `hmac.compare_digest`.
- **Two Complementary Modes in One Daemon:** Vend short-lived (`60s–3600s`) IAM impersonated access tokens via `POST /v1/tokens`, or proxy Vertex AI / Gemini calls directly with upstream auth headers injected and stripped transparently.
- **Built-In Policy, SSRF Guard, and Kill Switch:** Enforces scope subsets, Vertex model allowlists, request-size caps, sliding-window RPM limits, strict Google hostname allowlisting, redacted JSONL audit logs, and instant per-profile cache eviction.

## Key Capabilities

- **Loopback-Only Enforcement:** Refuses startup on non-loopback bind hosts (`127.0.0.1` and `::1` only).
- **Per-Key Async Lock Cache:** Deduplicates concurrent IAM `generateAccessToken` calls and refreshes 60 seconds ahead of token expiry.
- **SSE Streaming Reverse Proxy:** Streams Vertex AI and Gemini Developer API responses without buffering whole payloads.
- **Secret-Redacted Audit Trail:** Appends structured JSONL events while stripping `Bearer`, `ya29.`, `AIza`, and `1//` tokens.

## Tech Stack

- **Backend & Proxy:** Python `>=3.11`, `FastAPI`, `Uvicorn`, `httpx` (async streaming)
- **CLI & Config:** `Typer`, `Rich`, `Pydantic v2`, `PyYAML`
- **Google Auth:** `google-auth`, `google-auth-httplib2`, IAM Credentials API (`generateAccessToken`)
- **Testing:** `pytest`, `pytest-asyncio`, `respx`

## Quick Start

```bash
git clone https://github.com/michaelrapoport/local-credential-broker.git
cd local-credential-broker
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m pytest -v
```

*(On Windows PowerShell, use `.venv\Scripts\python.exe` and `.\.venv\Scripts\lcb.exe`.)*

Initialize a `0600` config (or inspect [examples/broker.example.yaml](examples/broker.example.yaml)), register a sandboxed profile, and launch the broker:

```bash
lcb init-config --config broker.yaml
lcb add-profile sandbox-gemini --config broker.yaml \
  --sa vertex-sandbox@my-project.iam.gserviceaccount.com \
  --max-ttl 900 --rpm 30 --model gemini-2.5-flash
lcb serve --config broker.yaml
```

## Operating Modes

| Mode | Endpoint | When to Use |
|---|---|---|
| **Token Vending (`vend`)** | `POST /v1/tokens` | Tools or SDKs that need a raw short-lived GCP `access_token` (`60s–3600s`) for a target service account |
| **Auth-Injecting Proxy (`proxy`)** | `ANY /proxy/vertex/{region}/*`, `/proxy/gemini/*` | Sandboxed agents or containers that should never see any Google token at all |
| **Combined (`both`)** | Both endpoints active | Default profile mode allowing either token vending or proxied Vertex/Gemini streaming |

## Documentation

- [Concept & Use Cases](docs/01-CONCEPT.md)
- [Software Architecture](docs/02-ARCHITECTURE.md)
- [Build Specification](docs/03-BUILD-SPEC.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Support

If this project helps secure your local AI and cloud workflows, consider supporting its development:

- **GitHub Sponsors (Cash / Card):** [https://github.com/sponsors/michaelrapoport](https://github.com/sponsors/michaelrapoport)
- **Buy Me a Coffee:** [https://www.buymeacoffee.com/michaelrapoport](https://www.buymeacoffee.com/michaelrapoport)
- **Ko-fi:** [https://ko-fi.com/michaelrapoport](https://ko-fi.com/michaelrapoport)
- **Crypto:**
  - **Bitcoin (BTC):** `19ZDZWMcUYhwPaHSft7ghB1cuYctBA4VYS`
  - **Ethereum (ETH):** `0xEa467B363C4169eE5FcF2878afA2a97Bd75CB915`
  - **Solana (SOL):** `HwPfCHhCJPXCuTjYYBPqJFSX5TdsREhbCSkUjYdj1Vxq`
  - **Tezos (XTZ):** `tz1bWf2GpN49cxUujBs2rDd852bbDgjKbWWo`

## Author & License

- **Author:** **Michael Rapoport** — [michaelrapoport@gmail.com](mailto:michaelrapoport@gmail.com) · [github.com/michaelrapoport](https://github.com/michaelrapoport)
- **License:** [MIT License](LICENSE)
