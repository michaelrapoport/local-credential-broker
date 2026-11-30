# Contributing to `local-credential-broker`

Thank you for contributing to `local-credential-broker`!

## Development Setup

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m pytest -v
```

On Windows PowerShell:

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -v
```

## Guidelines

1. Preserve strict loopback binding (`127.0.0.1` / `::1` only).
2. Store only SHA-256 hashes of local client capability tokens; compare with `hmac.compare_digest`.
3. Preserve SSRF host allowlisting in `broker/proxy.py` and secret redaction in `broker/audit.py`.
4. Add `pytest` / `respx` unit tests for all new policy, vending, or proxy behavior.

## Maintainer

- **Michael Rapoport** — [michaelrapoport@gmail.com](mailto:michaelrapoport@gmail.com) · [GitHub](https://github.com/michaelrapoport)
