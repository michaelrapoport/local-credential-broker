# Security Policy

## Reporting a Vulnerability

Please report security issues privately rather than filing a public issue:

- **Email:** [michaelrapoport@gmail.com](mailto:michaelrapoport@gmail.com)
- **GitHub:** [Private Security Advisories](https://github.com/michaelrapoport/local-credential-broker/security/advisories)

## Security Model

- Strictly binds to loopback addresses (`127.0.0.1` or `::1`) and rejects non-loopback configuration at startup.
- Stores local client capability tokens strictly as SHA-256 hex digests, verified in constant time.
- Uses Google Cloud IAM Credentials (`generateAccessToken`) to mint short-lived tokens (`60s–3600s`) without exposing refresh tokens or service account private keys to downstream tools.
- Enforces strict Google API hostname allowlisting in the reverse proxy to prevent SSRF.
- Redacts `Bearer`, `ya29.`, `AIza`, and `1//` tokens from audit logs.
