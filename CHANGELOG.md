# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-02

Initial release.

### Added

- TLS inspection: certificate validity window, days to expiry with a configurable warning window, hostname coverage, chain trust, negotiated protocol and cipher.
- Optional TLS 1.0/1.1 handshake probe (RFC 8996) that reports "not tested" when the local TLS library cannot offer those versions.
- HTTP client on `node:http` and `node:https` with manual redirect following (maximum 5), raw duplicate headers, a 256 KB body cap, and a wall-clock timeout. Only `GET` and `HEAD` are allowed.
- Plain HTTP to HTTPS redirect check and HTTPS to HTTP downgrade check.
- Redirects are followed only while they stay on the named host or its subdomains. A redirect to another site is reported and never requested.
- Header values, certificate fields, and the `security.txt` body are treated as untrusted input: control and bidirectional override characters are escaped before they reach a terminal or report.
- Security header grading: HSTS, framing protection, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and version disclosure.
- Content-Security-Policy parser and weakness analysis with `default-src` fallback, nonce, hash, and `'strict-dynamic'` handling, and multi-policy intersection.
- `Set-Cookie` audit: `Secure`, `HttpOnly`, `SameSite`, `SameSite=None` without `Secure`, and `__Secure-` / `__Host-` prefix rules. Cookie values are never recorded.
- RFC 9116 `security.txt` parser and validator, including PGP cleartext-signed files and HTML soft-404 detection.
- Passive CORS check for origin reflection, the `null` origin, and wildcard with credentials.
- Letter grade from a documented deduction table, plus per-category summaries.
- Output formats: text, JSON, Markdown, and SARIF 2.1.0 with an optional `--sarif-artifact` anchor for GitHub code scanning.
- Local demo server (`examples/demo-server.js`) with a weak and a hardened profile.
- Test suite on `node:test` and a GitHub Actions workflow for Node.js 20, 22, and 24.
