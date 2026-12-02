# surface-sentry

[![CI](https://github.com/biblicalman1611/surface-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/biblicalman1611/surface-sentry/actions/workflows/ci.yml)

Read-only web, TLS, and security-hygiene posture auditor for domains you are authorized to assess.

One command checks the things an external reviewer looks at first: the TLS certificate and protocol, the security response headers, cookie flags, `security.txt`, and CORS behavior. It prints a graded report with a concrete fix for every finding, and it can emit SARIF 2.1.0 so the results land in GitHub code scanning or any other SARIF consumer.

- Node.js 20 or later. Zero dependencies, runtime or development.
- Read-only: a handful of sequential `GET` requests and at most two TLS handshakes per target.
- Output as text, JSON, Markdown, or SARIF 2.1.0.
- Usable as a CLI or as a library with injectable network functions.

Author: Adam Johnson, Fifth & Seven. <https://fifthandseven.com/security>

## Authorized use only

Run this tool only against systems you own or have explicit permission to assess. It is a defensive hygiene checker, not a scanner: it does not crawl, fuzz, brute force, attempt authentication, or send any payload. See [What it sends](#what-it-sends) for the exact request list.

## Install

surface-sentry is not published to the npm registry. Install it from GitHub:

```sh
npm install -g github:biblicalman1611/surface-sentry
surface-sentry --version
```

Or run it from a clone:

```sh
git clone https://github.com/biblicalman1611/surface-sentry.git
cd surface-sentry
node bin/surface-sentry.js --help
```

## Usage

```
surface-sentry [options] <target> [<target> ...]
```

A target is a URL (`https://example.com/app`) or a bare hostname (`example.com`, which is audited as `https://example.com/`).

| Option | Meaning |
| --- | --- |
| `-f, --format <fmt>` | `text` (default), `json`, `markdown`, or `sarif` |
| `-o, --output <file>` | Write the report to a file instead of stdout |
| `--fail-on <level>` | `critical`, `high` (default), `medium`, `low`, or `never` |
| `--timeout <ms>` | Per-request timeout in milliseconds (default 10000) |
| `--warn-days <n>` | Certificate expiry warning window in days (default 21) |
| `--sarif-artifact <path>` | Repository file to anchor SARIF results to (see [SARIF](#sarif-and-github-code-scanning)) |
| `--no-cors-probe` | Skip the two `Origin` header requests |
| `--no-legacy-tls-probe` | Skip the TLS 1.0/1.1 handshake attempt |
| `--no-color` | Disable ANSI color (also honors `NO_COLOR`; color is only used on a TTY) |
| `--quiet` | Suppress progress messages on stderr |
| `-V, --version` | Print the version |
| `-h, --help` | Print help |

Examples:

```sh
# Audit your own site and read the report
surface-sentry https://example.com

# Fail a pipeline on medium findings and above, keep a JSON record
surface-sentry --fail-on medium --format json --output posture.json example.com

# Several targets in one run, Markdown for a ticket or wiki
surface-sentry --format markdown example.com app.example.com
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No findings at or above the `--fail-on` level |
| 1 | At least one finding at or above the `--fail-on` level |
| 2 | Usage error, or a target could not be audited (for example the page could not be fetched) |

## Sample output

The repository ships a small local server, `examples/demo-server.js`, that binds to `127.0.0.1` and serves a deliberately weak profile and a hardened one. The output below is the real output of the tool against that server, so you can reproduce it without touching anyone's site:

```sh
node examples/demo-server.js 18787 weak &
node bin/surface-sentry.js http://127.0.0.1:18787/
```

```text
surface-sentry 0.1.0  read-only posture audit

Target:  http://127.0.0.1:18787/
Status:  HTTP 200
Grade:   F (score 0/100)
Summary: critical 0  high 5  medium 5  low 11  info 0

TLS
  skipped: target uses plain HTTP, so there is no TLS session to inspect

HTTP
  Plain HTTP: skipped (loopback target)
  security.txt: missing
  Cookies:    sessionid, theme (values are never recorded)
  CORS probe: probed

Categories
  TLS                      skipped
  HTTP transport           ok
  Security headers         7 finding(s), worst MEDIUM
  Content-Security-Policy  5 finding(s), worst HIGH
  Cookies                  6 finding(s), worst HIGH
  security.txt             1 finding(s), worst LOW
  CORS                     2 finding(s), worst HIGH

Findings (21)
  [HIGH] SS-CSP-003 CSP allows 'unsafe-inline' scripts
      'unsafe-inline' in the effective script source list lets any injected inline script or event handler run, which removes most of the XSS protection a CSP provides.
      Evidence: script-src 'self' 'unsafe-inline' 'unsafe-eval' https:
      Fix: Move inline scripts to files, or allow them individually with a per-response nonce or a hash, then remove 'unsafe-inline'.

  [HIGH] SS-CSP-005 CSP script sources allow https:
      The effective script source list contains https:, which allows script from effectively any host the attacker controls.
      Evidence: script-src 'self' 'unsafe-inline' 'unsafe-eval' https:
      Fix: List the specific script origins the site needs, or adopt a nonce-based policy with 'strict-dynamic'.

  [HIGH] SS-COOKIE-001 Cookie "sessionid" is missing the Secure attribute
      The name suggests a session or authentication cookie. Without Secure it is sent over plain HTTP, where it can be captured on the network.
      Evidence: sessionid: no Secure; no HttpOnly; no SameSite; Path=/
      Fix: Add the Secure attribute to the "sessionid" cookie.
```

Eighteen more findings follow. The complete output is in [`examples/weak-profile.output.txt`](examples/weak-profile.output.txt), and a test fails if that file or the excerpt above drifts from what the tool actually prints.

The hardened profile (`node examples/demo-server.js 18788 hardened`) produces:

```
Target:  http://127.0.0.1:18788/
Status:  HTTP 200
Grade:   A (score 100/100)
Summary: critical 0  high 0  medium 0  low 0  info 0
...
Findings (0)
  none
```

Against an HTTPS target the TLS section is filled in, for example (hostnames replaced with RFC 2606 example names):

```
TLS
  Protocol:   TLSv1.3 (TLS_AES_128_GCM_SHA256)
  Subject:    example.com
  SAN:        example.com, www.example.com
  Issuer:     YR2 (Let's Encrypt)
  Valid:      2026-10-16T13:00:51.000Z to 2027-01-14T13:00:50.000Z
  Expires in: 42 day(s)
  Trusted:    yes
  TLS 1.0/1.1: rejected by server
```

## What it checks

**TLS.** Certificate validity window and days to expiry, hostname coverage (subjectAltName, wildcard rules), chain trust against the local trust store, negotiated protocol and cipher, and whether the server still accepts a handshake capped at TLS 1.1 (deprecated by RFC 8996).

**HTTP transport.** Whether plain HTTP redirects to HTTPS, and whether an HTTPS URL ever redirects down to HTTP. The full redirect chain is recorded. Redirects are followed only while they stay on the host you named or its subdomains; a redirect to any other site is reported (SS-HTTP-003) and not requested.

**Security headers.** `Strict-Transport-Security` (RFC 6797 parsing including quoted `max-age`, lifetime thresholds, `includeSubDomains`, preload requirements), framing protection (`X-Frame-Options` and CSP `frame-ancestors`), `X-Content-Type-Options`, `Referrer-Policy` (last valid token wins), `Permissions-Policy`, and version disclosure through `Server`, `X-Powered-By`, and `X-AspNet-Version`.

**Content-Security-Policy.** Missing or report-only policies, `'unsafe-inline'` and `'unsafe-eval'` in the effective script source list (with `default-src` fallback), wildcard and whole-scheme script sources, unrestricted `object-src`, missing `base-uri`, and wildcard `frame-ancestors`. A nonce, hash, or `'strict-dynamic'` that neutralizes a weakness in modern browsers downgrades the finding to informational. When several policies are sent, a weakness only counts if every policy has it, because the browser enforces all of them.

**Cookies.** `Secure`, `HttpOnly`, and `SameSite` on every `Set-Cookie` line, `SameSite=None` without `Secure`, and the `__Secure-` and `__Host-` prefix rules. Severity is higher when the cookie name looks like a session or authentication cookie. Cookie values are never stored, printed, or written to any report: only names, flags, and the value length.

**security.txt (RFC 9116).** Presence at `/.well-known/security.txt` (with the legacy `/security.txt` as fallback), content type, required `Contact` and `Expires` fields, expiry (expired, expiring within 30 days, more than a year out), `Canonical` consistency, and PGP cleartext-signed files. An HTML soft-404 is treated as missing.

**CORS.** Whether an unrelated origin is reflected in `Access-Control-Allow-Origin`, with or without credentials, whether the `null` origin is allowed with credentials, and the invalid `*` plus credentials combination.

## Rules

Rule ids are stable. The table is generated from `src/rules.js` by `node scripts/rule-table.js`, and a unit test fails if this copy drifts.

<!-- rule-table:start -->
| Rule | Default severity | What it flags |
| --- | --- | --- |
| [SS-TLS-001](https://www.rfc-editor.org/rfc/rfc5280) | critical | The TLS certificate has expired. |
| [SS-TLS-002](https://www.rfc-editor.org/rfc/rfc5280) | high | The TLS certificate is not yet valid. |
| [SS-TLS-003](https://www.rfc-editor.org/rfc/rfc5280) | medium | The TLS certificate is close to expiry. |
| [SS-TLS-004](https://www.rfc-editor.org/rfc/rfc9525) | high | The TLS certificate does not cover the requested hostname. |
| [SS-TLS-005](https://www.rfc-editor.org/rfc/rfc5280) | high | The certificate chain is not trusted. |
| [SS-TLS-006](https://www.rfc-editor.org/rfc/rfc8996) | high | A deprecated TLS protocol version was negotiated. |
| [SS-TLS-007](https://www.rfc-editor.org/rfc/rfc8996) | medium | The server still accepts TLS 1.0 or TLS 1.1. |
| [SS-TLS-008](https://www.rfc-editor.org/rfc/rfc8446) | high | The TLS handshake could not be completed. |
| [SS-HTTP-001](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security) | medium | Content is served over plain HTTP without redirecting to HTTPS. |
| [SS-HTTP-002](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security) | high | An HTTPS URL redirects to plain HTTP. |
| [SS-HTTP-003](https://www.rfc-editor.org/rfc/rfc9110#section-15.4) | info | The target redirects to a different site, which was not followed. |
| [SS-HDR-001](https://www.rfc-editor.org/rfc/rfc6797) | high | Strict-Transport-Security header is missing. |
| [SS-HDR-002](https://www.rfc-editor.org/rfc/rfc6797) | medium | Strict-Transport-Security max-age is missing, zero, or too short. |
| [SS-HDR-003](https://www.rfc-editor.org/rfc/rfc6797) | low | Strict-Transport-Security lacks includeSubDomains. |
| [SS-HDR-004](https://hstspreload.org/) | low | HSTS preload directive is present but preload requirements are not met. |
| [SS-HDR-005](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options) | medium | No framing protection (X-Frame-Options or CSP frame-ancestors). |
| [SS-HDR-006](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options) | low | X-Frame-Options uses a deprecated or invalid value. |
| [SS-HDR-007](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options) | low | X-Content-Type-Options: nosniff is missing. |
| [SS-HDR-008](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy) | low | Referrer-Policy header is missing or has no valid value. |
| [SS-HDR-009](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy) | low | Referrer-Policy leaks full URLs to other origins. |
| [SS-HDR-010](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy) | low | Permissions-Policy header is missing. |
| [SS-HDR-011](https://owasp.org/www-project-secure-headers/) | low | Response headers disclose software or version details. |
| [SS-CSP-001](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy) | medium | Content-Security-Policy header is missing. |
| [SS-CSP-002](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy-Report-Only) | low | Only a report-only Content-Security-Policy is present. |
| [SS-CSP-003](https://www.w3.org/TR/CSP3/) | high | CSP allows 'unsafe-inline' scripts. |
| [SS-CSP-004](https://www.w3.org/TR/CSP3/) | medium | CSP allows 'unsafe-eval'. |
| [SS-CSP-005](https://www.w3.org/TR/CSP3/) | high | CSP script sources include a wildcard or a whole scheme. |
| [SS-CSP-006](https://www.w3.org/TR/CSP3/) | low | CSP does not restrict object-src. |
| [SS-CSP-007](https://www.w3.org/TR/CSP3/) | low | CSP does not set base-uri. |
| [SS-CSP-008](https://www.w3.org/TR/CSP3/) | medium | CSP does not restrict script sources. |
| [SS-CSP-009](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors) | medium | CSP frame-ancestors allows any origin. |
| [SS-COOKIE-001](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) | medium | Cookie is set without the Secure attribute. |
| [SS-COOKIE-002](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) | low | Cookie is set without the HttpOnly attribute. |
| [SS-COOKIE-003](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) | low | Cookie is set without an explicit SameSite attribute. |
| [SS-COOKIE-004](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) | medium | Cookie uses SameSite=None without Secure. |
| [SS-COOKIE-005](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis) | medium | Cookie name prefix requirements are not met. |
| [SS-SECTXT-001](https://www.rfc-editor.org/rfc/rfc9116) | low | No security.txt file was found. |
| [SS-SECTXT-002](https://www.rfc-editor.org/rfc/rfc9116) | low | security.txt is not served as text/plain. |
| [SS-SECTXT-003](https://www.rfc-editor.org/rfc/rfc9116) | medium | security.txt has no Contact field. |
| [SS-SECTXT-004](https://www.rfc-editor.org/rfc/rfc9116) | low | security.txt Expires field is missing, duplicated, or unparseable. |
| [SS-SECTXT-005](https://www.rfc-editor.org/rfc/rfc9116) | medium | security.txt has expired. |
| [SS-SECTXT-006](https://www.rfc-editor.org/rfc/rfc9116) | low | security.txt expires within 30 days. |
| [SS-SECTXT-007](https://www.rfc-editor.org/rfc/rfc9116) | info | security.txt Expires is more than a year away. |
| [SS-SECTXT-008](https://www.rfc-editor.org/rfc/rfc9116) | low | security.txt exists only at the legacy top-level path. |
| [SS-SECTXT-009](https://www.rfc-editor.org/rfc/rfc9116) | low | security.txt Canonical field does not match the URL it was fetched from. |
| [SS-CORS-001](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS) | high | CORS reflects an arbitrary Origin and allows credentials. |
| [SS-CORS-002](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS) | low | CORS reflects an arbitrary Origin (without credentials). |
| [SS-CORS-003](https://fetch.spec.whatwg.org/#http-cors-protocol) | medium | CORS combines a wildcard origin with credentials. |
| [SS-CORS-004](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS) | high | CORS allows the null origin with credentials. |
<!-- rule-table:end -->

Some rules adjust severity per finding. For example SS-TLS-003 is high at 7 days or fewer and medium inside the `--warn-days` window, SS-HDR-002 ranges from low to high with the `max-age` value, and SS-CSP-003 drops to info when a nonce or hash overrides `'unsafe-inline'`.

## Grading

Every target starts at 100 points. Each finding deducts a fixed amount, the score is floored at 0, and the score maps to a letter. Any critical finding caps the grade at F.

| Severity | Deduction per finding |
| --- | ---: |
| critical | 40 |
| high | 20 |
| medium | 10 |
| low | 3 |
| info | 0 |

| Grade | Score |
| --- | --- |
| A | 90 to 100 |
| B | 80 to 89 |
| C | 65 to 79 |
| D | 50 to 64 |
| F | 0 to 49, or any critical finding |

The grade is a triage aid, not a certification. It reflects only the checks listed above. A target that could not be fetched gets no grade and the run exits with code 2.

## SARIF and GitHub code scanning

`--format sarif` writes a SARIF 2.1.0 log with one rule entry per catalogue rule (id, name, descriptions, help URI, default level, and a `security-severity` property) and one result per finding. Severities map to SARIF levels as critical and high to `error`, medium to `warning`, low and info to `note`.

A network finding has no natural source file, and GitHub code scanning only displays results that point at a file in the repository. Pass `--sarif-artifact <path>` to anchor every result to a file you choose, such as the infrastructure definition of the audited site. Without the flag, results carry `logicalLocations` only, which is valid SARIF but will not show up in GitHub's code scanning views.

```yaml
name: posture
on:
  schedule:
    - cron: '17 6 * * 1'
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  surface-sentry:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
      # Pin the auditor to a commit you have reviewed.
      - run: npm install -g "github:biblicalman1611/surface-sentry#<full-commit-sha>"
      - name: Audit our own site
        run: |
          surface-sentry \
            --fail-on never \
            --format sarif \
            --sarif-artifact infra/site.tf \
            --output surface-sentry.sarif \
            https://www.example.com
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: surface-sentry.sarif
          category: surface-sentry
```

Replace `https://www.example.com` with a site you operate and `infra/site.tf` with a file that exists in your repository. For supply-chain hygiene every action above is pinned to a full commit SHA, as in this repository's own CI. Pin the tool the same way by replacing `<full-commit-sha>` with a commit of this repository that you have reviewed.

## Library usage

```js
import { audit, evaluateHeaders, renderSarif } from 'surface-sentry';

// Full audit of a site you are authorized to assess.
const result = await audit('https://example.com', { warnDays: 30 });
console.log(result.grade, result.summary);
for (const finding of result.findings) {
  console.log(finding.severity, finding.ruleId, finding.title);
}

// The evaluators are pure functions, usable without any network access,
// for example in a test that guards your own server configuration.
const { findings } = evaluateHeaders(
  { 'strict-transport-security': ['max-age=31536000; includeSubDomains'] },
  { host: 'example.com', isHttps: true },
);

// Any list of audit results can be rendered as SARIF, JSON, Markdown, or text.
const sarif = renderSarif([result], { artifact: 'infra/site.tf' });
```

`audit(target, options)` accepts `timeoutMs`, `warnDays`, `corsProbe`, `legacyTlsProbe`, and `now`, plus `request`, `inspectTls`, and `probeLegacyTls` to replace the network layer. The test suite uses those hooks so that no unit test touches the internet.

Finding shape:

```js
{
  ruleId: 'SS-HDR-001',
  severity: 'high',            // critical | high | medium | low | info
  title: 'Strict-Transport-Security header is missing',
  detail: '...',
  remediation: 'Send: Strict-Transport-Security: max-age=31536000; includeSubDomains ...',
  evidence: '...',             // optional
  location: { target: 'example.com', component: 'header:strict-transport-security' }
}
```

## What it sends

For an `https://` target on the default port, one run makes at most:

1. One TLS handshake to read the certificate and negotiated protocol. No application data is sent.
2. One TLS handshake capped at TLS 1.1 (skip with `--no-legacy-tls-probe`).
3. `GET` of the target URL, following up to 5 redirects by hand, and only while they stay on the named host or its subdomains.
4. `GET http://<host>/` to see whether plain HTTP redirects to HTTPS. Redirects are followed only while they stay on plain HTTP.
5. `GET /.well-known/security.txt`, and `GET /security.txt` only if the first is not a usable file.
6. Two `GET` requests of the final URL with an `Origin` header: `https://surface-sentry-probe.example` (a reserved RFC 2606 name that cannot be registered) and `null` (skip with `--no-cors-probe`).

Requests are sequential. The client refuses any method other than `GET` and `HEAD`, sends no cookies and no credentials, caps response bodies at 256 KB, and identifies itself:

```
User-Agent: surface-sentry/0.1.0 (+https://github.com/biblicalman1611/surface-sentry)
```

## Scope and limitations

- It audits what one unauthenticated request to one URL returns. Pages behind a login, API routes, and other paths can send different headers and cookies. Audit the URLs that matter.
- Certificate trust is judged against the trust store of the local Node.js build, and the handshake comes from your network location. Results can differ from what a browser or a client in another region sees.
- The HTTP requests in steps 3 to 6 do not validate the certificate, on purpose: certificate problems are reported by the TLS checks, and the header audit should still be able to run. Nothing sensitive is sent on those connections.
- The TLS 1.0/1.1 probe depends on the local OpenSSL build being able to offer those versions. When it cannot, the result is reported as "not tested", never as a pass. Cipher suite enumeration, certificate transparency, OCSP and revocation, and DNS (CAA, DNSSEC) are out of scope.
- The CSP analysis is a set of well-known heuristics, not a proof of safety. It does not evaluate allow-listed hosts for script gadgets or JSONP endpoints, and it reads `script-src` and `default-src` only (not `script-src-elem` or `script-src-attr`).
- "Looks like a session cookie" is a name-based heuristic. Review the severity of cookie findings with knowledge of what each cookie is for.
- The CORS check observes responses to two simple `GET` requests. It does not send preflight requests and cannot see origin allow-lists that only accept related-looking domains.
- Everything the audited server sends (header values, certificate fields, the `security.txt` body) is treated as untrusted input. Control characters and bidirectional override characters are escaped before they can reach your terminal or a rendered report.
- A clean report means these specific checks passed. It is not a penetration test and not evidence that an application is secure.

## Development

```sh
node --test                         # full suite, no dependencies to install
node examples/demo-server.js 8787   # local demo target (weak profile)
node scripts/rule-table.js          # regenerate the README rule table
```

The suite covers every evaluator with unit tests, runs integration tests against local HTTP servers on `127.0.0.1` (redirect chains, body cap, timeouts), and exercises a real TLS handshake against a local server whose throwaway self-signed certificate is generated at test time with the `openssl` CLI. That last group is skipped when `openssl` is not available. No private key is stored in this repository.

CI runs the suite on Node.js 20, 22, and 24, then runs the CLI against the demo server and checks that every output format is produced.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability in this tool.

## License

MIT. Copyright (c) 2026 Adam Johnson, Fifth & Seven. See [LICENSE](LICENSE).
