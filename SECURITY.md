# Security policy

Maintainer: Adam Johnson, Fifth & Seven. <https://fifthandseven.com/security>

## Reporting a vulnerability in surface-sentry

Email **adam@fifthandseven.com** with the subject line `surface-sentry security`.

Please include:

- the version (`surface-sentry --version`) or commit,
- your Node.js version and operating system,
- what you observed and what you expected,
- the smallest input that reproduces it (a header set, a `security.txt` body, a redirect chain, or a local server script).

Please do not open a public issue for a vulnerability before a fix is available. You will get an acknowledgment, and coordinated disclosure with credit is the default unless you prefer otherwise. This is a small open-source project maintained by one person, so no response-time guarantee and no bounty is offered.

## Supported versions

Only the latest release on the default branch receives fixes.

## In scope

Problems in this tool itself, for example:

- a crafted response (headers, body, redirect chain, certificate) that crashes the tool, hangs it past its timeout, or makes it consume unbounded memory,
- a way to make the tool send a request it is documented not to send (a method other than `GET` or `HEAD`, credentials, or requests to a host that was neither a target nor reached by a redirect from one),
- a cookie value or other sensitive response content leaking into a report,
- output injection into the Markdown or SARIF reports that could mislead a reviewer,
- a check that reports a pass for something it did not actually test.

## Out of scope

- Findings that the tool reports about a website. Those belong to the owner of that website. If you found them on a site you do not operate, use that site's own `security.txt` contact.
- False positives and false negatives in the heuristics. These are bugs, not vulnerabilities: please open a normal issue with the response headers that triggered them.

## What the tool does and does not send

surface-sentry is read-only. Per target it performs at most two TLS handshakes and a small number of sequential `GET` requests: the target URL and its redirects, `http://<host>/`, `/.well-known/security.txt` (and `/security.txt` as a fallback), and two requests carrying an `Origin` header. The full list is in the README under "What it sends".

It does not:

- send any method other than `GET` or `HEAD` (the HTTP client rejects everything else),
- send cookies, credentials, or request bodies,
- crawl links, guess paths, fuzz parameters, or attempt authentication,
- contact any third-party service, telemetry endpoint, or update server,
- store cookie values. Only cookie names, attribute flags, and value lengths are kept.

Every request carries an identifying User-Agent: `surface-sentry/<version> (+https://github.com/biblicalman1611/surface-sentry)`.

## Authorized use

Use this tool only against systems you own or have explicit permission to assess. The maintainer does not run it against third-party systems on anyone's behalf.
