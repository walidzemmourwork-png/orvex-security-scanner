# ORVEX Security Scanner

Low-impact security configuration checks for websites **you own or are explicitly authorized to test**.
Python 3.11+, no runtime dependencies.

> Status: 0.2.0, early release. A clean report is not proof that a site is secure.

## Install and run

```sh
pip install .
orvexscan https://example.org --authorize example.org --dns-domain example.org
```

## Safety model
- `--authorize HOST` is mandatory and matched exactly; subdomains are separate. It covers every port of that host.
- Non-public addresses are refused unless `--allow-private` is set. The scanner connects to the address it validated.
- GET requests only, spaced by `--delay`, capped at 30. TLS probing adds three handshakes.
- Redirects outside the authorized hosts, or from HTTPS to HTTP, are not followed.
- Cookie values and file contents are never written to reports.
- Sensitive-file probing is off unless `--probe-files` is given.

## What it checks
| Area | Checks |
|---|---|
| TLS | certificate validity and expiry, TLS 1.0/1.1 acceptance (reports "untested" when it cannot tell) |
| HTTP | HTTPS redirect, HSTS, CSP weaknesses, framing, nosniff, referrer and permissions policy, cookie flags, wildcard CORS with credentials, version banners |
| DNS (`--dns-domain`) | SPF, DMARC, DNSSEC delegation; sends queries to your system resolver or `--resolver` |
| Disclosure | `security.txt` (RFC 9116) |
| Files (`--probe-files`) | `/.git/HEAD`, `/.env`, `/.DS_Store`, `/backup.zip`, `/server-status`, matched by content |

## Output
`--format text|json|sarif`, `-o FILE`. `--fail-on low|medium|high` for CI.
Exit codes: `0` completed, `1` threshold reached, `2` refused or bad usage, `3` network error.
SARIF output validates against the 2.1.0 schema; upload to GitHub code scanning is untested.

## Limitations
Reads response headers of one page only and ignores `<meta>` policies;
no crawling, authentication, injection testing or vulnerability exploitation; DKIM is not checked.

## Development
```sh
PYTHONPATH=src python3 -m unittest
```
Tests use only local throwaway servers and run on Python 3.11 to 3.14. Sample reports for local vulnerable labs are in `examples/`.

## Authorship
Developed with substantial AI assistance: see [AI-ASSISTANCE.md](AI-ASSISTANCE.md). MIT licence.
