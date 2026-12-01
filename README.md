# ORVEX Security Scanner

[![CI](https://github.com/walidzemmourwork-png/orvex-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/walidzemmourwork-png/orvex-security-scanner/actions/workflows/ci.yml)

Low-impact security configuration checks for websites **you own or are explicitly authorized to test**.
Python 3.11+, no runtime dependencies. CI runs on Linux, macOS and Windows.

> Status: 0.3.0, early release. A clean report is not proof that a site is secure.

## Install

```sh
git clone https://github.com/walidzemmourwork-png/orvex-security-scanner
cd orvex-security-scanner
pip install .
```

## Try it offline

Start the deliberately weak demo site (it listens on your machine only):

```sh
python examples/demo_site.py
```

In a second terminal:

```sh
orvexscan http://127.0.0.1:8765/ --authorize 127.0.0.1 --allow-private --probe-files
```

The output matches [`examples/demo-report.txt`](examples/demo-report.txt); a test keeps it that way.
Reports for two local vulnerable labs are described in [`examples/`](examples/README.md).

## Scan a site you own

```sh
orvexscan https://example.org --authorize example.org --dns-domain example.org
```

Replace `example.org` with your own domain.

## Safety model
- `--authorize HOST` is mandatory and matched exactly; subdomains are separate. It covers every port of that host.
- Non-public addresses are refused unless `--allow-private` is set. The scanner connects to the address it validated.
- GET requests only, spaced by `--delay`, capped at 30. TLS probing adds three handshakes.
- Redirects outside the authorized hosts, or from HTTPS to HTTP, are not followed.
- Cookie values and file contents are never written to reports.
- Sensitive-file probing is off unless `--probe-files` is given.
- Answers from the scanned server are treated as hostile input (see [architecture](docs/architecture.md)).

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
Exit codes: `0` completed, `1` threshold reached, `2` refused or bad usage (including an unwritable report), `3` network error.
SARIF output validates against the 2.1.0 schema; upload to GitHub code scanning is untested.

## Platform notes
- Windows has no `/etc/resolv.conf`: pass `--resolver IP` together with `--dns-domain`.
- Legacy TLS probing depends on the local OpenSSL build. When it cannot negotiate old versions the report says so.
- Characters your console cannot display are printed as `?`. Use `-o FILE` for a UTF-8 report.

## Limitations
- Reads response headers of one page only and ignores `<meta>` policies and `Content-Security-Policy-Report-Only`.
- At most 32 distinct Content-Security-Policy values are evaluated.
- `--timeout` applies to each network operation, so a server that answers very slowly can prolong a scan.
- Only the first validated address of a host is used.
- No crawling, authentication, injection testing or vulnerability exploitation; DKIM is not checked.

## Development
```sh
pip install -e .
python -m unittest
```
Tests use only local throwaway servers. CI runs them with Python 3.11 to 3.14,
then ruff, mypy (strict) and bandit. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Authorship
Developed with substantial AI assistance: see [AI-ASSISTANCE.md](AI-ASSISTANCE.md). MIT licence.
