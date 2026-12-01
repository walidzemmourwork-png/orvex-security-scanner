# Changelog

## 0.3.0 (2026-12-01)

### Security
A scanned server could stall or crash the scanner. All found in self-review and covered by tests.
- Blank lines served as `/.env` caused exponential regular expression backtracking (24 lines took over 5 s).
- A long run of digits in a `Server` banner took quadratic time (about 19 s for 60,000 characters).
- Thousands of comma-separated CSP values used gigabytes of memory; at most 32 distinct policies are now read.
- A very long HSTS `max-age` or a malformed `Location` header ended the scan with a traceback.

### Fixed
- `frame-ancestors *` (or a bare scheme) was treated as clickjacking protection.
- The text report crashed on consoles that cannot encode remote text.
- An unwritable `-o` path or an impossible `--timeout` or `--delay` produced a traceback or an unclear error.

### Added
- `HDR-REFERRER-WEAK` for `unsafe-url` and `no-referrer-when-downgrade`.
- Offline demo site with a tested sample report; CI on Linux, macOS and Windows.

## 0.2.0 (2026-12-01)
- Combine multiple Content-Security-Policy values instead of reading only the first.
- Report SPF records with neither `all` nor `redirect`.
- Follow in-scope redirects for `security.txt`.
- Check TLS on the host an HTTPS redirect leads to.

## 0.1.0 (2026-12-01)
- First version.
