# Architecture

## Data flow

`cli` parses the target and builds a `Scope`; `scanner.scan` runs the checks through a `Fetcher`;
`report` renders the findings as text, JSON or SARIF.

| Module | Responsibility | Network |
|---|---|---|
| `cli.py` | options, exit codes, writing the report | no |
| `scope.py` | authorization list, URL parsing, address validation | name resolution |
| `fetch.py` | GET requests: pinned address, delay, request budget, size limit | HTTP |
| `dnsclient.py` | TXT and DS queries with response validation | DNS |
| `scanner.py` | order of the checks, redirects, notes on what was not checked | through the above |
| `checks/` | turn observed data into `Finding` objects | only `tls.py` |
| `report.py` | output formats, control-character filtering | no |

Analysis functions take plain data (headers, records, bytes), so most tests need no network.

## Threat model

The operator is trusted. The scanned server, its DNS answers and its redirects are not.

| Risk | Control |
|---|---|
| Scanning a host without permission | exact `--authorize` list, checked before every request and redirect |
| Server-side request forgery through DNS or redirects | non-public addresses refused by default; connection pinned to the validated address |
| Hostile input stalling the scanner | body capped at 64 KiB, linear-time patterns, at most 32 CSP values, 3 redirects, 30 requests |
| Hostile input crashing the scanner | malformed values become findings or notes; regression tests in `tests/test_hostile_input.py` |
| Terminal escape sequences in remote data | non-printable characters replaced in text and SARIF output |
| Secrets copied into reports | cookie values and file contents are never stored |
| Spoofed DNS answers | random query ID and question matching; DNSSEC signatures are **not** validated |

Known gaps are listed under "Limitations" in the README.

## Adding a check

1. Write a failing test with the smallest input that should (and should not) produce the finding.
2. Add the logic to the matching module in `checks/`, returning a `Finding` with a stable ID.
3. If it needs a request, add it to `scanner.py` through the `Fetcher`, and record a note when it cannot run.
4. Update the README table and the changelog. If the demo report changes, regenerate it.
