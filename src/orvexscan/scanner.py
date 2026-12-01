"""Runs the checks and records everything that could not be checked."""

import datetime as dt
from dataclasses import dataclass, field, replace
from urllib.parse import urljoin

from . import dnsclient
from .checks import tls
from .checks.email_dns import analyze_email_dns
from .checks.exposure import PROBES, exposed
from .checks.headers import analyze_headers
from .checks.securitytxt import analyze_securitytxt
from .fetch import Fetcher, FetchError, Response
from .findings import Finding
from .scope import ResolveError, ScopeError, Target, parse_target

MAX_REDIRECTS = 3


@dataclass
class Result:
    url: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _landing_page(fetcher: Fetcher, target: Target, result: Result) -> tuple[Target, Response]:
    """Follow redirects only while they stay in scope and never from HTTPS to HTTP."""
    response = fetcher.get(target)
    for _ in range(MAX_REDIRECTS):
        location = response.header("location")
        if not (300 <= response.status < 400 and location):
            break
        try:
            following = parse_target(urljoin(target.url, location))
            if target.scheme == "https" and following.scheme == "http":
                result.findings.append(
                    Finding("HTTP-DOWNGRADE", "medium", "HTTPS redirects to HTTP", "Redirect to HTTPS only.", location[:200])
                )
                break
            response = fetcher.get(following)
            target = following
        except ScopeError:
            result.findings.append(
                Finding(
                    "SCOPE-REDIRECT",
                    "info",
                    "Redirect leaves the authorized scope (not followed)",
                    "Authorize that host too if you own it.",
                    location[:200],
                )
            )
            break
    return target, response


def _check_tls(fetcher: Fetcher, target: Target, result: Result, now: dt.datetime) -> bool:
    """Returns False when the certificate is not trusted and HTTP checks cannot run."""
    address = fetcher.scope.resolve(target.host, target.port)
    try:
        error, not_after = tls.certificate(address, target.host, target.port, fetcher.timeout)
        legacy = {n: tls.accepts_version(address, target.host, target.port, v, fetcher.timeout) for n, v in tls.LEGACY.items()}
    except OSError as exc:
        raise FetchError(f"TLS connection failed: {exc}") from exc
    result.findings += tls.analyze_tls(now, error, not_after, legacy)
    if error:
        result.notes.append(f"HTTP checks of {target.host} skipped because the certificate is not trusted")
    return not error


def scan(
    fetcher: Fetcher, target: Target, probe_files: bool = False, resolver: str | None = None, dns_domain: str | None = None
) -> Result:
    result = Result(target.url)
    now = dt.datetime.now(dt.UTC)
    notes = result.notes

    if target.scheme == "https" and not _check_tls(fetcher, target, result, now):
        return result

    final, response = _landing_page(fetcher, target, result)
    if final.scheme == "https" and (final.host, final.port) != (target.host, target.port):
        _check_tls(fetcher, final, result, now)
    result.findings += analyze_headers(response.headers, final.scheme == "https")
    if response.status >= 300:
        notes.append(f"headers were read from an HTTP {response.status} response")

    if final.scheme == "http":
        result.findings.append(Finding("HTTP-PLAINTEXT", "medium", "Content is served without TLS", "Serve the site over HTTPS."))
    elif final.port == 443:
        try:
            plain = fetcher.get(Target("http", final.host, 80, "/"))
            if not plain.header("location").lower().startswith("https://"):
                result.findings.append(
                    Finding("HTTP-NO-REDIRECT", "medium", "HTTP does not redirect to HTTPS", "Answer with 301 to https://.")
                )
        except (FetchError, ScopeError, ResolveError) as exc:
            notes.append(f"HTTP to HTTPS redirect: {exc}")

    try:
        _, txt = _landing_page(fetcher, replace(final, path="/.well-known/security.txt"), result)
        result.findings += analyze_securitytxt(txt.status, txt.header("content-type"), txt.body.decode("utf-8", "replace"), now)
    except FetchError as exc:
        notes.append(f"security.txt: {exc}")

    if probe_files:
        for path in PROBES:
            try:
                probe = fetcher.get(replace(final, path=path))
            except FetchError as exc:
                notes.append(f"file probe {path}: {exc}")
                continue
            if exposed(path, probe.status, probe.body):
                result.findings.append(
                    Finding(
                        "FILE-EXPOSED",
                        "high",
                        "Sensitive file is publicly readable",
                        "Remove it, block the path and rotate any exposed secret.",
                        path,
                    )
                )
    else:
        notes.append("exposed files (enable with --probe-files)")

    if dns_domain:
        try:
            server = resolver or dnsclient.system_nameserver()
            result.findings += analyze_email_dns(
                dnsclient.query(dns_domain, dnsclient.TXT, server),
                dnsclient.query(f"_dmarc.{dns_domain}", dnsclient.TXT, server),
                dnsclient.query(dns_domain, dnsclient.DS, server),
            )
        except dnsclient.DnsError as exc:
            notes.append(f"DNS: {exc}")
    else:
        notes.append("e-mail DNS and DNSSEC (enable with --dns-domain)")
    return result
