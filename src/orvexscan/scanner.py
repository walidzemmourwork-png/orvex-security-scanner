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
        except (ScopeError, ValueError):  # ValueError: urljoin rejects some URLs
            result.findings.append(
                Finding(
                    "SCOPE-REDIRECT",
                    "info",
                    "Redirect not followed (out of scope or not a valid URL)",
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


def _check_https_redirect(fetcher: Fetcher, final: Target, result: Result) -> None:
    if final.scheme == "http":
        result.findings.append(Finding("HTTP-PLAINTEXT", "medium", "Content is served without TLS", "Serve the site over HTTPS."))
        return
    if final.port != 443:
        return
    try:
        plain = fetcher.get(Target("http", final.host, 80, "/"))
    except (FetchError, ScopeError, ResolveError) as exc:
        result.notes.append(f"HTTP to HTTPS redirect: {exc}")
        return
    if not plain.header("location").lower().startswith("https://"):
        result.findings.append(
            Finding("HTTP-NO-REDIRECT", "medium", "HTTP does not redirect to HTTPS", "Answer with 301 to https://.")
        )


def _check_securitytxt(fetcher: Fetcher, final: Target, result: Result, now: dt.datetime) -> None:
    try:
        _, response = _landing_page(fetcher, replace(final, path="/.well-known/security.txt"), result)
    except FetchError as exc:
        result.notes.append(f"security.txt: {exc}")
        return
    body = response.body.decode("utf-8", "replace")
    result.findings += analyze_securitytxt(response.status, response.header("content-type"), body, now)


def _check_exposed_files(fetcher: Fetcher, final: Target, result: Result) -> None:
    for path in PROBES:
        try:
            probe = fetcher.get(replace(final, path=path))
        except FetchError as exc:
            result.notes.append(f"file probe {path}: {exc}")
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


def _check_email_dns(domain: str, resolver: str | None, result: Result) -> None:
    try:
        server = resolver or dnsclient.system_nameserver()
        result.findings += analyze_email_dns(
            dnsclient.query(domain, dnsclient.TXT, server),
            dnsclient.query(f"_dmarc.{domain}", dnsclient.TXT, server),
            dnsclient.query(domain, dnsclient.DS, server),
        )
    except dnsclient.DnsError as exc:
        result.notes.append(f"DNS: {exc}")


def scan(
    fetcher: Fetcher, target: Target, probe_files: bool = False, resolver: str | None = None, dns_domain: str | None = None
) -> Result:
    result = Result(target.url)
    now = dt.datetime.now(dt.UTC)

    if target.scheme == "https" and not _check_tls(fetcher, target, result, now):
        return result

    final, response = _landing_page(fetcher, target, result)
    if final.scheme == "https" and (final.host, final.port) != (target.host, target.port):
        _check_tls(fetcher, final, result, now)
    result.findings += analyze_headers(response.headers, final.scheme == "https")
    if response.status >= 300:
        result.notes.append(f"headers were read from an HTTP {response.status} response")

    _check_https_redirect(fetcher, final, result)
    _check_securitytxt(fetcher, final, result, now)
    if probe_files:
        _check_exposed_files(fetcher, final, result)
    else:
        result.notes.append("exposed files (enable with --probe-files)")
    if dns_domain:
        _check_email_dns(dns_domain, resolver, result)
    else:
        result.notes.append("e-mail DNS and DNSSEC (enable with --dns-domain)")
    return result
