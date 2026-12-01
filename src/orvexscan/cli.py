import argparse
import sys
from pathlib import Path

from . import __version__
from .fetch import Fetcher, FetchError
from .findings import SEVERITIES
from .report import RENDERERS
from .scanner import scan
from .scope import ResolveError, Scope, ScopeError, parse_target

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_NETWORK = 0, 1, 2, 3
MAX_SECONDS = 3600.0


def _delay(text: str) -> float:
    value = float(text)
    if not 0 <= value <= MAX_SECONDS:  # also rejects nan
        raise argparse.ArgumentTypeError(f"expected 0 to {MAX_SECONDS:g} seconds")
    return value


def _timeout(text: str) -> float:
    value = _delay(text)
    if value == 0:
        raise argparse.ArgumentTypeError("the timeout must be greater than 0")
    return value


def _emit(report: str, path: Path | None) -> None:
    if path:
        path.write_text(report, encoding="utf-8")
        return
    # Remote text may not fit the console encoding (legacy Windows code pages, C locale).
    encoding = sys.stdout.encoding or "utf-8"
    sys.stdout.write(report.encode(encoding, "replace").decode(encoding))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="orvexscan",
        description="Low-impact security configuration checks.",
        epilog="Only scan systems you own or have written permission to test.",
    )
    p.add_argument("target", help="URL or host name")
    p.add_argument(
        "--authorize",
        action="append",
        required=True,
        metavar="HOST",
        help="host you are allowed to test (repeatable, exact match)",
    )
    p.add_argument("--allow-private", action="store_true", help="allow loopback and private addresses (your own lab)")
    p.add_argument("--probe-files", action="store_true", help="also request a few sensitive file paths")
    p.add_argument("--dns-domain", metavar="DOMAIN", help="check SPF, DMARC and DNSSEC for this authorized domain")
    p.add_argument("--resolver", metavar="IP", help="DNS server for --dns-domain")
    p.add_argument("--delay", type=_delay, default=0.5, help="seconds between requests (default 0.5)")
    p.add_argument("--timeout", type=_timeout, default=10.0, help="seconds per network operation (default 10)")
    p.add_argument("--format", choices=sorted(RENDERERS), default="text")
    p.add_argument("-o", "--output", type=Path)
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if a finding has at least this severity")
    p.add_argument("--version", action="version", version=__version__)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        target = parse_target(args.target)
        scope = Scope(args.authorize, allow_private=args.allow_private)
        scope.check_host(target.host)
        if args.dns_domain:
            scope.check_host(args.dns_domain)
        fetcher = Fetcher(scope, delay=args.delay, timeout=args.timeout)
        result = scan(fetcher, target, args.probe_files, args.resolver, args.dns_domain)
    except ScopeError as exc:
        print(f"orvexscan: refused: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (FetchError, ResolveError) as exc:
        print(f"orvexscan: network error: {exc}", file=sys.stderr)
        return EXIT_NETWORK
    output = RENDERERS[args.format](result.url, result.findings, result.notes, fetcher.count)
    try:
        _emit(output, args.output)
    except OSError as exc:
        print(f"orvexscan: cannot write the report: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) >= threshold for f in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK
