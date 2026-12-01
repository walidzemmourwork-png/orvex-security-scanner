"""Authorization boundary: only listed hosts, and only the address that was validated."""

import ipaddress
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

Resolver = Callable[[str, int], list[str]]
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class ScopeError(Exception):
    """The request would leave the authorized scope."""


class ResolveError(Exception):
    """The host name could not be resolved."""


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path: str

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        port = "" if self.port == default else f":{self.port}"
        return f"{self.scheme}://{host}{port}{self.path}"


def normalise_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"invalid host name: {host}") from exc


def parse_target(raw: str) -> Target:
    try:
        parts = urlsplit(raw if "://" in raw else f"https://{raw}")
        port = parts.port
    except ValueError as exc:
        raise ScopeError(f"invalid URL: {exc}") from exc
    if parts.scheme not in ("http", "https"):
        raise ScopeError(f"unsupported scheme: {parts.scheme}")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("credentials in the URL are not accepted")
    if not parts.hostname:
        raise ScopeError("the URL has no host")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return Target(parts.scheme, normalise_host(parts.hostname), port or (443 if parts.scheme == "https" else 80), path)


def system_resolver(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise ResolveError(f"cannot resolve {host}: {exc}") from exc
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is None and ip in NAT64:
            embedded = ipaddress.IPv4Address(ip.packed[-4:])
        ip = embedded or ip
    return ip.is_global and not ip.is_multicast


class Scope:
    def __init__(self, hosts: Iterable[str], allow_private: bool = False, resolver: Resolver = system_resolver):
        self.hosts = {normalise_host(h) for h in hosts if h.strip()}
        if not self.hosts:
            raise ScopeError("no authorized host was given")
        self.allow_private = allow_private
        self._resolver = resolver

    def check_host(self, host: str) -> None:
        if normalise_host(host) not in self.hosts:
            raise ScopeError(f"{host} is not in the authorized host list")

    def resolve(self, host: str, port: int) -> str:
        """Return the address to connect to. Callers must connect to it, not resolve again."""
        self.check_host(host)
        addresses = self._resolver(host, port)
        if not addresses:
            raise ResolveError(f"no address for {host}")
        if not self.allow_private and not all(_is_public(a) for a in addresses):
            raise ScopeError(f"{host} resolves to a non-public address (use --allow-private for your own lab)")
        return addresses[0]
