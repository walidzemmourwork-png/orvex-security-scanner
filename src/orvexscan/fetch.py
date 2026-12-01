"""Polite, bounded HTTP client: GET only, no redirects, pinned address, request budget."""

import http.client
import socket
import ssl
import time
from dataclasses import dataclass

from . import __version__
from .scope import Scope, Target

USER_AGENT = f"orvexscan/{__version__} (authorized security check)"
MAX_BYTES = 65_536


class FetchError(Exception):
    pass


class BudgetExceeded(FetchError):
    pass


@dataclass
class Response:
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")


class _PinnedConnection(http.client.HTTPConnection):
    """Connects to the validated address while keeping the host name for Host and SNI."""

    def __init__(self, target: Target, address: str, timeout: float, context: ssl.SSLContext | None):
        super().__init__(target.host, target.port, timeout=timeout)
        self._address, self._context = address, context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host) if self._context else sock


class Fetcher:
    def __init__(self, scope: Scope, delay: float = 0.5, timeout: float = 10.0, budget: int = 30):
        self.scope, self.delay, self.timeout, self.budget = scope, delay, timeout, budget
        self.count = 0
        self._last = 0.0

    def get(self, target: Target) -> Response:
        address = self.scope.resolve(target.host, target.port)
        if self.count >= self.budget:
            raise BudgetExceeded(f"request budget of {self.budget} reached")
        time.sleep(max(0.0, self._last + self.delay - time.monotonic()))
        self.count += 1
        context = ssl.create_default_context() if target.scheme == "https" else None
        connection = _PinnedConnection(target, address, self.timeout, context)
        default_port = 443 if context else 80
        host = f"[{target.host}]" if ":" in target.host else target.host
        if target.port != default_port:
            host += f":{target.port}"
        try:
            connection.request("GET", target.path, headers={"Host": host, "User-Agent": USER_AGENT, "Accept": "*/*"})
            raw = connection.getresponse()
            return Response(raw.status, raw.getheaders(), raw.read(MAX_BYTES))
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise FetchError(f"{target.url}: {exc}") from exc
        finally:
            self._last = time.monotonic()
            connection.close()
