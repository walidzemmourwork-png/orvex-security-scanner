"""A deliberately weak site for trying the scanner offline. Listens on 127.0.0.1 only."""

import contextlib
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGES = {
    "/": b"<h1>Demo site with weak settings</h1>\n",
    "/.env": b"# fake value, for the demonstration only\nDEMO_API_KEY=not-a-real-key\n",
}


class DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = PAGES.get(self.path, b"not found\n")
        self.send_response_only(200 if self.path in PAGES else 404)
        self.send_header("Server", "DemoServer/1.4.2")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors *")
        self.send_header("Referrer-Policy", "unsafe-url")
        self.send_header("Set-Cookie", "session=demo; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    with ThreadingHTTPServer(("127.0.0.1", port), DemoHandler) as server:
        print(f"Demo site on http://127.0.0.1:{port}/ (Ctrl+C to stop)", flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()
