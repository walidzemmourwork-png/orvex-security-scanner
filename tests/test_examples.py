"""The published demo report must stay reproducible."""

import contextlib
import io
import runpy
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from orvexscan.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class DemoReportTests(unittest.TestCase):
    def test_scanning_the_demo_site_reproduces_the_published_report(self):
        handler = runpy.run_path(str(EXAMPLES / "demo_site.py"))["DemoHandler"]
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}/"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([url, "--authorize", "127.0.0.1", "--allow-private", "--probe-files", "--delay", "0"])
        expected = (EXAMPLES / "demo-report.txt").read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().replace(url, "http://127.0.0.1:8765/"), expected)
