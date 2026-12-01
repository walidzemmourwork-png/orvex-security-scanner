"""End-to-end against a throwaway server on 127.0.0.1."""

import contextlib
import io
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from orvexscan.cli import main

SEEN: list[tuple[str, str]] = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        SEEN.append((self.command, self.path))
        if self.path == "/out":
            self.send_response(302)
            self.send_header("Location", "http://out-of-scope.test/")
            self.end_headers()
            return
        if self.path == "/accent":
            self.send_response_only(200)
            self.send_header("Server", "Caf\xe9/1.2")
            self.end_headers()
            return
        body = b"API_KEY=do-not-print-me\n" if self.path == "/.env" else b"hello"
        status = 200 if self.path in ("/", "/.env") else 404
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body)


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_cli(self, *args):
        SEEN.clear()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def scan(self, path="/", *extra):
        return self.run_cli(self.url + path, "--authorize", "127.0.0.1", "--allow-private", "--delay", "0", *extra)

    def test_refuses_unauthorized_target_without_sending_anything(self):
        code, _, err = self.run_cli(self.url, "--authorize", "other.test", "--allow-private")
        self.assertEqual((code, SEEN), (2, []))
        self.assertIn("not in the authorized", err)

    def test_authorization_is_mandatory(self):
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli(self.url)
        self.assertEqual(ctx.exception.code, 2)

    def test_loopback_needs_allow_private(self):
        code, _, _ = self.run_cli(self.url, "--authorize", "127.0.0.1")
        self.assertEqual((code, SEEN), (2, []))

    def test_json_report_and_fail_threshold(self):
        code, out, _ = self.scan("/", "--format", "json", "--fail-on", "medium")
        report = json.loads(out)
        self.assertEqual(code, 1)
        self.assertIn("HDR-CSP-MISSING", {f["id"] for f in report["findings"]})
        self.assertNotIn(("GET", "/.env"), SEEN)  # file probing is opt-in

    def test_probe_finds_env_file_without_printing_secrets(self):
        _, out, _ = self.scan("/", "--probe-files", "--format", "json")
        self.assertIn("FILE-EXPOSED", {f["id"] for f in json.loads(out)["findings"]})
        self.assertNotIn("do-not-print-me", out)

    def test_out_of_scope_redirect_is_not_followed(self):
        code, out, _ = self.scan("/out", "--format", "json")
        self.assertIn("SCOPE-REDIRECT", {f["id"] for f in json.loads(out)["findings"]})
        self.assertEqual(code, 0)

    def test_sarif_shape(self):
        _, out, _ = self.scan("/", "--format", "sarif")
        sarif = json.loads(out)
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual({r["ruleId"] for r in run["results"]}, {r["id"] for r in run["tool"]["driver"]["rules"]})

    def test_text_report_names_target_and_severity(self):
        code, out, _ = self.scan()
        self.assertEqual(code, 0)
        self.assertIn(self.url, out)
        self.assertIn("MEDIUM", out)

    def test_text_report_survives_a_console_that_cannot_encode_remote_text(self):
        raw = io.BytesIO()
        console = io.TextIOWrapper(raw, encoding="ascii")
        args = [self.url + "/accent", "--authorize", "127.0.0.1", "--allow-private", "--delay", "0"]
        with contextlib.redirect_stdout(console):
            code = main(args)
        console.flush()
        self.assertEqual(code, 0)
        self.assertIn(b"Caf?/1.2", raw.getvalue())

    def test_unwritable_output_file_exits_2_with_a_message(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _, err = self.scan("/", "-o", str(Path(folder, "missing", "report.txt")))
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)

    def test_impossible_timing_options_are_rejected_before_any_request(self):
        for option, value in (
            ("--timeout", "-1"),
            ("--timeout", "0"),
            ("--timeout", "nan"),
            ("--delay", "inf"),
            ("--delay", "-1"),
        ):
            with self.subTest(option=option, value=value):
                with self.assertRaises(SystemExit) as ctx:
                    self.scan("/", option, value)
                self.assertEqual((ctx.exception.code, SEEN), (2, []))

    def test_unreachable_target_exits_3(self):
        code, _, _ = self.run_cli("http://127.0.0.1:1", "--authorize", "127.0.0.1", "--allow-private", "--delay", "0")
        self.assertEqual(code, 3)
