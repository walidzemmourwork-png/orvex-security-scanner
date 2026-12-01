"""A scanned server is untrusted: its answers must not stall, crash or mislead the scanner."""

import time
import unittest

from orvexscan.checks.exposure import PROBES, exposed
from orvexscan.checks.headers import analyze_headers

from .test_headers import GOOD
from .test_regressions import FakeFetcher, run

BODY_LIMIT = 65_536


def ids(headers):
    return {f.id for f in analyze_headers(headers, True)}


class BoundedTimeTests(unittest.TestCase):
    def assert_fast(self, call):
        started = time.perf_counter()
        call()
        self.assertLess(time.perf_counter() - started, 1.0)

    def test_blank_lines_cannot_stall_the_env_probe(self):
        self.assert_fast(lambda: self.assertFalse(exposed("/.env", 200, b"\n" * 24 + b"!")))

    def test_every_probe_handles_a_full_size_hostile_body(self):
        for filler in (b"\n", b" ", b"# \n", b" \r\n", b"A"):
            for path in PROBES:
                with self.subTest(path=path, filler=filler):
                    body = (filler * BODY_LIMIT)[:BODY_LIMIT] + b"!"
                    self.assert_fast(lambda path=path, body=body: exposed(path, 200, body))

    def test_env_files_with_blank_lines_and_comments_are_still_detected(self):
        self.assertTrue(exposed("/.env", 200, b"\r\n\r\n  # comment\r\n\r\n  export API_KEY=abc\r\n"))

    def test_long_digit_runs_in_a_version_banner_are_handled_quickly(self):
        self.assert_fast(lambda: analyze_headers([("Server", "1" * 60_000)], True))


class PolicyFloodTests(unittest.TestCase):
    def test_thousands_of_policies_are_bounded(self):
        started = time.perf_counter()
        found = ids([("Content-Security-Policy", "a," * 32_000)] * 10)
        self.assertLess(time.perf_counter() - started, 1.0)
        self.assertIn("CSP-NO-SCRIPT-RESTRICTION", found)

    def test_repeating_one_policy_does_not_push_out_the_others(self):
        found = ids([("Content-Security-Policy", "img-src 'self'," * 200 + "frame-ancestors 'none'")])
        self.assertNotIn("HDR-FRAMING", found)


class MalformedValueTests(unittest.TestCase):
    def test_enormous_hsts_max_age_does_not_crash(self):
        found = ids([("Strict-Transport-Security", "max-age=" + "9" * 5000 + "; includeSubDomains")])
        self.assertFalse({"HDR-HSTS-MISSING", "HDR-HSTS-SHORT"} & found)

    def test_zero_padded_hsts_max_age_keeps_its_value(self):
        found = ids([("Strict-Transport-Security", "max-age=" + "0" * 20 + "31536000; includeSubDomains")])
        self.assertNotIn("HDR-HSTS-SHORT", found)

    def test_unparsable_redirect_location_is_reported_not_fatal(self):
        fetcher = FakeFetcher(["a.test"], {"http://a.test:8000/": (302, [("Location", "http://[broken")], b"")})
        self.assertIn("SCOPE-REDIRECT", run(fetcher, "http://a.test:8000/"))


class FramingTests(unittest.TestCase):
    def test_wildcard_frame_ancestors_does_not_protect(self):
        for source in ("*", "https:", "http:"):
            with self.subTest(source):
                self.assertIn("HDR-FRAMING", ids([("Content-Security-Policy", f"frame-ancestors {source}")]))

    def test_csp_frame_ancestors_overrides_x_frame_options(self):
        headers = [("Content-Security-Policy", "frame-ancestors *"), ("X-Frame-Options", "DENY")]
        self.assertIn("HDR-FRAMING", ids(headers))

    def test_one_restrictive_policy_among_several_protects(self):
        headers = [("Content-Security-Policy", "frame-ancestors *"), ("Content-Security-Policy", "frame-ancestors 'self'")]
        self.assertNotIn("HDR-FRAMING", ids(headers))


class ReferrerTests(unittest.TestCase):
    def test_policies_that_leak_full_urls_are_weak(self):
        for value in ("unsafe-url", "no-referrer-when-downgrade", "no-referrer, unsafe-url"):
            with self.subTest(value):
                self.assertIn("HDR-REFERRER-WEAK", ids([("Referrer-Policy", value)]))

    def test_last_recognised_value_wins(self):
        for value in ("unsafe-url, strict-origin-when-cross-origin", "no-referrer, made-up-value"):
            with self.subTest(value):
                self.assertNotIn("HDR-REFERRER-WEAK", ids([("Referrer-Policy", value)]))

    def test_strong_baseline_has_no_referrer_finding(self):
        self.assertFalse({"HDR-REFERRER", "HDR-REFERRER-WEAK"} & ids(GOOD))
