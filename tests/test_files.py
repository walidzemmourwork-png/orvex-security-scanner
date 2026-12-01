import datetime as dt
import unittest

from orvexscan.checks.exposure import PROBES, exposed
from orvexscan.checks.securitytxt import analyze_securitytxt
from orvexscan.checks.tls import analyze_tls

NOW = dt.datetime(2026, 12, 1, tzinfo=dt.UTC)


class SecurityTxtTests(unittest.TestCase):
    def ids(self, body, status=200, ctype="text/plain; charset=utf-8"):
        return {f.id for f in analyze_securitytxt(status, ctype, body, NOW)}

    def test_valid_file(self):
        self.assertEqual(self.ids("Contact: mailto:s@a.test\nExpires: 2027-06-01T00:00:00Z\n"), set())

    def test_missing_or_html_page(self):
        self.assertEqual(self.ids("", status=404), {"SECTXT-MISSING"})
        self.assertEqual(self.ids("<html>", ctype="text/html"), {"SECTXT-MISSING"})

    def test_required_fields_and_expiry(self):
        self.assertEqual(self.ids("# empty\n"), {"SECTXT-CONTACT", "SECTXT-EXPIRES"})
        self.assertEqual(self.ids("Contact: mailto:s@a.test\nExpires: 2026-01-01T00:00:00Z"), {"SECTXT-EXPIRED"})
        self.assertEqual(self.ids("Contact: mailto:s@a.test\nExpires: soon"), {"SECTXT-EXPIRES"})


class TlsTests(unittest.TestCase):
    def ids(self, **kw):
        base = {"verify_error": None, "not_after": NOW + dt.timedelta(days=90), "legacy": {"TLSv1": False, "TLSv1.1": False}}
        return {f.id for f in analyze_tls(now=NOW, **{**base, **kw})}

    def test_healthy(self):
        self.assertEqual(self.ids(), set())

    def test_problems(self):
        self.assertEqual(self.ids(verify_error="self signed", not_after=None), {"TLS-CERT-INVALID"})
        self.assertEqual(self.ids(not_after=NOW + dt.timedelta(days=5)), {"TLS-CERT-EXPIRING"})
        self.assertEqual(self.ids(legacy={"TLSv1": True, "TLSv1.1": False}), {"TLS-LEGACY"})

    def test_untestable_protocol_is_reported_not_assumed_safe(self):
        self.assertEqual(self.ids(legacy={"TLSv1": None, "TLSv1.1": False}), {"TLS-LEGACY-UNTESTED"})


class ExposureTests(unittest.TestCase):
    def test_only_real_content_counts(self):
        self.assertTrue(exposed("/.git/HEAD", 200, b"ref: refs/heads/main\n"))
        self.assertTrue(exposed("/.env", 200, b"# c\nAPI_KEY=abc\n"))
        for path in PROBES:
            with self.subTest(path):
                self.assertFalse(exposed(path, 200, b"<!doctype html><title>SPA</title>\nA=1"))
                self.assertFalse(exposed(path, 403, b"ref: refs/heads/main"))
