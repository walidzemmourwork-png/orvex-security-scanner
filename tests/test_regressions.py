import datetime as dt
import unittest
from unittest import mock

from orvexscan.checks import tls
from orvexscan.checks.email_dns import analyze_email_dns
from orvexscan.checks.headers import analyze_headers
from orvexscan.fetch import Response
from orvexscan.scanner import scan
from orvexscan.scope import Scope, parse_target

from .test_headers import GOOD

SECTXT = b"Contact: mailto:s@a.test\nExpires: 2099-01-01T00:00:00Z\n"


class FakeFetcher:
    """Serves canned responses by URL; everything else is a 404."""

    def __init__(self, hosts, pages):
        self.scope = Scope(hosts, resolver=lambda h, p: ["93.184.215.14"])
        self.pages, self.count, self.timeout = pages, 0, 1.0

    def get(self, target):
        self.scope.check_host(target.host)
        self.count += 1
        status, headers, body = self.pages.get(target.url, (404, [], b""))
        return Response(status, headers, body)


def run(fetcher, url, certificates=None):
    seen = certificates if certificates is not None else []

    def certificate(address, host, port, timeout):
        seen.append(host)
        return None, dt.datetime.now(dt.UTC) + dt.timedelta(days=90)

    with mock.patch.object(tls, "certificate", certificate), mock.patch.object(tls, "accepts_version", lambda *a: False):
        return {f.id for f in scan(fetcher, parse_target(url)).findings}


class MultipleCspTests(unittest.TestCase):
    def test_every_policy_is_enforced_so_a_restriction_in_any_of_them_counts(self):
        extra = [("Content-Security-Policy", "frame-ancestors 'none'")]
        for headers in (extra + GOOD, GOOD + extra, [("Content-Security-Policy", "frame-ancestors 'none', " + GOOD[1][1])]):
            with self.subTest(headers[0][1][:30]):
                found = {f.id for f in analyze_headers(headers, True)}
                self.assertFalse({i for i in found if i.startswith("CSP-") or i == "HDR-FRAMING"}, found)

    def test_weakness_shared_by_all_policies_is_still_reported(self):
        headers = [("Content-Security-Policy", "img-src 'self'"), ("Content-Security-Policy", "font-src 'self'")]
        self.assertIn("CSP-NO-SCRIPT-RESTRICTION", {f.id for f in analyze_headers(headers, True)})

    def test_a_policy_without_script_rules_does_not_hide_unsafe_scripts_in_another(self):
        headers = [
            ("Content-Security-Policy", "frame-ancestors 'none'"),
            ("Content-Security-Policy", "script-src 'unsafe-inline'"),
        ]
        self.assertIn("CSP-UNSAFE-INLINE", {f.id for f in analyze_headers(headers, True)})


class SpfDefaultTests(unittest.TestCase):
    def ids(self, record):
        return {f.id for f in analyze_email_dns([record], ["v=DMARC1; p=reject"], ["x"])}

    def test_record_without_all_or_redirect_is_neutral(self):
        self.assertEqual(self.ids("v=spf1 mx"), {"DNS-SPF-NEUTRAL"})
        self.assertEqual(self.ids("v=spf1 redirect=_spf.a.test"), set())


class RedirectTests(unittest.TestCase):
    def test_security_txt_may_redirect_within_scope(self):
        fetcher = FakeFetcher(
            ["a.test"],
            {
                "http://a.test:8000/": (200, [], b""),
                "http://a.test:8000/.well-known/security.txt": (301, [("Location", "/security.txt")], b""),
                "http://a.test:8000/security.txt": (200, [("Content-Type", "text/plain")], SECTXT),
            },
        )
        self.assertNotIn("SECTXT-MISSING", run(fetcher, "http://a.test:8000/"))

    def test_certificate_of_the_redirect_destination_is_checked(self):
        fetcher = FakeFetcher(
            ["a.test", "www.a.test"],
            {
                "https://a.test/": (301, [("Location", "https://www.a.test/")], b""),
                "https://www.a.test/": (200, GOOD, b""),
            },
        )
        hosts = []
        run(fetcher, "https://a.test/", hosts)
        self.assertEqual(hosts, ["a.test", "www.a.test"])
