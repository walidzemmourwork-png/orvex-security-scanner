import unittest

from orvexscan.checks.headers import analyze_headers

GOOD = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
]


def ids(headers, https=True):
    return {f.id for f in analyze_headers(headers, https)}


def with_header(name, value):
    return [h for h in GOOD if h[0] != name] + [(name, value)]


class HeaderTests(unittest.TestCase):
    def test_hardened_response_has_no_findings(self):
        self.assertEqual(ids(GOOD), set())

    def test_empty_response_reports_each_missing_control(self):
        self.assertEqual(
            ids([]), {"HDR-HSTS-MISSING", "HDR-CSP-MISSING", "HDR-NOSNIFF", "HDR-REFERRER", "HDR-FRAMING", "HDR-PERMISSIONS"}
        )

    def test_hsts_is_not_expected_over_http(self):
        self.assertNotIn("HDR-HSTS-MISSING", ids([], https=False))

    def test_weak_hsts(self):
        self.assertIn("HDR-HSTS-SHORT", ids(with_header("Strict-Transport-Security", "max-age=60; includeSubDomains")))
        self.assertIn("HDR-HSTS-SUBDOMAINS", ids(with_header("Strict-Transport-Security", "max-age=31536000")))

    def test_unsafe_script_sources(self):
        csp = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        self.assertLessEqual(
            {"CSP-UNSAFE-INLINE", "CSP-UNSAFE-EVAL", "CSP-WILDCARD"}, ids(with_header("Content-Security-Policy", csp))
        )

    def test_hash_or_nonce_neutralises_unsafe_inline(self):
        csp = "default-src 'self'; script-src 'unsafe-inline' 'nonce-abc'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        self.assertNotIn("CSP-UNSAFE-INLINE", ids(with_header("Content-Security-Policy", csp)))

    def test_missing_directives(self):
        found = ids(with_header("Content-Security-Policy", "img-src 'self'"))
        self.assertLessEqual({"CSP-NO-SCRIPT-RESTRICTION", "CSP-OBJECT-SRC", "CSP-BASE-URI", "HDR-FRAMING"}, found)

    def test_x_frame_options_covers_framing(self):
        headers = with_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'") + [
            ("X-Frame-Options", "DENY")
        ]
        self.assertNotIn("HDR-FRAMING", ids(headers))

    def test_cookie_flags_are_checked_per_cookie_without_leaking_values(self):
        findings = analyze_headers(
            GOOD + [("Set-Cookie", "sid=s3cretvalue; Path=/"), ("Set-Cookie", "ok=1; Secure; HttpOnly; SameSite=Lax")], True
        )
        self.assertEqual({f.id for f in findings}, {"COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE"})
        self.assertNotIn("s3cretvalue", repr(findings))

    def test_cors_wildcard_with_credentials_and_version_banner(self):
        found = ids(
            GOOD
            + [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true"), ("Server", "nginx/1.18.0")]
        )
        self.assertEqual(found, {"CORS-WILDCARD-CREDENTIALS", "HDR-VERSION-DISCLOSURE"})
