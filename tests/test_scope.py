import unittest

from orvexscan.scope import Scope, ScopeError, parse_target


class ParseTargetTests(unittest.TestCase):
    def test_bare_host_defaults_to_https(self):
        t = parse_target("Example.TEST")
        self.assertEqual((t.scheme, t.host, t.port, t.path), ("https", "example.test", 443, "/"))

    def test_rejects_other_schemes_credentials_and_empty_hosts(self):
        for bad in ("ftp://a.test", "file:///etc/passwd", "https://user:pw@a.test", "https://", "https://a.test:99999"):
            with self.subTest(bad), self.assertRaises(ScopeError):
                parse_target(bad)


class ScopeTests(unittest.TestCase):
    def resolver(self, *ips):
        return lambda host, port: list(ips)

    def test_host_must_be_listed_exactly(self):
        scope = Scope(["a.test"], resolver=self.resolver("93.184.215.14"))
        self.assertEqual(scope.resolve("a.test", 443), "93.184.215.14")
        for other in ("www.a.test", "a.test.evil.test", "evil-a.test"):
            with self.subTest(other), self.assertRaises(ScopeError):
                scope.resolve(other, 443)

    def test_non_public_addresses_need_opt_in(self):
        for ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1", "0.0.0.0"):
            with self.subTest(ip), self.assertRaises(ScopeError):
                Scope(["a.test"], resolver=self.resolver(ip)).resolve("a.test", 80)
        self.assertEqual(
            Scope(["a.test"], allow_private=True, resolver=self.resolver("127.0.0.1")).resolve("a.test", 80), "127.0.0.1"
        )

    def test_one_private_answer_blocks_the_host(self):
        with self.assertRaises(ScopeError):
            Scope(["a.test"], resolver=self.resolver("93.184.215.14", "10.0.0.1")).resolve("a.test", 443)

    def test_empty_scope_is_refused(self):
        with self.assertRaises(ScopeError):
            Scope([])
