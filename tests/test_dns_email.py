import struct
import unittest

from orvexscan import dnsclient
from orvexscan.checks.email_dns import analyze_email_dns


def name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


def response(qname, qtype, rdatas, ident=7, rcode=0):
    head = struct.pack(">6H", ident, 0x8180 | rcode, 1, len(rdatas), 0, 0)
    body = name(qname) + struct.pack(">2H", qtype, 1)
    for rd in rdatas:  # answer names are compression pointers to the question
        body += b"\xc0\x0c" + struct.pack(">2HIH", qtype, 1, 60, len(rd)) + rd
    return head + body


class DnsParserTests(unittest.TestCase):
    def test_query_encodes_name_and_type(self):
        q = dnsclient.build_query("a.test", dnsclient.TXT, 7)
        self.assertEqual(q[:2], b"\x00\x07")
        self.assertTrue(q.endswith(name("a.test") + b"\x00\x10\x00\x01"))

    def test_txt_strings_are_joined(self):
        packet = response("a.test", dnsclient.TXT, [b"\x07v=spf1 \x04-all"])
        self.assertEqual(dnsclient.parse_response(packet, "a.test", dnsclient.TXT, 7), ["v=spf1 -all"])

    def test_nxdomain_is_empty(self):
        self.assertEqual(dnsclient.parse_response(response("a.test", 16, [], rcode=3), "a.test", 16, 7), [])

    def test_rejects_spoofed_failed_and_malformed_answers(self):
        good = response("a.test", 16, [b"\x01x"])
        bad = [
            (good, "b.test", 7),
            (good, "a.test", 8),
            (response("a.test", 16, [], rcode=2), "a.test", 7),
            (good[:20], "a.test", 7),
        ]
        loop = struct.pack(">6H", 7, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c\x00\x10\x00\x01"
        for packet, qname, ident in bad + [(loop, "a.test", 7)]:
            with self.subTest(packet[-6:], qname=qname), self.assertRaises(dnsclient.DnsError):
                dnsclient.parse_response(packet, qname, 16, ident)


class EmailDnsTests(unittest.TestCase):
    def ids(self, spf, dmarc, ds=("x",)):
        return {f.id for f in analyze_email_dns(spf, dmarc, list(ds))}

    def test_strict_domain_is_clean(self):
        self.assertEqual(self.ids(["v=spf1 -all"], ["v=DMARC1; p=reject"]), set())

    def test_missing_records(self):
        self.assertEqual(self.ids(["google-site-verification=1"], [], ()), {"DNS-SPF-MISSING", "DNS-DMARC-MISSING", "DNS-DNSSEC"})

    def test_weak_policies(self):
        self.assertEqual(self.ids(["v=spf1 +all"], ["v=DMARC1; p=none"]), {"DNS-SPF-ALLOW-ALL", "DNS-DMARC-NONE"})
        self.assertEqual(self.ids(["v=spf1 ~all"], ["v=DMARC1; p=quarantine; pct=20"]), {"DNS-SPF-SOFTFAIL", "DNS-DMARC-PARTIAL"})

    def test_duplicate_spf_is_an_error(self):
        self.assertIn("DNS-SPF-MULTIPLE", self.ids(["v=spf1 -all", "v=spf1 -all"], ["v=DMARC1; p=reject"]))
