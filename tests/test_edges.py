import contextlib
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import unittest
import warnings
from pathlib import Path

from orvexscan import dnsclient
from orvexscan.checks import tls
from orvexscan.checks.email_dns import analyze_email_dns
from orvexscan.fetch import Fetcher
from orvexscan.scanner import scan
from orvexscan.scope import Scope, ScopeError, parse_target

from .test_dns_email import response


class HostNormalisationTests(unittest.TestCase):
    def test_international_names_become_ascii_everywhere(self):
        self.assertEqual(parse_target("https://bücher.test/").host, "xn--bcher-kva.test")
        Scope(["bücher.test"]).check_host("xn--bcher-kva.test")

    def test_ipv6_forms_that_embed_private_ipv4_are_refused(self):
        for ip in ("64:ff9b::7f00:1", "64:ff9b::a00:1", "2002:7f00:1::1"):
            with self.subTest(ip), self.assertRaises(ScopeError):
                Scope(["a.test"], resolver=lambda h, p, ip=ip: [ip]).resolve("a.test", 443)


class SpfNeutralTests(unittest.TestCase):
    def test_neutral_all_is_weak(self):
        found = {f.id for f in analyze_email_dns(["v=spf1 ?all"], ["v=DMARC1; p=reject"], ["x"])}
        self.assertEqual(found, {"DNS-SPF-NEUTRAL"})


class DnsTransportTests(unittest.TestCase):
    def test_truncated_udp_answer_is_retried_over_tcp(self):
        tcp = socket.create_server(("127.0.0.1", 0))
        port = tcp.getsockname()[1]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", port))
        for s in (tcp, udp):
            s.settimeout(5)
            self.addCleanup(s.close)

        def serve():
            query, peer = udp.recvfrom(512)
            udp.sendto(query[:2] + struct.pack(">5H", 0x8380, 0, 0, 0, 0), peer)  # TC bit set
            connection, _ = tcp.accept()
            with connection:
                data = connection.recv(512)
                full = response("a.test", dnsclient.TXT, [b"\x02ok"], ident=struct.unpack(">H", data[2:4])[0])
                connection.sendall(struct.pack(">H", len(full)) + full)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertEqual(dnsclient.query("a.test", dnsclient.TXT, "127.0.0.1", port=port), ["ok"])
        thread.join(5)


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI needed to create a throwaway certificate")
class TlsProbeTests(unittest.TestCase):
    def serve(self, minimum):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        cert, key = Path(folder.name, "c.pem"), Path(folder.name, "k.pem")
        # Some installations point openssl at a configuration file that does not exist.
        config = Path(folder.name, "openssl.cnf")
        config.write_text("[req]\ndistinguished_name = dn\n[dn]\n", encoding="ascii")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-config",
                str(config),
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=localhost",
                "-keyout",
                str(key),
                "-out",
                str(cert),
            ],
            check=True,
            capture_output=True,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = minimum
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.load_cert_chain(cert, key)
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def loop():
            while True:
                try:
                    connection, _ = server.accept()
                except OSError:
                    return
                with contextlib.suppress(OSError), context.wrap_socket(connection, server_side=True) as wrapped:
                    wrapped.recv(1)
                connection.close()

        threading.Thread(target=loop, daemon=True).start()
        return server.getsockname()[1]

    def probe(self, port):
        return {n: tls.accepts_version("127.0.0.1", "localhost", port, v, 5) for n, v in tls.LEGACY.items()}

    def test_detects_a_server_that_accepts_old_versions(self):
        result = self.probe(self.serve(ssl.TLSVersion.TLSv1))
        if None in result.values():
            self.skipTest("local TLS library cannot speak legacy TLS")
        self.assertEqual(result, {"TLSv1": True, "TLSv1.1": True})

    def test_modern_server_is_reported_as_refusing(self):
        self.assertEqual(self.probe(self.serve(ssl.TLSVersion.TLSv1_2)), {"TLSv1": False, "TLSv1.1": False})

    def test_self_signed_certificate_is_invalid(self):
        error, expiry = tls.certificate("127.0.0.1", "localhost", self.serve(ssl.TLSVersion.TLSv1_2), 5)
        self.assertIn("self", error)
        self.assertIsNone(expiry)


class UntrustedCertificateScanTests(unittest.TestCase):
    serve = TlsProbeTests.serve

    def test_scan_stops_before_http_when_the_certificate_is_untrusted(self):
        port = self.serve(ssl.TLSVersion.TLSv1_2)
        fetcher = Fetcher(Scope(["localhost"], allow_private=True, resolver=lambda h, p: ["127.0.0.1"]), delay=0)
        result = scan(fetcher, parse_target(f"https://localhost:{port}/"))
        self.assertIn("TLS-CERT-INVALID", {f.id for f in result.findings})
        self.assertEqual(fetcher.count, 0)
