import io
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from cac import collect as c
from cac.__main__ import main

NEW_ENOUGH = sys.version_info >= (3, 15)
if NEW_ENOUGH:
    from cac import tls_probe as t


P256 = ("ec", "-pkeyopt", "ec_paramgen_curve:P-256")


def _cert(tmp, name, *extra, key_type=P256):
    key, crt = tmp / f"{name}.key", tmp / f"{name}.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", *key_type, "-nodes",
                    "-keyout", key, "-out", crt, *extra], check=True, capture_output=True)
    return crt, key


def _server(crt, key, low, high, groups, ciphers="ALL", dh=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    ctx.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version, ctx.maximum_version = low, high
    ctx.set_groups(groups)
    if dh:
        ctx.load_dh_params(dh)
    sock = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(conn, server_side=True).close()
            except (ssl.SSLError, OSError):
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return sock


@unittest.skipUnless(NEW_ENOUGH and shutil.which("openssl"), "needs Python 3.15 and the openssl command")
class TlsProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        old = _cert(cls.tmp, "old", "-subj", "/CN=old.test/O=Acme", "-not_before", "20200101000000Z",
                    "-not_after", "20200201000000Z")
        good = _cert(cls.tmp, "good", "-subj", "/CN=localhost", "-days", "2", "-addext", "subjectAltName=DNS:localhost")
        V = ssl.TLSVersion
        cls.legacy = _server(*old, V.TLSv1, V.TLSv1_2, "x25519:secp256r1", "ALL:!aNULL")
        cls.modern = _server(*good, V.TLSv1_3, V.TLSv1_3, "X25519MLKEM768:x25519")
        closed = socket.create_server(("127.0.0.1", 0))
        cls.closed_port = closed.getsockname()[1]
        closed.close()
        (cls.tmp / "endpoints.json").write_text(json.dumps([
            {"host": "127.0.0.1", "port": cls.legacy.getsockname()[1]},
            {"host": "127.0.0.1", "port": cls.modern.getsockname()[1], "sni": "localhost", "ca_file": "good.pem"},
            {"host": "127.0.0.1", "port": cls.closed_port},
        ]))

    @classmethod
    def tearDownClass(cls):
        cls.legacy.close()
        cls.modern.close()
        shutil.rmtree(cls.tmp)

    def probe(self):
        out = self.tmp / "tls.cdx.json"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["tls-probe", str(self.tmp / "endpoints.json"), "--out", str(out)]), 0)
        return json.loads(out.read_text()), out.read_bytes(), err.getvalue()

    def test_versions_groups_certificates_and_unreachable(self):
        doc, _, err = self.probe()
        legacy, modern = (f"127.0.0.1:{s.getsockname()[1]}" for s in (self.legacy, self.modern))
        protocols = {(p["evidence"]["occurrences"][0]["location"], p["cryptoProperties"]["protocolProperties"]["version"]):
                     p for p in doc["components"] if p["cryptoProperties"]["assetType"] == "protocol"}
        self.assertEqual(sorted(protocols), sorted([(f"tls://{legacy}", v) for v in ("1.0", "1.1", "1.2")]
                                                   + [(f"tls://{modern}", "1.3")]))
        suite = lambda where, v: protocols[(f"tls://{where}", v)]["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]
        self.assertEqual(suite(legacy, "1.2")["tlsGroups"], ["secp256r1", "x25519"])
        self.assertEqual(suite(legacy, "1.0")["tlsGroups"], ["secp256r1", "x25519"])
        self.assertEqual(suite(modern, "1.3")["tlsGroups"], ["x25519", "X25519MLKEM768"])
        self.assertEqual(len(suite(modern, "1.3")["identifiers"]), 2)
        self.assertEqual(protocols[(f"tls://{modern}", "1.3")]["name"], "TLSv1.3")

        certs = {x["name"]: x for x in doc["components"] if x["cryptoProperties"]["assetType"] == "certificate"}
        expired = certs["old.test"]["cryptoProperties"]["certificateProperties"]
        self.assertEqual((expired["subjectName"], expired["notValidAfter"]), ("CN = old.test, O = Acme", "2020-02-01T00:00:00Z"))
        self.assertEqual(expired["fingerprint"]["alg"], "SHA-256")
        self.assertEqual(certs["localhost"]["evidence"]["occurrences"], [{"location": f"tls://{modern}"}])

        props = {(p["name"], p["value"]) for p in doc["metadata"]["properties"]}
        self.assertEqual(props, {("complear:tls:unreachable", f"127.0.0.1:{self.closed_port}"),
                                 ("complear:tls:unverified", legacy)})
        self.assertIn("not reachable", err)

    def test_rsa_key_transport_and_its_key_size(self):
        V = ssl.TLSVersion
        cases = [("only", 2048, V.TLSv1_2, "kRSA", "2048"), ("beside", 3072, V.TLSv1_3, "ECDHE:kRSA", "3072"),
                 ("without", 2048, V.TLSv1_2, "ECDHE", None)]
        for name, bits, high, ciphers, expected in cases:
            with self.subTest(name):
                crt, key = _cert(self.tmp, name, "-subj", f"/CN={name}.test", key_type=(f"rsa:{bits}",))
                server = _server(crt, key, V.TLSv1_2, high, "x25519", ciphers)
                ep = {"host": "127.0.0.1", "port": server.getsockname()[1], "sni": "x", "ca_file": None}
                doc = t.cbom([ep], [t.probe(ep)])
                server.close()
                found = {p["cryptoProperties"]["protocolProperties"]["version"]: p for p in doc["components"]
                         if p["cryptoProperties"]["assetType"] == "protocol"}
                props = [{"name": "complear:tls:rsa-key-transport", "value": expected}] if expected else None
                self.assertEqual(found["1.2"].get("properties"), props)
                suites = found["1.2"]["cryptoProperties"]["protocolProperties"]["cipherSuites"]
                self.assertEqual(len(suites), 2 if name == "beside" else 1)
                self.assertEqual(suites[0].get("tlsGroups"), None if name == "only" else ["x25519"])
                if high == V.TLSv1_3:
                    self.assertNotIn("properties", found["1.3"])

    def found(self, server):
        """The protocol components of one server by version, its socket closed."""
        ep = {"host": "127.0.0.1", "port": server.getsockname()[1], "sni": "x", "ca_file": None}
        doc = t.cbom([ep], [t.probe(ep)])
        server.close()
        return {p["cryptoProperties"]["protocolProperties"]["version"]: p for p in doc["components"]
                if p["cryptoProperties"]["assetType"] == "protocol"}

    def test_diffie_hellman_with_the_servers_own_prime(self):
        V = ssl.TLSVersion
        crt, key = _cert(self.tmp, "dh", "-subj", "/CN=dh.test", key_type=("rsa:2048",))
        for bits, ciphers in ((1024, "kDHE"), (2048, "ECDHE:kDHE")):
            with self.subTest(bits):
                own = self.tmp / f"dh{bits}.pem"
                subprocess.run(["openssl", "dhparam", "-dsaparam", "-out", own, str(bits)], check=True, capture_output=True)
                found = self.found(_server(crt, key, V.TLSv1, V.TLSv1_3, "x25519", ciphers, own))
                for v in ("1.0", "1.1", "1.2"):
                    self.assertEqual(found[v]["properties"], [{"name": "complear:tls:dh-key-exchange", "value": str(bits)}])
                    suites = found[v]["cryptoProperties"]["protocolProperties"]["cipherSuites"]
                    self.assertTrue(any(s["name"].startswith("DHE-RSA") for s in suites))
                    self.assertEqual(suites[0].get("tlsGroups"), None if ciphers == "kDHE" else ["x25519"])
                self.assertNotIn("properties", found["1.3"])
        # The same exchange with a standard prime is its named group too.
        standard = self.tmp / "ffdhe.pem"
        subprocess.run(["openssl", "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048",
                        "-out", standard], check=True, capture_output=True)
        named = self.found(_server(crt, key, V.TLSv1_2, V.TLSv1_2, "x25519:ffdhe2048", "kDHE", standard))["1.2"]
        self.assertEqual(named["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]["tlsGroups"], ["ffdhe2048"])
        self.assertEqual(named["properties"][0]["value"], "2048")
        without = self.found(_server(crt, key, V.TLSv1_2, V.TLSv1_2, "x25519", "ECDHE"))
        self.assertNotIn("properties", without["1.2"])

    def test_a_prime_openssl_refuses_is_still_found(self):
        crt, key = _cert(self.tmp, "weak", "-subj", "/CN=weak.test", "-addext", "subjectAltName=DNS:weak.test", key_type=("rsa:2048",))
        der = ssl.PEM_cert_to_DER_cert(crt.read_text())
        u = lambda n, size: n.to_bytes(size)
        message = lambda kind, body: u(kind, 1) + u(len(body), 3) + body
        record = lambda kind, body: u(kind, 1) + b"\x03\x03" + u(len(body), 2) + body
        prime, one = u(1 << 767 | 1, 96), b"\x00\x01\x02"
        flight = (message(2, b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x33\x00" + b"\x00\x05\xff\x01\x00\x01\x00")
                  + message(11, u(len(der) + 3, 3) + u(len(der), 3) + der)
                  + message(12, u(96, 2) + prime + one + b"\x00\x60" + bytes(95) + b"\x04" + b"\x04\x01\x01\x00" + bytes(256))
                  + message(14, b""))
        real = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        real.load_cert_chain(crt, key)
        real.maximum_version = ssl.TLSVersion.TLSv1_2
        real.set_groups("x25519")
        sock = socket.create_server(("127.0.0.1", 0))

        def serve():  # a TLS 1.2 server that prefers a 768-bit prime: OpenSSL serves none
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                with conn:
                    hello = conn.recv(65536, socket.MSG_PEEK).ljust(48, b"\0")
                    suites = hello[46 + hello[43]:][:int.from_bytes(hello[44 + hello[43]:46 + hello[43]])]
                    if hello[9:11] == b"\x03\x03" and b"\x00\x33" in [suites[i:i + 2] for i in range(0, len(suites), 2)]:
                        # A warning first, and the message split over two records.
                        conn.sendall(record(21, b"\x01\x70") + record(22, flight[:900]) + record(22, flight[900:]))
                        conn.recv(65536)
                        conn.recv(65536)
                    elif others:
                        try:
                            real.wrap_socket(conn, server_side=True).close()
                        except OSError:
                            pass

        threading.Thread(target=serve, daemon=True).start()
        ep = {"host": "127.0.0.1", "port": sock.getsockname()[1], "sni": "weak.test", "ca_file": str(crt)}
        for others in (False, True):  # whether it also accepts another key exchange
            with self.subTest(others=others):
                r = t.probe(ep)
                self.assertEqual(list(r["versions"]), ["1.2"])
                self.assertEqual(r["versions"]["1.2"]["groups"], ["x25519"] if others else [])
                self.assertEqual(r["verified"], others)
                protocol = t.cbom([ep], [r])["components"][-1]
                self.assertEqual(protocol["properties"], [{"name": "complear:tls:dh-key-exchange", "value": "768"}])
        sock.close()

    def test_a_hostile_server_neither_stops_the_run_nor_holds_it(self):
        def serve(sock, reply):
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                with conn:
                    try:
                        conn.recv(65536)
                        reply(conn)
                    except OSError:
                        pass

        def trickle(conn):  # a record of 16,000 bytes that never ends
            conn.sendall(b"\x16\x03\x03\x3e\x80")
            while True:
                conn.sendall(b"\x00")
                time.sleep(0.02)

        body = lambda kind, b: bytes((kind,)) + len(b).to_bytes(3) + b
        flight = (body(2, b"\x03\x03" + bytes(32) + b"\x00\x00\x33\x00") + body(11, b"\0\0\x07\0\0\x04junk")
                  + body(12, b"\x00\x60" + b"\xff" * 96))
        broken = lambda conn: conn.sendall(b"\x16\x03\x03" + len(flight).to_bytes(2) + flight)
        for reply in (trickle, broken):
            with self.subTest(reply=reply), mock.patch.object(t, "TIMEOUT", 0.2):
                sock = socket.create_server(("127.0.0.1", 0))
                threading.Thread(target=serve, args=(sock, reply), daemon=True).start()
                ep = {"host": "127.0.0.1", "port": sock.getsockname()[1], "sni": "x", "ca_file": None}
                started = time.monotonic()
                self.assertIsNone(t._dh(ep, "1.2", "TLSv1_2"))
                self.assertLess(time.monotonic() - started, 5)
                if reply is broken:
                    self.assertIsNone(t.probe(ep))
                sock.close()

    def test_a_suite_the_server_prefers_hides_no_curve(self):
        V = ssl.TLSVersion
        crt, key = _cert(self.tmp, "order", "-subj", "/CN=order.test", key_type=("rsa:2048",))
        for ciphers in ("AES128-SHA:ECDHE-RSA-AES128-SHA", "AECDH-AES128-SHA:ECDHE-RSA-AES128-SHA"):
            with self.subTest(ciphers):
                found = self.found(_server(crt, key, V.TLSv1_2, V.TLSv1_2, "x25519", ciphers))
                suites = found["1.2"]["cryptoProperties"]["protocolProperties"]["cipherSuites"]
                self.assertEqual(suites[0]["tlsGroups"], ["x25519"])

    def test_same_servers_give_the_same_bytes_and_the_collector_carries_them(self):
        _, first, _ = self.probe()
        _, second, _ = self.probe()
        self.assertEqual(first, second)
        artefact = c.cbom_artefact("tls.cdx.json", self.tmp)
        self.assertEqual((artefact["data"]["spec_version"], artefact["data"]["assets"]), ("1.7", 6))


@unittest.skipUnless(NEW_ENOUGH, "needs Python 3.15")
class EndpointsTest(unittest.TestCase):
    def test_normalizes_and_refuses(self):
        eps = t.endpoints([{"host": "API.Example.TEST."}, {"host": "[::1]", "port": 8443}], Path("."))
        self.assertEqual([(e["host"], e["port"], e["sni"]) for e in eps],
                         [("api.example.test", 443, "api.example.test"), ("::1", 8443, "::1")])
        self.assertEqual(t.address("::1", 8443), "[::1]:8443")
        for bad in ([], [{"port": 443}], [{"host": "a", "port": 0}], [{"host": "a", "port": True}], [{"host": "a", "x": 1}],
                    [{"host": "a", "ca_file": "missing.pem"}]):
            with self.assertRaises(ValueError):
                t.endpoints(bad, Path("."))


@unittest.skipUnless(NEW_ENOUGH, "needs Python 3.15")
class WrongCurveTest(unittest.TestCase):
    def test_tls12_retries_a_group_the_certificate_curve_refused(self):
        real = t._context

        def context(version=None, groups=None, ciphers=None):
            return real() if version is None else ("other",) if ciphers and not groups else ("ctx", version, tuple(groups or ()))

        def handshake(ep, ctx, read):
            if ctx[0] != "ctx":
                return ctx[0] == "verify" or None
            _, version, groups = ctx
            if not groups:
                return ("ECDHE-ECDSA-AES128-GCM-SHA256", b"der") if version == "TLSv1_2" else None
            if groups == ("x25519",):  # a P-256 certificate, with only x25519 offered
                return None
            return groups[0] if groups[0] in ("x25519", "secp256r1") else None

        with mock.patch.object(t, "_context", context), mock.patch.object(t, "_handshake", handshake), \
                mock.patch.object(t, "_dh", lambda *_: None), \
                mock.patch.object(t, "_leaf_context", lambda der, *_: ("leaf",)), \
                mock.patch.object(t, "_verify_context", lambda ep, *_: ("verify",)):
            r = t.probe({"host": "h", "port": 443, "sni": "h", "ca_file": None})
        self.assertEqual(r["versions"]["1.2"]["groups"], ["secp256r1", "x25519"])
        self.assertTrue(r["verified"])


class OldPythonTest(unittest.TestCase):
    def test_refuses_below_315(self):
        with mock.patch.object(sys, "version_info", (3, 12, 0)), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["tls-probe", "endpoints.json", "--out", "x.json"]), 1)
        self.assertIn("Python 3.15", err.getvalue())


if __name__ == "__main__":
    unittest.main()
