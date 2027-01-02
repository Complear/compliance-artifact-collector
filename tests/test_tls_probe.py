import io
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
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


def _server(crt, key, low, high, groups, ciphers="ALL"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    ctx.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version, ctx.maximum_version = low, high
    ctx.set_groups(groups)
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
        cls.legacy = _server(*old, V.TLSv1, V.TLSv1_2, "x25519:secp256r1")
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
        self.assertNotIn("tlsGroups", suite(legacy, "1.0"))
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
            return real() if version is None else ("rsa",) if ciphers else ("ctx", version, tuple(groups or ()))

        def handshake(ep, ctx, read, wrong_curve=None):
            if ctx[0] != "ctx":
                return ctx[0] == "verify" or None
            _, version, groups = ctx
            if not groups:
                return ("ECDHE-ECDSA-AES128-GCM-SHA256", b"der") if version == "TLSv1_2" else None
            if groups == ("x25519",):  # a P-256 certificate, with only x25519 offered
                return wrong_curve
            return groups[0] if groups[0] in ("x25519", "secp256r1") else None

        with mock.patch.object(t, "_context", context), mock.patch.object(t, "_handshake", handshake), \
                mock.patch.object(t, "_leaf_context", lambda der, v: ("leaf",)), \
                mock.patch.object(t, "_verify_context", lambda ep, v: ("verify",)):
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
