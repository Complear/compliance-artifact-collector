"""TLS probe: the versions, key-exchange groups and certificate each listed server accepts, as a
CycloneDX 1.7 CBOM that `"cbom"` in product.json can carry.

Only the endpoints in the file are probed, one at a time, with one handshake per version, one per
group on each accepted version from TLS 1.2 up, one for an RSA key transport on each accepted version
before 1.3, and two for the certificate. Nothing else is sent:
no port scan, no discovery. No key material is written, only the certificate's fingerprint,
names and dates.

Needs Python 3.15 (`SSLContext.set_groups`, `SSLSocket.group`).
"""

import hashlib
import ipaddress
import json
import socket
import ssl
import warnings
from datetime import datetime, timezone
from pathlib import Path

from cac import __version__

TIMEOUT = 5
VERSIONS = (("1.0", "TLSv1"), ("1.1", "TLSv1_1"), ("1.2", "TLSv1_2"), ("1.3", "TLSv1_3"))
# The TLS named groups (IANA names) among Complear OS's key-exchange options. ML-KEM groups exist
# in TLS 1.3 only.
GROUPS = ("secp256r1", "secp384r1", "secp521r1", "x25519", "x448", "ffdhe2048", "ffdhe3072",
          "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024")
TLS13_ONLY = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"}
NIST = ("secp256r1", "secp384r1", "secp521r1")
WRONG_CURVE = object()
# On a version's component: the RSA key size in bits, when the server accepts an RSA key transport.
RSA_TRANSPORT = "complear:tls:rsa-key-transport"
# The protocol OID cbomkit-theia gives TLS, so a probed version and a scanned one are one asset.
TLS_OID = "1.3.18.0.2.32.104"
# OpenSSL's X509_V_FLAG_NO_CHECK_TIME: read an expired certificate's dates instead of refusing it.
NO_CHECK_TIME = 0x200000
SHORT = {"commonName": "CN", "organizationName": "O", "organizationalUnitName": "OU", "countryName": "C",
         "localityName": "L", "stateOrProvinceName": "ST", "emailAddress": "emailAddress"}


class Unreachable(Exception):
    pass


def endpoints(doc, base):
    """`[{host, port, sni, ca_file}]`, only `host` required; `ca_file` is relative to the file."""
    if not isinstance(doc, list) or not doc:
        raise ValueError("endpoints: expected a non-empty list of {host, port, sni, ca_file}")
    out = []
    for i, e in enumerate(doc):
        if not isinstance(e, dict) or not isinstance(e.get("host"), str) or not e["host"].strip():
            raise ValueError(f"endpoints[{i}]: expected an object with a host")
        unknown = set(e) - {"host", "port", "sni", "ca_file"}
        if unknown:
            raise ValueError(f"endpoints[{i}]: unknown keys {', '.join(sorted(unknown))}")
        host = e["host"].strip().strip("[]").rstrip(".").lower()
        port = e.get("port", 443)
        if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
            raise ValueError(f"endpoints[{i}]: port must be a number from 1 to 65535")
        for k in ("sni", "ca_file"):
            if e.get(k) is not None and not isinstance(e[k], str):
                raise ValueError(f"endpoints[{i}].{k}: expected a string")
        ca = str((base / e["ca_file"]).resolve()) if e.get("ca_file") else None
        if ca and not Path(ca).is_file():
            raise ValueError(f"endpoints[{i}].ca_file: {e['ca_file']} not found")
        out.append({"host": host, "port": port, "sni": e.get("sni") or host, "ca_file": ca})
    return out


def address(host, port):
    """`host:port`, an IPv6 address in brackets."""
    try:
        ipaddress.IPv6Address(host)
        return f"[{host}]:{port}"
    except ValueError:
        return f"{host}:{port}"


def _context(version=None, groups=None, ciphers="ALL"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    if version:
        v = getattr(ssl.TLSVersion, version)
        with warnings.catch_warnings():  # offering TLS 1.0 and 1.1 is the point: they are what to find
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ctx.maximum_version = v
    if groups:
        ctx.set_groups(":".join(groups))
    return ctx


def _handshake(ep, ctx, read, wrong_curve=None):
    """`read(sslsocket)` after a completed handshake; None when the server refuses it, or
    `wrong_curve` when the client refused the certificate's curve. Raises Unreachable when no TCP
    connection opens."""
    try:
        sock = socket.create_connection((ep["host"], ep["port"]), timeout=TIMEOUT)
    except OSError as exc:
        raise Unreachable(str(exc)) from None
    try:
        with ctx.wrap_socket(sock, server_hostname=ep["sni"]) as s:
            return read(s)
    except ssl.SSLError as exc:
        return wrong_curve if exc.reason == "WRONG_CURVE" else None
    except OSError:
        return None
    finally:
        sock.close()


def probe(ep):
    """{versions: {"1.2": {cipher, der, groups, rsa}}, der, cert, verified}, or None when unreachable.
    `rsa` is the cipher suite and certificate of an accepted RSA key transport, else None."""
    try:
        versions = {}
        suite = lambda s: (s.cipher()[0], s.getpeercert(True))
        for name, attr in VERSIONS:
            seen = _handshake(ep, _context(attr), suite)
            if seen:
                # RSA key transport names no group: offer only its suites. TLS 1.3 has none.
                rsa = _handshake(ep, _context(attr, ciphers="kRSA"), suite) if name != "1.3" else None
                versions[name] = {"cipher": seen[0], "der": seen[1], "groups": [], "rsa": rsa}
        if not versions:
            return None
        local = set(_context().get_groups())
        for name, v in versions.items():
            if name in ("1.0", "1.1"):
                continue
            attr = dict(VERSIONS)[name]
            for g in GROUPS:
                if g in local and (name == "1.3" or g not in TLS13_ONLY):
                    got = _handshake(ep, _context(attr, [g]), lambda s: s.group(), wrong_curve=WRONG_CURVE)
                    if got is WRONG_CURVE:
                        # TLS 1.2 checks an ECDSA certificate's curve against the offered groups:
                        # offer the NIST curves after the candidate. A server that ranks the
                        # certificate's curve above the candidate hides the candidate.
                        extra = [g] + [n for n in NIST if n != g and n in local]
                        got = _handshake(ep, _context(attr, extra), lambda s: s.group())
                    if got and got.lower() == g.lower():
                        v["groups"].append(g)
        top = dict(VERSIONS)[max(versions)]
        der = versions[max(versions)]["der"]
        cert = _handshake(ep, _leaf_context(der, top), lambda s: s.getpeercert())
        verified = _handshake(ep, _verify_context(ep, top), lambda s: True) is True
    except Unreachable:
        return None
    return {"versions": versions, "der": der, "cert": cert or None, "verified": verified}


def rsa_bits(der):
    """The size of the RSA key in a certificate (RFC 5280); the standard library has no parser."""
    def tlv(i):  # the start and end of the value of the DER element at i
        n, i = der[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7F
            n, i = int.from_bytes(der[i:i + k]), i + k
        return i, i + n

    i = tlv(tlv(0)[0])[0]  # Certificate, TBSCertificate
    if der[i] == 0xA0:  # version
        i = tlv(i)[1]
    for _ in range(5):  # serialNumber, signature, issuer, validity, subject
        i = tlv(i)[1]
    key = tlv(tlv(i)[0])[1]  # SubjectPublicKeyInfo: past its algorithm, the key as a BIT STRING
    start, end = tlv(tlv(tlv(key)[0] + 1)[0])  # past its unused-bits byte, RSAPublicKey: the modulus
    return int.from_bytes(der[start:end]).bit_length()


def _leaf_context(der, version):
    """Trusts the leaf itself, so `getpeercert()` gives its names and dates without a parser."""
    ctx = _context(version)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=der)
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN | NO_CHECK_TIME
    return ctx


def _verify_context(ep, version):
    """The system store plus the endpoint's `ca_file`, checking the name against `sni`."""
    ctx = _context(version)
    ctx.check_hostname, ctx.verify_mode = True, ssl.CERT_REQUIRED
    ctx.load_default_certs()
    if ep["ca_file"]:
        ctx.load_verify_locations(cafile=ep["ca_file"])
    return ctx


def _name(rdns):
    return ", ".join(f"{SHORT.get(k, k)} = {v}" for rdn in rdns for k, v in rdn)


def _date(text):
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _suite_ids():
    return {c["name"]: c["id"] & 0xFFFF for c in _context().get_ciphers()}


def cbom(eps, results):
    """A CycloneDX 1.7 document in a stable order: an unchanged server gives an identical file."""
    ids, certs, protocols, unreachable, unverified = _suite_ids(), {}, [], [], []
    for ep, r in zip(eps, results):
        where = address(ep["host"], ep["port"])
        if r is None:
            unreachable.append(where)
            continue
        if not r["verified"]:
            unverified.append(where)
        fp = hashlib.sha256(r["der"]).hexdigest()
        cn = next((v for rdn in (r["cert"] or {}).get("subject", ()) for k, v in rdn if k == "commonName"), ep["sni"])
        ref = f"crypto/certificate/{cn}@sha256:{fp}"
        cert = certs.setdefault(ref, _certificate(ref, cn, fp, r["cert"]))
        cert["evidence"]["occurrences"].append({"location": f"tls://{where}"})
        for version, v in sorted(r["versions"].items()):
            suites = [_suite(v["cipher"], ids)]
            if v["groups"]:
                suites[0]["tlsGroups"] = v["groups"]
            if v["rsa"] and v["rsa"][0] != v["cipher"]:
                suites.append(_suite(v["rsa"][0], ids))
            protocol = {
                "type": "cryptographic-asset", "name": f"TLSv{version}", "bom-ref": f"crypto/protocol/tls@{version}#{where}",
                "cryptoProperties": {"assetType": "protocol", "oid": TLS_OID, "protocolProperties": {
                    "type": "tls", "version": version, "cipherSuites": suites, "cryptoRefArray": [ref]}},
                "evidence": {"occurrences": [{"location": f"tls://{where}"}]}}
            if v["rsa"]:
                # CycloneDX has no field for a key exchange without a group.
                protocol["properties"] = [{"name": RSA_TRANSPORT, "value": str(rsa_bits(v["rsa"][1]))}]
            protocols.append(protocol)
    for c in certs.values():
        c["evidence"]["occurrences"].sort(key=lambda o: o["location"])
    props = [{"name": "complear:tls:unreachable", "value": w} for w in sorted(unreachable)]
    props += [{"name": "complear:tls:unverified", "value": w} for w in sorted(unverified)]
    metadata = {"tools": {"components": [{"type": "application", "name": "compliance-artifact-collector",
                                          "version": __version__}]}}
    if props:
        metadata["properties"] = props
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "metadata": metadata,
            "components": [certs[k] for k in sorted(certs)] + sorted(protocols, key=lambda p: p["bom-ref"])}


def _suite(name, ids):
    suite = {"name": name}
    if name in ids:
        suite["identifiers"] = [f"0x{ids[name] >> 8:02X}", f"0x{ids[name] & 0xFF:02X}"]
    return suite


def _certificate(ref, cn, fp, details):
    props = {"certificateFormat": "X.509", "fingerprint": {"alg": "SHA-256", "content": fp}}
    if details:
        props.update({"subjectName": _name(details["subject"]), "issuerName": _name(details["issuer"]),
                      "serialNumber": details["serialNumber"], "notValidBefore": _date(details["notBefore"]),
                      "notValidAfter": _date(details["notAfter"])})
    return {"type": "cryptographic-asset", "name": cn, "bom-ref": ref,
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": props},
            "evidence": {"occurrences": []}}


def run(path, out):
    """Probe every endpoint in `path` and write the CBOM to `out`; returns the document."""
    path = Path(path)
    eps = endpoints(json.loads(path.read_text()), path.parent)
    doc = cbom(eps, [probe(ep) for ep in eps])
    Path(out).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    return doc
