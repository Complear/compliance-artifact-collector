import argparse
import json
import os
import sys
from pathlib import Path

import jsonschema

from cac import collect as c


def main(argv=None):
    p = argparse.ArgumentParser(prog="cac", description=c.__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="command", required=True)
    col = sub.add_parser("collect", help="build a conformity record from product.json")
    col.add_argument("config")
    col.add_argument("--out", required=True)
    col.add_argument("--sign-key", help="cosign private key; writes <out>.bundle")
    col.add_argument("--transparency-log", action="store_true",
                     help="also record the signature in the public Sigstore log (off by default)")
    val = sub.add_parser("validate", help="check a conformity record against the schema")
    val.add_argument("record")
    push = sub.add_parser("push", help="send a record and test reports to Complear (COMPLEAR_URL, COMPLEAR_UPLOAD_KEY,"
                                       " COMPLEAR_TEST_RESULTS_KEY)")
    push.add_argument("record", nargs="?")
    push.add_argument("--test-results", action="append", default=[], metavar="REPORT",
                      help="a JUnit XML or CTRF JSON report; repeatable. One Result per test case on the Design"
                           " Verification it names. The run comes from CAC_RUN_ID (or GitHub Actions / GitLab CI)")
    tls = sub.add_parser("tls-probe", help="the TLS versions, groups and certificate each listed server accepts, as a"
                                           " CBOM for \"cbom\" in product.json (Python 3.15+)")
    tls.add_argument("endpoints", help='a JSON list of {"host", "port", "sni", "ca_file"}; only host is required')
    tls.add_argument("--out", required=True)
    a = p.parse_args(argv)

    if a.command == "tls-probe":
        return _tls_probe(a.endpoints, a.out)

    if a.command == "push":
        return _push(a.record, a.test_results)

    if a.command == "validate":
        try:
            jsonschema.validate(json.loads(Path(a.record).read_text()), c.SCHEMA, format_checker=jsonschema.FormatChecker())
        except jsonschema.ValidationError as exc:
            print(f"invalid: {exc.message}", file=sys.stderr)
            return 1
        print("valid")
        return 0

    config_path = Path(a.config)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        record, warnings = c.collect(json.loads(config_path.read_text()), base=config_path.parent,
                                     cbom_out=f"{out}.cbom.cdx.json")
    except (ValueError, KeyError, jsonschema.ValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    out.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
    scoped = ", ".join(f"{s['framework']['key']} {len(s['clauses'])} clauses" + (f" (tier {s['tier']})" if "tier" in s else "")
                       for s in record["scopes"])
    print(f"{out}: {len(record['artefacts'])} artefacts; {scoped}")
    if a.sign_key:
        try:
            print(f"signed: {c.sign(out, a.sign_key, a.transparency_log)}")
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
    return 0


def _tls_probe(endpoints, out):
    if sys.version_info < (3, 15):
        print(f"error: tls-probe needs Python 3.15 or later (SSLContext.set_groups); this is {sys.version.split()[0]}",
              file=sys.stderr)
        return 1
    from cac import tls_probe

    try:
        doc = tls_probe.run(endpoints, out)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    props = doc["metadata"].get("properties", [])
    for kind in ("unreachable", "unverified"):
        for prop in props:
            if prop["name"] == f"complear:tls:{kind}":
                print(f"warning: {prop['value']}: {'not reachable' if kind == 'unreachable' else 'certificate not verified'}",
                      file=sys.stderr)
    protocols = sum(1 for comp in doc["components"] if comp["cryptoProperties"]["assetType"] == "protocol")
    print(f"{out}: {protocols} TLS versions accepted across the reachable endpoints")
    return 0


def _push(record, reports):
    """The record with COMPLEAR_UPLOAD_KEY, each report with COMPLEAR_TEST_RESULTS_KEY (a key per
    purpose). Prints the record's reply alone, as before, or {"record", "test_results"} with reports."""
    url = os.environ.get("COMPLEAR_URL")
    need = ["COMPLEAR_URL"] + (["COMPLEAR_UPLOAD_KEY"] if record else []) + (["COMPLEAR_TEST_RESULTS_KEY"] if reports else [])
    missing = [n for n in need if not os.environ.get(n)]
    if not record and not reports:
        missing = ["a record or --test-results"]
    run = c.ci_run()
    if reports and not run["run_id"]:
        missing.append("CAC_RUN_ID (outside GitHub Actions and GitLab CI)")
    if missing:
        print(f"error: set {', '.join(missing)}", file=sys.stderr)
        return 1
    ok, out = True, {}
    if record:
        status, out["record"] = c.push(record, url, os.environ["COMPLEAR_UPLOAD_KEY"])
        ok = status == 200
    if reports:
        out["test_results"] = []
        for report in reports:
            status, body = c.push_test_results(report, url, os.environ["COMPLEAR_TEST_RESULTS_KEY"], run)
            ok = ok and status == 200
            out["test_results"].append({"report": report, **body})
    print(json.dumps(out if reports else out["record"], indent=2, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
