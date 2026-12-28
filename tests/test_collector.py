import base64
import copy
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock
from pathlib import Path

import jsonschema

from cac import collect as c
from cac.__main__ import main

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "nodesight"
CONFIG = json.loads((EXAMPLE / "product.json").read_text())
FIXTURES = ROOT / "tests" / "fixtures"


def AI(citation):
    return {"framework": "eu_ai_act", "citation": citation}


class Reply(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def done(code, stderr=""):
    return subprocess.CompletedProcess([], code, "", stderr)


class CollectorTest(unittest.TestCase):
    def collect(self, config=CONFIG, **kw):
        return c.collect(copy.deepcopy(config), base=EXAMPLE, **kw)

    def test_example_record_is_valid_and_scoped(self):
        record, _ = self.collect()
        [ai_act] = record["scopes"]
        self.assertEqual(ai_act["tier"], "high_risk_6_1")
        self.assertIn("Art.43(3)", ai_act["clauses"])
        self.assertNotIn("Art.43(1)", ai_act["clauses"])  # Annex III route only
        # The pack's own scoping answers, as Complear records them when the framework is applied.
        self.assertTrue(ai_act["answers"]["ai_act_category"].startswith("High-risk: product"))
        self.assertEqual([a["id"] for a in record["artefacts"]],
                         ["sbom-1", "signature-1", "evaluation-1", "certificate-1", "certificate-2"])

    def test_sbom_summary_and_dataset_rule(self):
        art = c.sbom_artefact("sbom.cdx.json", EXAMPLE)
        self.assertEqual(art["data"]["models"][0]["name"], "nodesight-unet")
        self.assertEqual(art["data"]["licenses"], ["BSD-3-Clause", "MIT", "Proprietary"])
        self.assertIn(AI("Art.10(2)"), art["supports"])
        self.assertEqual(art["source"]["sha256"], c.sha256(EXAMPLE / "sbom.cdx.json"))
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "s.json").write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "x"}]}))
            self.assertNotIn(AI("Art.10(2)"), c.sbom_artefact("s.json", Path(d))["supports"])
            (Path(d) / "spdx.json").write_text(json.dumps({"spdxVersion": "SPDX-2.3"}))
            with self.assertRaises(ValueError):
                c.sbom_artefact("spdx.json", Path(d))

    def test_signature_states(self):
        image = {"ref": "r.example/x:1", "digest": "sha256:" + "a" * 64, "cosign": {"identity": "ci@x", "issuer": "https://issuer"}}
        calls = []
        ok = c.signature_artefact(image, EXAMPLE, run=lambda cmd: calls.append(cmd) or done(0), which=lambda _: "/bin/cosign")
        self.assertTrue(ok["data"]["verified"])
        self.assertEqual(calls[0][-1], "r.example/x@sha256:" + "a" * 64)  # verifies the digest, not the tag
        port = dict(image, ref="host:5000/team/x:1")
        c.signature_artefact(port, EXAMPLE, run=lambda cmd: calls.append(cmd) or done(0), which=lambda _: "/bin/cosign")
        self.assertEqual(calls[1][-1], "host:5000/team/x@sha256:" + "a" * 64)
        bad = c.signature_artefact(image, EXAMPLE, run=lambda cmd: done(1, "error: no matching signatures"), which=lambda _: "/bin/cosign")
        self.assertIs(bad["data"]["verified"], False)
        self.assertIn("no matching signatures", bad["data"]["detail"])
        missing = c.signature_artefact(image, EXAMPLE, which=lambda _: None)
        self.assertIsNone(missing["data"]["verified"])

    def test_only_a_verified_signature_is_evidence(self):
        image = {"ref": "r.example/x:1", "digest": "sha256:" + "a" * 64, "cosign": {"key": "cosign.pub"}}
        cosign = lambda _: "/bin/cosign"
        ok = c.signature_artefact(image, EXAMPLE, run=lambda cmd: done(0), which=cosign)
        self.assertEqual(ok["supports"], [AI("Art.15(5)"), AI("Art.17(1)")])
        self.assertNotIn("limitations", ok)
        bad = c.signature_artefact(image, EXAMPLE, run=lambda cmd: done(1, "error: no matching signatures"), which=cosign)
        unchecked = c.signature_artefact(image, EXAMPLE, which=lambda _: None)
        for art, words in ((bad, "failed verification (error: no matching signatures)"),
                           (unchecked, "was not checked (cosign is not installed)")):
            self.assertEqual(art["supports"], [])
            [note] = art["limitations"]
            self.assertIn(words, note)
            self.assertEqual(art["data"]["digest"], image["digest"])  # still records the image
        # In the record: no clause tag, and the limitation carries the artefact id.
        config = copy.deepcopy(CONFIG)
        config["image"]["cosign"] = {"key": "cosign.pub"}
        record, _ = self.collect(config, run=lambda cmd: done(1, "bad"), which=cosign)
        [sig] = [a for a in record["artefacts"] if a["type"] == "signature"]
        self.assertEqual(sig["supports"], [])
        self.assertTrue(any(n.startswith("signature-1: The image signature failed verification (bad)")
                            for n in record["limitations"]))
        record, _ = self.collect(config, run=lambda cmd: done(0), which=cosign)
        [sig] = [a for a in record["artefacts"] if a["type"] == "signature"]
        self.assertEqual(sig["supports"], [AI("Art.15(5)"), AI("Art.17(1)")])
        self.assertFalse(any(n.startswith("signature-1") for n in record.get("limitations", [])))

    def test_signature_kept_off_the_public_log(self):
        image = {"ref": "r.example/x:1", "digest": "sha256:" + "a" * 64, "cosign": {"key": "cosign.pub", "tlog": False}}
        calls = []
        art = c.signature_artefact(image, EXAMPLE, run=lambda cmd: calls.append(cmd) or done(0), which=lambda _: "/bin/cosign")
        self.assertIn("--insecure-ignore-tlog=true", calls[0])
        self.assertNotIn("--rekor-url", calls[0])
        self.assertEqual(calls[0][-1], "r.example/x@sha256:" + "a" * 64)
        self.assertIs(art["data"]["tlog"], False)
        jsonschema.validate(art["data"], {"$ref": "#/$defs/signature", "$defs": c.SCHEMA["$defs"]})
        # A private Rekor is consulted instead of the public one.
        image["cosign"] = {"key": "cosign.pub", "rekor_url": "https://rekor.internal.example"}
        art = c.signature_artefact(image, EXAMPLE, run=lambda cmd: calls.append(cmd) or done(0), which=lambda _: "/bin/cosign")
        self.assertEqual(calls[1][calls[1].index("--rekor-url") + 1], "https://rekor.internal.example")
        self.assertNotIn("--insecure-ignore-tlog=true", calls[1])
        self.assertEqual((art["data"]["tlog"], art["data"]["rekor_url"]), (True, "https://rekor.internal.example"))
        jsonschema.validate(art["data"], {"$ref": "#/$defs/signature", "$defs": c.SCHEMA["$defs"]})
        # The default consults the public log and says so; no check configured, nothing to say.
        image["cosign"] = {"key": "cosign.pub"}
        art = c.signature_artefact(image, EXAMPLE, run=lambda cmd: calls.append(cmd) or done(0), which=lambda _: "/bin/cosign")
        self.assertEqual(calls[2], ["cosign", "verify", "--key", str(EXAMPLE / "cosign.pub"), "r.example/x@sha256:" + "a" * 64])
        self.assertIs(art["data"]["tlog"], True)
        self.assertNotIn("tlog", c.signature_artefact(dict(image, cosign={}), EXAMPLE)["data"])

    def test_signature_options_are_validated(self):
        image = {"ref": "r.example/x:1", "digest": "sha256:" + "a" * 64}
        for cosign, message in ((["cosign.pub"], "image.cosign: expected an object"),
                                ({"key": "k", "tlog": "false"}, "image.cosign.tlog"),
                                ({"key": "k", "rekor_url": 42}, "image.cosign.rekor_url"),
                                ({"key": "k", "rekor_url": "rekor.example"}, "image.cosign.rekor_url"),
                                ({"key": "k", "tlog": False, "rekor_url": "https://rekor.example"}, "one or the other")):
            with self.subTest(cosign=cosign), self.assertRaisesRegex(ValueError, message):
                c.signature_artefact(dict(image, cosign=cosign), EXAMPLE, run=lambda cmd: done(0), which=lambda _: "/bin/cosign")

    def test_failed_signature_is_warned(self):
        config = copy.deepcopy(CONFIG)
        config["image"]["cosign"] = {"key": "cosign.pub"}
        _, warnings = self.collect(config, run=lambda cmd: done(1, "bad"), which=lambda _: "/bin/cosign")
        self.assertTrue(any("failed verification" in w for w in warnings))

    def test_benchmark_scorecard_becomes_evaluation(self):
        art = c.evaluation_artefact("scorecard.json", ROOT / "tests" / "fixtures")
        self.assertEqual(art["data"]["name"], "Compliance Draft Benchmark")
        self.assertIn(AI("Art.15(3)"), art["supports"])
        self.assertEqual(len(art["data"]["metrics"]), 3)

    def test_reader_used_without_facts_and_flagged(self):
        config = copy.deepcopy(CONFIG)
        facts = config.pop("facts")
        record, _ = self.collect(config, read=lambda text: (facts, True))
        self.assertEqual(record["scopes"][0]["method"], "reader")
        self.assertTrue(record["limitations"])

    def test_bad_facts_and_unknown_clause(self):
        config = copy.deepcopy(CONFIG)
        config["facts"]["mdr_class"] = "IV"
        with self.assertRaises(ValueError):
            self.collect(config)
        config = copy.deepcopy(CONFIG)
        config["evaluations"][0]["supports"] = ["Art.99(1)"]
        _, warnings = self.collect(config)
        self.assertTrue(any("Art.99(1)" in w for w in warnings))

    def test_cbom_is_carried_whole_and_hash_bound(self):
        config = copy.deepcopy(CONFIG)
        config["cbom"] = "../../tests/fixtures/cbomkit-theia.cdx.json"
        record, _ = self.collect(config)
        [art] = [a for a in record["artefacts"] if a["type"] == "cbom"]
        self.assertEqual(art["id"], "cbom-1")
        self.assertEqual(art["data"]["assets"], 8)
        self.assertEqual(art["data"]["spec_version"], "1.6")
        raw = base64.b64decode(art["data"]["content_base64"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), art["source"]["sha256"])
        self.assertEqual(raw, (FIXTURES / "cbomkit-theia.cdx.json").read_bytes())

    def test_cbom_with_key_material_is_refused_without_echoing_it(self):
        with self.assertRaises(ValueError) as caught:
            c.cbom_artefact("secret-key.cdx.json", FIXTURES)
        self.assertIn("key/firmware-signing", str(caught.exception))
        self.assertNotIn("TEST-ONLY", str(caught.exception))

    def test_cbom_public_key_value_is_not_a_secret(self):
        doc = json.loads((FIXTURES / "secret-key.cdx.json").read_text())
        doc["components"][1]["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] = "public-key"
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "cbom.json").write_text(json.dumps(doc))
            self.assertEqual(c.cbom_artefact("cbom.json", Path(d))["data"]["assets"], 2)

    def test_cbom_secret_check_fails_closed(self):
        material = {"type": "private-key", "value": "TEST-ONLY-SECRET"}
        cases = {
            "duplicate": '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"bom-ref": "k",'
                         ' "cryptoProperties": {"relatedCryptoMaterialProperties": %s,'
                         ' "relatedCryptoMaterialProperties": {"type": "public-key"}}}]}' % json.dumps(material),
            "not_an_object": json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                         "components": [{"bom-ref": "k", "cryptoProperties": {
                                             "relatedCryptoMaterialProperties": [material]}}]}),
            "private_as_public": json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                             "components": [{"bom-ref": "k", "cryptoProperties": {
                                                 "relatedCryptoMaterialProperties": {
                                                     "type": "public-key",
                                                     "value": "-----BEGIN PRIVATE KEY-----TEST-ONLY-SECRET"}}}]}),
        }
        with tempfile.TemporaryDirectory() as d:
            for name, text in cases.items():
                (Path(d) / name).write_text(text)
                with self.subTest(name), self.assertRaises(ValueError) as caught:
                    c.cbom_artefact(name, Path(d))
                self.assertNotIn("TEST-ONLY", str(caught.exception))

    def test_cbom_size_and_version_are_checked(self):
        with mock.patch.object(c, "CBOM_MAX_BYTES", 100), self.assertRaisesRegex(ValueError, "at most 100"):
            c.cbom_artefact("cbomkit-theia.cdx.json", FIXTURES)
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "old.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}))
            with self.assertRaisesRegex(ValueError, "1.6 or 1.7"):
                c.cbom_artefact("old.json", Path(d))

    def merge(self, *docs):
        """The merged document and its artefact, through `collect`."""
        with tempfile.TemporaryDirectory() as d:
            names = [f"{i}.cdx.json" for i in range(len(docs))]
            for name, doc in zip(names, docs):
                (Path(d) / name).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7", **doc}))
            config = {"subject": CONFIG["subject"], "frameworks": [], "cbom": names}
            (Path(d) / "out").mkdir()
            record, _ = c.collect(config, base=Path(d), cbom_out=Path(d) / "out" / "r.json.cbom.cdx.json")
            [art] = record["artefacts"]
            raw = (Path(d) / art["source"]["path"]).read_bytes()
        self.assertEqual(art["source"]["path"], "out/r.json.cbom.cdx.json")
        self.assertEqual(hashlib.sha256(raw).hexdigest(), art["source"]["sha256"])
        self.assertEqual(base64.b64decode(art["data"]["content_base64"]), raw)
        return json.loads(raw), art, record

    def test_cbom_files_merge_and_only_a_clashing_bom_ref_changes(self):
        def asset(ref, name, **crypto):
            return {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                    "cryptoProperties": {"assetType": "protocol", **crypto}}

        scan = {"components": [asset("tls", "tls"), asset("u-1", "key@u-1")]}
        probe = {"components": [asset("tls", "tls", protocolProperties={"cryptoRefArray": ["tls", "cert"]}),
                                asset("cert", "leaf")],
                 "dependencies": [{"ref": "tls", "dependsOn": ["cert"]}], "signature": {"value": "x"}}
        doc, art, _ = self.merge(scan, probe)
        self.assertEqual([x["bom-ref"] for x in doc["components"]], ["tls", "u-1", "cbom-2:tls", "cert"])
        self.assertEqual([x["name"] for x in doc["components"]], ["tls", "key@u-1", "tls", "leaf"])
        self.assertEqual(doc["components"][2]["cryptoProperties"]["protocolProperties"]["cryptoRefArray"],
                         ["cbom-2:tls", "cert"])
        self.assertEqual(doc["dependencies"], [{"ref": "cbom-2:tls", "dependsOn": ["cert"]}])
        self.assertEqual((art["data"]["assets"], art["data"]["spec_version"]), (4, "1.7"))
        self.assertNotIn("signature", doc)

    def test_merged_assets_keep_the_package_their_own_file_gave_them(self):
        def asset(ref):
            return {"type": "cryptographic-asset", "bom-ref": ref, "name": ref, "cryptoProperties": {"assetType": "algorithm"}}

        app = {"type": "application", "name": "app", "bom-ref": "app", "purl": "pkg:oci/app"}
        lib = {"type": "library", "name": "lib", "bom-ref": "lib", "purl": "pkg:generic/lib"}
        unnamed = {k: v for k, v in asset("sha").items() if k != "bom-ref"}
        scan = {"metadata": {"component": app}, "components": [asset("aes"), unnamed, lib],
                "dependencies": [{"ref": "app", "dependsOn": ["lib", "aes"]}, {"ref": "lib", "provides": ["aes"]}]}
        doc, _, _ = self.merge(scan, {"components": [asset("probed")]})
        refs = {x["name"]: x["bom-ref"] for x in doc["components"]}
        # The library comes first, so it still owns `aes`; the subject owns the rest of its own file only.
        self.assertEqual(doc["dependencies"], [{"ref": "lib", "provides": ["aes"]},
                                               {"ref": "app", "dependsOn": ["lib", "aes", refs["sha"]]}])
        self.assertIn(app, doc["components"])
        self.assertNotIn("component", doc["metadata"])

    def test_a_malformed_file_is_refused_not_a_crash(self):
        for bad in ({"metadata": [1]}, {"metadata": "x"}, {"dependencies": ["x"], "metadata": {"component": {"name": "a"}}}):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, "cannot merge"):
                self.merge({}, bad)

    def test_tls_probe_notes_become_limitations_of_the_record(self):
        props = [{"name": "complear:tls:unreachable", "value": "a.test:443"},
                 {"name": "complear:tls:unverified", "value": "b.test:443"}, {"name": "other", "value": "c"}]
        _, _, record = self.merge({}, {"metadata": {"properties": props}})
        self.assertEqual([n.split(" ")[:2] for n in record["limitations"]], [["cbom-1:", "a.test:443"], ["cbom-1:", "b.test:443"]])

    def test_a_list_of_one_is_carried_unchanged_and_a_secret_in_any_file_is_refused(self):
        config = {"subject": CONFIG["subject"], "frameworks": [], "cbom": ["cbomkit-theia.cdx.json"]}
        record, _ = c.collect(config, base=FIXTURES)
        self.assertEqual(record["artefacts"][0]["source"]["path"], "cbomkit-theia.cdx.json")
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError) as caught:
            config["cbom"].append("secret-key.cdx.json")
            c.collect(config, base=FIXTURES, cbom_out=Path(d) / "m.json")
        self.assertIn("key/firmware-signing", str(caught.exception))
        self.assertNotIn("TEST-ONLY", str(caught.exception))

    def test_schema_rejects_malformed_artefact(self):
        record, _ = self.collect()
        record["artefacts"][1]["data"]["digest"] = "latest"
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(record, c.SCHEMA)

    def test_signing_stays_off_the_public_log_by_default(self):
        calls = []
        c.sign("r.json", "k", run=lambda cmd: calls.append(cmd) or done(0), which=lambda _: "/bin/cosign")
        c.sign("r.json", "k", transparency_log=True, run=lambda cmd: calls.append(cmd) or done(0), which=lambda _: "/bin/cosign")
        self.assertIn("--tlog-upload=false", calls[0])
        self.assertNotIn("--tlog-upload=false", calls[1])

    def test_cli_writes_and_validates(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "record.json"
            self.assertEqual(main(["collect", str(EXAMPLE / "product.json"), "--out", str(out)]), 0)
            self.assertEqual(main(["validate", str(out)]), 0)

    def test_tags_name_their_framework(self):
        self.assertEqual(c.tags(["Art.15(3)", "iso42001:8.2", {"framework": "nist_ai_rmf", "citation": "MEASURE 2.5"}, "Art.15(3)"]),
                         [AI("Art.15(3)"), {"framework": "iso42001", "citation": "8.2"},
                          {"framework": "nist_ai_rmf", "citation": "MEASURE 2.5"}])

    def test_other_frameworks_are_supplied_scopes(self):
        config = copy.deepcopy(CONFIG)
        config["scopes"] = [{"framework": {"key": "iso42001", "version": "2023"}, "clauses": ["8.2", "9.1"]}]
        config["evaluations"][0]["supports"] = ["Art.15(3)", "iso42001:9.1", "nist_ai_rmf:MEASURE 2.5"]
        record, warnings = self.collect(config)
        self.assertEqual([(s["framework"]["key"], s["method"]) for s in record["scopes"]],
                         [("eu_ai_act", "facts_supplied"), ("iso42001", "supplied")])
        self.assertIn({"framework": "iso42001", "citation": "9.1"}, record["artefacts"][2]["supports"])
        self.assertEqual([w for w in warnings if "no scope" in w], ["evaluation-1 supports nist_ai_rmf, which no scope in this record covers"])
        with self.assertRaises(ValueError):
            self.collect(dict(config, frameworks=["iso42001"]))
        record, _ = self.collect(dict(config, frameworks=[]))
        self.assertEqual([s["framework"]["key"] for s in record["scopes"]], ["iso42001"])

    def test_an_ai_act_tag_must_be_an_ai_act_citation(self):
        record, _ = self.collect()
        record["artefacts"][0]["supports"] = [AI("clause 4")]
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(record, c.SCHEMA)
        record["artefacts"][0]["supports"] = [{"framework": "iso42001", "citation": "clause 4"}]
        jsonschema.validate(record, c.SCHEMA)

    def test_test_reports_become_evaluations(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "r.xml").write_text('<testsuites><testsuite><testcase name="a"/><testcase name="b"><failure/></testcase>'
                                           '<testcase name="c"><skipped/></testcase><testcase name="d"/></testsuite></testsuites>')
            (Path(d) / "r.json").write_text(json.dumps({"results": {"summary": {"tests": 10, "passed": 9, "failed": 1, "skipped": 0}}}))
            junit = c.evaluation_artefact({"junit": "r.xml", "name": "Robustness", "supports": ["Art.15(4)"]}, Path(d))
            ctrf = c.evaluation_artefact({"ctrf": "r.json", "name": "Accuracy", "tool": "AITF"}, Path(d), lang="de")
        self.assertEqual(junit["data"]["tests"], {"total": 4, "failed": 1, "skipped": 1, "passed": 2})
        self.assertEqual(junit["data"]["metrics"], [{"name": "pass_rate", "value": 0.6667, "n": 3, "higher_is_better": True}])
        self.assertEqual(junit["title"], "Robustness: 2 of 4 tests passed")
        self.assertEqual(ctrf["title"], "Accuracy: 9 von 10 Tests bestanden")
        self.assertEqual(ctrf["data"]["tool"], "AITF")

    def test_ctrf_pending_and_other_are_not_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for passed, failed, pending, other in [(2, 1, 5, 1), (0, 0, 5, 4)]:
                with self.subTest(passed=passed):
                    summary = {"tests": 10, "passed": passed, "failed": failed,
                               "skipped": 1, "pending": pending, "other": other}
                    (base / "report.json").write_text(json.dumps({"results": {"summary": summary}}))
                    config = {"subject": CONFIG["subject"], "facts": CONFIG["facts"],
                              "evaluations": [{"ctrf": "report.json", "name": "CTRF"}]}
                    record, _ = c.collect(config, base)
                    data = record["artefacts"][0]["data"]
                    self.assertEqual(data["tests"], {"total": 10, "passed": passed, "failed": failed,
                                                     "skipped": 1 + pending + other})
                    expected = ([{"name": "pass_rate", "value": 0.6667, "n": 3,
                                  "higher_is_better": True}] if passed else [])
                    self.assertEqual(data["metrics"], expected)

    def test_scorecard_limitations_survive_collection(self):
        card = json.loads((ROOT / "tests/fixtures/scorecard.json").read_text())
        config = {"subject": CONFIG["subject"], "evaluations": ["scorecard.json"]}
        record, _ = c.collect(config, ROOT / "tests/fixtures", read=lambda _: (CONFIG["facts"], True))
        self.assertIn("Facts were extracted by a language model", record["limitations"][0])
        self.assertIn("evaluation-1: " + card["limitations"], record["limitations"])
        self.assertNotIn("limitations", record["artefacts"][0])

    def test_titles_follow_the_subject_language(self):
        config = copy.deepcopy(CONFIG)
        config["subject"]["language"] = "pt-PT"
        record, _ = self.collect(config)
        self.assertEqual(record["subject"]["language"], "pt-PT")
        self.assertTrue(record["artefacts"][0]["title"].startswith("SBOM (") and "componentes" in record["artefacts"][0]["title"])
        self.assertEqual(record["artefacts"][1]["title"], "Assinatura da imagem não verificada")
        config["subject"]["language"] = "sv"
        record, _ = self.collect(config)
        self.assertEqual(record["artefacts"][1]["title"], "Image signature not checked")

    def test_push_posts_the_record_with_the_key(self):
        sent = []

        class Response(io.BytesIO):
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def opener(request, timeout):
            sent.append(request)
            return Response(b'{"recorded": 2}')

        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "r.json").write_text('{"schema_version": "0.3"}')
            status, body = c.push(Path(d) / "r.json", "https://acme.complear.example/", "ck_live_x", opener=opener)
        self.assertEqual((status, body), (200, {"recorded": 2}))
        [request] = sent
        self.assertEqual(request.full_url, "https://acme.complear.example/api/conformity-records/v1")
        self.assertEqual(request.get_header("Authorization"), "Bearer ck_live_x")
        self.assertEqual(request.get_header("Content-length"), "25")

    def test_push_sends_test_reports_with_their_run(self):
        sent = []

        def opener(request, timeout):
            sent.append(request)
            return Reply(b'{"recorded": 6, "duplicate": 0, "unmatched": []}')

        run = {"run_id": "42", "attempt": "2", "commit": "abc", "url": None, "source": "compliance-artifact-collector"}
        with tempfile.TemporaryDirectory() as d:
            junit, ctrf = Path(d) / "junit.xml", Path(d) / "ctrf.json"
            junit.write_text("<testsuites/>")
            ctrf.write_text('  {"reportFormat": "CTRF"}')
            self.assertEqual(c.push_test_results(junit, "https://acme.complear.example/", "ck_live_t", run, opener=opener),
                             (200, {"recorded": 6, "duplicate": 0, "unmatched": []}))
            c.push_test_results(ctrf, "https://acme.complear.example", "ck_live_t", run, opener=opener)
        xml, json_report = sent
        self.assertEqual(xml.full_url, "https://acme.complear.example/api/test-results/v1"
                                       "?format=junit&run_id=42&attempt=2&commit=abc&source=compliance-artifact-collector")
        self.assertEqual((xml.get_header("Content-type"), xml.get_header("Authorization")), ("application/xml", "Bearer ck_live_t"))
        self.assertIn("format=ctrf", json_report.full_url)
        self.assertEqual(json_report.get_header("Content-type"), "application/json")

    def test_a_reply_that_is_not_json_is_kept_as_an_error(self):
        def opener(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 413, "too large", {}, io.BytesIO(b"<html>413</html>"))

        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "r.json").write_text("{}")
            self.assertEqual(c.push(Path(d) / "r.json", "https://x.example", "k", opener=opener),
                             (413, {"error": "<html>413</html>"}))

    def test_the_run_comes_from_ci(self):
        github = {"GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "3", "GITHUB_SHA": "s1",
                  "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/nodesight"}
        self.assertEqual(c.ci_run(github), {"run_id": "7", "attempt": "3", "commit": "s1",
                                            "url": "https://github.com/acme/nodesight/actions/runs/7",
                                            "source": "compliance-artifact-collector"})
        gitlab = c.ci_run({"CI_PIPELINE_ID": "99", "CI_COMMIT_SHA": "s2", "CI_PIPELINE_URL": "https://gitlab.example/p/-/pipelines/99"})
        self.assertEqual((gitlab["run_id"], gitlab["attempt"], gitlab["commit"]), ("99", "1", "s2"))
        mine = c.ci_run({**github, "CAC_RUN_ID": "station-4", "CAC_RUN_URL": "https://lab.example/4"})
        self.assertEqual((mine["run_id"], mine["url"]), ("station-4", "https://lab.example/4"))
        self.assertIsNone(c.ci_run({})["run_id"])

    def test_push_command_sends_each_report_with_its_own_key(self):
        calls = []
        env = {"COMPLEAR_URL": "https://x.example", "COMPLEAR_UPLOAD_KEY": "ck_rec",
               "COMPLEAR_TEST_RESULTS_KEY": "ck_tr", "CAC_RUN_ID": "1"}
        with mock.patch.dict("os.environ", env, clear=True), \
             mock.patch.object(c, "push", lambda path, url, key: calls.append(("record", key)) or (200, {"recorded": 1})), \
             mock.patch.object(c, "push_test_results",
                               lambda path, url, key, run: calls.append((path, key, run["run_id"])) or (200, {"recorded": 6})), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(main(["push", "r.json", "--test-results", "a.xml", "--test-results", "b.json"]), 0)
        self.assertEqual(calls, [("record", "ck_rec"), ("a.xml", "ck_tr", "1"), ("b.json", "ck_tr", "1")])
        self.assertEqual(json.loads(out.getvalue()), {"record": {"recorded": 1}, "test_results": [
            {"report": "a.xml", "recorded": 6}, {"report": "b.json", "recorded": 6}]})
        # A record alone prints its reply as before; a report without its key or a run is refused.
        with mock.patch.dict("os.environ", env, clear=True), \
             mock.patch.object(c, "push", lambda *a: (200, {"recorded": 1})), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(main(["push", "r.json"]), 0)
        self.assertEqual(json.loads(out.getvalue()), {"recorded": 1})
        with mock.patch.dict("os.environ", {"COMPLEAR_URL": "https://x.example"}, clear=True), \
             mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertEqual(main(["push", "--test-results", "a.xml"]), 1)
        self.assertIn("COMPLEAR_TEST_RESULTS_KEY, CAC_RUN_ID", err.getvalue())

    def test_aitf_run_becomes_an_evaluation_with_its_provenance(self):
        aitf = ROOT / "examples" / "aitf"
        config = {"subject": CONFIG["subject"], "facts": CONFIG["facts"],
                  "evaluations": [{"aitf": "modules/compliance-draft-test-c8ngr694/module.json",
                                   "supports": ["Art.9(2)"]}]}
        record, _ = c.collect(copy.deepcopy(config), base=aitf)
        [art] = [a for a in record["artefacts"] if a["type"] == "evaluation"]
        data = art["data"]
        self.assertEqual(data["tool"][:6], "AITF: ")
        self.assertIn({"name": "clause_coverage", "value": 0.9203, "n": 79, "higher_is_better": True}, data["metrics"])
        self.assertIn(AI("Art.15(3)"), art["supports"])  # from the scorecard
        self.assertIn(AI("Art.9(2)"), art["supports"])  # from the item
        self.assertTrue(art["source"]["path"].startswith("evaluations/sha256:efb21540"))
        run = data["aitf"]
        self.assertEqual(run["execution"], "compliance-draft-test-c8ngr694")
        self.assertEqual(run["template"], "compliance-draft-test")
        self.assertEqual(run["state"], 1)
        self.assertEqual([s["name"] for s in run["steps"]], ["prepare", "predict", "evaluate"])
        self.assertIn({"name": "predictions", "output": True,
                       "payload_id": "sha256:93b59ccb6e64f2cf74edc4417316982cf73f687d81b02fdea0ba0b0f7dd343e8"},
                      run["artifacts"])
        self.assertEqual(set(run["modules"]), {"compliance-draft-dataset", "cdb-reader", "compliance-draft-evaluator"})

    def test_aitf_run_without_scorecard_takes_the_evaluation_metrics(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(ROOT / "examples" / "aitf", d, dirs_exist_ok=True)
            [card] = Path(d).glob("evaluations/*/scorecard.json")
            card.unlink()
            item = {"aitf": "modules/compliance-draft-test-c8ngr694/module.json"}
            art = c.evaluation_artefact(item, Path(d))
        self.assertEqual(art["data"]["tool"], "AITF")
        self.assertIn({"name": "Clause metrics: clause_coverage", "value": 0.9203}, art["data"]["metrics"])
        self.assertEqual(art["supports"], [])

    def test_aitf_refuses_a_location_outside_the_data_folder(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(ROOT / "examples" / "aitf", d, dirs_exist_ok=True)
            path = Path(d) / "modules/compliance-draft-test-c8ngr694/module.json"
            module = json.loads(path.read_text())
            [node] = [n for n in module["graph"]["nodes"] if n["node"] == "evaluation"]
            node["location"]["uri"] = "file:///data/../../etc/passwd"
            path.write_text(json.dumps(module))
            with self.assertRaisesRegex(ValueError, "leaves the data folder"):
                c.evaluation_artefact({"aitf": "modules/compliance-draft-test-c8ngr694/module.json"}, Path(d))

    def test_tai_scan_is_a_second_opinion(self):
        fields = {"role": "provider", "domain": "healthcare", "type": "medical device software",
                  "input_data": "chest CT", "intended_use": "detects lung nodules"}
        agree = {**CONFIG, "tai_scan": {**fields, "answer": {"level": " High-risk", "articles": "6, 9, Annex I, 43",
                                                              "annexes": "['VIII', 'III', 'VIII']"}}}
        record, _ = self.collect(agree)
        art = record["artefacts"][-1]
        self.assertEqual(art["id"], "classification-1")
        self.assertEqual(art["data"]["tier"], "high_risk")
        self.assertEqual(art["data"]["articles"], ["6", "9", "43"])
        self.assertEqual((art["data"]["level"], art["data"]["annexes"]), ("High-risk", "VIII, III"))
        self.assertTrue(art["data"]["agrees"])
        self.assertTrue(all(t["citation"].startswith("Art.6(") for t in art["supports"]))
        self.assertNotIn("TAI Scan", " ".join(record.get("limitations", [])))

        disagree = {**CONFIG, "tai_scan": {**fields, "answer": {"level": "Minimal risk"}}}
        record, _ = self.collect(disagree)
        self.assertFalse(record["artefacts"][-1]["data"]["agrees"])
        self.assertIn("classification-1: TAI Scan reads the risk level as minimal, the engine as high_risk",
                      " ".join(record["limitations"]))

    def test_tai_scan_calls_the_api_without_a_saved_answer(self):
        class Client:
            def __init__(self):
                self.calls = []

            def call(self, endpoint, features):
                self.calls.append(endpoint)
                return {"risk_level": {"level": "Limited risk"}, "relevant_resources": {"articles": "50"}}[endpoint]

        client = Client()
        item = {"role": "provider", "domain": "d", "type": "t", "input_data": "i", "intended_use": "u"}
        art = c.classification_artefact(item, [], client=client)
        self.assertEqual(client.calls, ["risk_level", "relevant_resources"])
        self.assertEqual((art["data"]["tier"], art["data"]["articles"]), ("limited", ["50"]))
        self.assertNotIn("agrees", art["data"])  # no EU AI Act scope to compare with
        with mock.patch.dict("os.environ", {"TAI_USER": "", "TAI_PASS": ""}):
            with self.assertRaisesRegex(ValueError, "TAI_USER"):
                c.classification_artefact(item, [])

    def test_committed_example_record_is_valid(self):
        jsonschema.validate(json.loads((EXAMPLE / "record.json").read_text()), c.SCHEMA,
                            format_checker=jsonschema.FormatChecker())

    def test_inline_evaluation_carries_its_file_and_result(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "check.json").write_text('{"result": "fail"}')
            art = c.evaluation_artefact({"tool": "Checklist", "name": "Pen test", "result": "fail", "file": "check.json",
                                         "supports": ["iso42001:9.1"]}, Path(d))
            unsure = c.evaluation_artefact({"tool": "Checklist", "name": "Scan", "result": "inconclusive"}, Path(d))
        self.assertEqual(art["source"], {"path": "check.json", "sha256": c.hashlib.sha256(b'{"result": "fail"}').hexdigest()})
        self.assertEqual(art["data"]["tests"], {"total": 1, "passed": 0, "failed": 1, "skipped": 0})
        self.assertEqual(art["title"], "Checklist: Pen test: 0 of 1 tests passed")
        self.assertEqual(unsure["data"]["tests"]["skipped"], 1)
        self.assertNotIn("source", unsure)

    def test_collect_without_the_ai_act_needs_no_benchmark(self):
        # A fresh interpreter in which importing the benchmark (cdb) fails.
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "check.json").write_text('{"result": "pass"}')
            (Path(d) / "product.json").write_text(json.dumps({
                "subject": {"name": "S", "version": "1", "provider": "P"}, "frameworks": [],
                "scopes": [{"framework": {"key": "iso42001", "version": "2023"}, "clauses": ["9.1"]}],
                "evaluations": [{"tool": "T", "name": "N", "result": "pass", "file": "check.json",
                                 "supports": ["iso42001:9.1"]}]}))
            run = subprocess.run(
                [sys.executable, "-c", "import sys; sys.modules['cdb'] = None; from cac.__main__ import main; "
                 f"sys.exit(main(['collect', {str(Path(d) / 'product.json')!r}, '--out', {str(Path(d) / 'r.json')!r}]))"],
                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)


class ReleaseVersionTest(unittest.TestCase):
    """The Helm chart, the GitHub Action and the GitLab template run the image of this version."""

    def test_packaging_names_the_package_version(self):
        from cac import __version__
        chart = (ROOT / "charts" / "compliance-artifact-collector" / "Chart.yaml").read_text()
        self.assertIn(f'appVersion: "{__version__}"', chart)
        self.assertIn(f'default: "{__version__}"', (ROOT / "action.yml").read_text())
        gitlab = (ROOT / "ci" / "gitlab" / "compliance-artifact-collector.gitlab-ci.yml").read_text()
        self.assertIn(f"compliance-artifact-collector:{__version__}", gitlab)
        self.assertIn(f"compliance-artifact-collector:{__version__}", (ROOT / "Makefile").read_text())


if __name__ == "__main__":
    unittest.main()
