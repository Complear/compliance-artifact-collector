"""Compliance Artifact Collector: gather an AI system's compliance artefacts into one conformity record.

    python -m cac collect product.json --out record.json [--sign-key cosign.key]

product.json names the subject and the artefact files (paths are relative to product.json):

    {"subject": {"name", "version", "provider", "intended_purpose", "description", "language"},
     "facts": {...11 facts...},          # optional: without it the reader extracts them from "description"
     "frameworks": ["eu_ai_act"],        # built-in scoping (default); only the EU AI Act ships open
     "scopes": [{"framework": {"key", "version"}, "answers", "clauses"}],  # other frameworks, decided elsewhere
     "sbom": "sbom.cdx.json",            # CycloneDX JSON, e.g. `syft <image> -o cyclonedx-json`
     "cbom": "cbom.cdx.json",            # CycloneDX 1.6/1.7 CBOM, e.g. from cbomkit-theia or sonar-cryptography;
                                         # or a list of them, merged into <out>.cbom.cdx.json
     "image": {"ref": "...", "digest": "sha256:...", "cosign": {"key": "cosign.pub"}
                                                  # or {"identity": "...", "issuer": "..."};
                                                  # optional "tlog": false or "rekor_url": "https://..."},
     "evaluations": ["scorecard.json", {"tool", "name", "metrics": [...], "result", "file", "supports": [...]},
                     {"junit": "report.xml" | "ctrf": "ctrf.json", "name", "supports": [...]},
                     {"aitf": "<data>/modules/<run>/module.json", "supports": [...]}],  # an executed AITF module
     "certificates": [{"kind", "issuer", "number", ...}],
     "tai_scan": {"role", "domain", "type", "input_data", "intended_use",  # AIoD TAI Scan's five fields
                  "answer": {...}}}  # optional: a saved TAI Scan answer; without it, TAI_USER/TAI_PASS call the API

EU AI Act scope comes from the engine of the compliance benchmark (`cdb`): facts -> tier -> the
pack's scoping answers and clauses. Other frameworks are carried as supplied scopes. A `supports`
tag is `{framework, citation}`; in product.json write "Art.15(3)" (EU AI Act) or "iso42001:8.2".
Each artefact is tagged with what it is evidence for; deciding whether that evidence is sufficient
is left to the consumer (Complear OS or any other tool).
"""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import jsonschema

from cac import __version__
from cac.i18n import title

SCHEMA = json.loads((Path(__file__).resolve().parent.parent / "schema" / "conformity-record.schema.json").read_text())

AI_ACT = "eu_ai_act"
# Default clauses each artefact kind is evidence for (EU AI Act pack citations).
SBOM_SUPPORTS = ["Art.11(1)", "Art.15(5)"]          # technical documentation; cybersecurity (supply chain)
SBOM_DATASET_SUPPORTS = ["Art.10(2)"]               # data governance, when datasets are declared
SIGNATURE_SUPPORTS = ["Art.15(5)", "Art.17(1)"]     # integrity of the shipped system; QMS version control
CERTIFICATE_SUPPORTS = {
    "notified_body_certificate": ["Art.43(3)"],     # product route: MDR conformity assessment covers the AI Act
    "declaration_of_conformity": ["Art.47(1)"],
    "ce_marking": ["Art.48"],
    "eu_database_registration": ["Art.49(1)"],
}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _source(path, base):
    return {"path": str(Path(path)), "sha256": sha256(base / path)}


def tags(values, default=AI_ACT):
    """product.json tags ("Art.15(3)", "iso42001:8.2", or {framework, citation}) as {framework, citation}."""
    out = []
    for v in values:
        if isinstance(v, dict):
            out.append({"framework": v["framework"], "citation": v["citation"]})
        elif m := re.match(r"^([a-z0-9_]+):(.+)$", v):
            out.append({"framework": m[1], "citation": m[2]})
        else:
            out.append({"framework": default, "citation": v})
    return sorted({(t["framework"], t["citation"]): t for t in out}.values(), key=lambda t: (t["framework"], t["citation"]))


def ai_act_scope(config, read=None):
    """(scope, limitations) for the EU AI Act. `read` extracts facts from text; defaults to the benchmark reader."""
    limitations = []
    facts = config.get("facts")
    method = "facts_supplied"
    if facts is None:
        if read is None:
            from cdb import reader
            read = reader.read
        facts, ok = read(config["subject"]["description"])
        method = "reader"
        if not ok:
            limitations.append("The reader returned no valid facts; scope uses default facts and is not reliable.")
        limitations.append("Facts were extracted by a language model from the description; a person should confirm them.")
    from cdb import engine, pack  # the benchmark is needed only when the collector scopes the AI Act itself

    problems = engine.validate(facts)
    if problems:
        raise ValueError(f"facts: {'; '.join(problems)}")
    framework = pack.load()["framework"]
    decision = engine.decide(facts)
    block = {"framework": {"key": framework["key"], "version": framework["version"]}, "method": method,
             "answers": engine.answers(facts), "facts": facts, "tier": decision["tier"], "clauses": decision["clauses"]}
    return block, limitations


# Frameworks the collector scopes itself. ponytail: one entry; a framework added here needs its own engine.
FRAMEWORKS = {AI_ACT: ai_act_scope}


def scopes(config, read=None):
    """(scopes, limitations): the built-in frameworks named in config, then the supplied ones."""
    blocks, limitations = [], []
    for key in config.get("frameworks", [AI_ACT]):
        if key not in FRAMEWORKS:
            raise ValueError(f"frameworks: {key} has no built-in scoping; supply it under \"scopes\"")
        block, notes = FRAMEWORKS[key](config, read)
        blocks.append(block)
        limitations += notes
    for s in config.get("scopes", []):
        blocks.append({"framework": s["framework"], "method": "supplied", "answers": s.get("answers", {}),
                       "clauses": s.get("clauses", [])})
    keys = [b["framework"]["key"] for b in blocks]
    if len(keys) != len(set(keys)):
        raise ValueError("scopes: a framework is scoped twice")
    return blocks, limitations


def sbom_artefact(path, base, lang="en"):
    """Summarise a CycloneDX JSON SBOM: models and datasets (CycloneDX 1.5+ ML-BOM types) and licences."""
    doc = json.loads((base / path).read_text())
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path}: not a CycloneDX JSON SBOM")

    def flat(components):
        for c in components or []:
            yield c
            yield from flat(c.get("components"))

    def licenses(c):
        out = []
        for entry in c.get("licenses", []):
            lic = entry.get("license", {})
            name = lic.get("id") or lic.get("name") or entry.get("expression")
            if name:
                out.append(name)
        return out

    def entry(c):
        e = {"name": c.get("name", "?")}
        if c.get("version"):
            e["version"] = c["version"]
        if licenses(c):
            e["licenses"] = licenses(c)
        return e

    comps = list(flat(doc.get("components")))
    models = [entry(c) for c in comps if c.get("type") == "machine-learning-model"]
    datasets = [entry(c) for c in comps if c.get("type") == "data"]
    supports = SBOM_SUPPORTS + (SBOM_DATASET_SUPPORTS if datasets else [])
    data = {"format": f"CycloneDX {doc.get('specVersion', '?')}", "components": len(comps), "models": models,
            "datasets": datasets, "licenses": sorted({lic for c in comps for lic in licenses(c)})}
    return {"type": "sbom", "title": title(lang, "sbom", components=len(comps), models=len(models), datasets=len(datasets)),
            "supports": tags(supports), "source": _source(path, base), "data": data}


# The record carries the CBOM whole and the API takes at most 1 MB: 600 KB is 800 KB in base64,
# leaving the rest for the record. ponytail: a CBOM over it needs an artefact upload endpoint.
CBOM_MAX_BYTES = 600_000
# CycloneDX's one non-confidential type of related crypto material; a `value` on any other may be
# a secret. Complear's importer refuses the same files (Complear.CycloneDx).
CBOM_PUBLIC_MATERIAL = {"public-key"}


def _crypto_holders(node):
    """Every object holding `cryptoProperties`, wherever CycloneDX nests it."""
    if isinstance(node, dict):
        if "cryptoProperties" in node:
            yield node
        for value in node.values():
            yield from _crypto_holders(value)
    elif isinstance(node, list):
        for value in node:
            yield from _crypto_holders(value)


def _no_duplicate_keys(pairs):
    """A repeated key could hide a secret from this check yet reach a parser that keeps the other."""
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError(f"repeated key {sorted(k for k in set(keys) if keys.count(k) > 1)[0]!r}")
    return dict(pairs)


def _holds_secret(holder):
    """Fails closed: crypto properties that are not objects count as a possible secret."""
    props = holder["cryptoProperties"]
    if not isinstance(props, dict):
        return True
    if "relatedCryptoMaterialProperties" not in props:
        return False
    material = props["relatedCryptoMaterialProperties"]
    if not isinstance(material, dict):
        return True
    value = material.get("value")
    present = value.strip() != "" if isinstance(value, str) else value is not None
    if material.get("type") in CBOM_PUBLIC_MATERIAL:
        return present and "PRIVATE KEY" in str(value).upper()
    return present


def _read_cbom(path, base):
    """(bytes, document) of a CycloneDX 1.6 or 1.7 CBOM that is small enough and holds no secret.

    Secret key material never goes into a record: a related-crypto-material entry with a `value`
    that is not a public key refuses the file, naming its bom-refs and never the value.
    """
    raw = (base / path).read_bytes()
    if len(raw) > CBOM_MAX_BYTES:
        raise ValueError(f"{path}: {len(raw)} bytes; a CBOM in the record holds at most {CBOM_MAX_BYTES}")
    try:
        doc = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except ValueError as exc:
        raise ValueError(f"{path}: not valid JSON ({exc})") from None
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") not in ("1.6", "1.7"):
        raise ValueError(f"{path}: not a CycloneDX 1.6 or 1.7 JSON CBOM")
    secrets = [h.get("bom-ref", "(no bom-ref)") for h in _crypto_holders(doc) if _holds_secret(h)]
    if secrets:
        raise ValueError(f"{path}: holds key material at {', '.join(secrets)}; remove the values before collecting")
    return raw, doc


def cbom_artefact(path, base, lang="en"):
    """A CycloneDX cryptographic bill of materials, carried whole for the consumer to import."""
    raw, doc = _read_cbom(path, base)
    assets = sum(1 for h in _crypto_holders(doc) if h.get("type") == "cryptographic-asset")
    data = {"format": "CycloneDX", "spec_version": doc["specVersion"], "assets": assets,
            "content_base64": base64.b64encode(raw).decode("ascii")}
    art = {"type": "cbom", "title": title(lang, "cbom", assets=assets), "supports": [],
           "source": _source(path, base), "data": data}
    notes = _tls_limitations(doc)
    return {**art, "limitations": notes} if notes else art


def _tls_limitations(doc):
    """What `tls-probe` could not see or verify, as limitations of the record."""
    said = {"complear:tls:unreachable": "did not answer the TLS probe; nothing is known about it from this run.",
            "complear:tls:unverified": "serves a certificate that the TLS probe could not verify."}
    metadata = doc.get("metadata")
    props = metadata.get("properties") if isinstance(metadata, dict) else None
    return [f"{p.get('value')} {said[p['name']]}" for p in (props if isinstance(props, list) else [])
            if isinstance(p, dict) and p.get("name") in said]


# The CycloneDX 1.6 and 1.7 properties that name a bom-ref of the same document.
CBOM_REF_KEYS = {"bom-ref", "ref", "dependsOn", "provides", "dependencies", "vulnerabilities", "assemblies", "subjects",
                 "algorithm", "algorithms", "algorithmRef", "cryptoRefArray", "signatureAlgorithmRef",
                 "subjectPublicKeyRef", "tools", "attributedTo", "process", "asserter", "patentRefs", "members"}


def _bom_refs(node):
    if isinstance(node, dict):
        if isinstance(node.get("bom-ref"), str):
            yield node["bom-ref"]
        node = list(node.values())
    if isinstance(node, list):
        for value in node:
            yield from _bom_refs(value)


def _rename_refs(node, new, key=None):
    """`node` with each reference in `new` renamed; a name or value that merely equals one is kept."""
    if isinstance(node, dict):
        return {k: _rename_refs(v, new, k) for k, v in node.items()}
    if isinstance(node, list):
        return [_rename_refs(v, new, key) for v in node]
    return new.get(node, node) if key in CBOM_REF_KEYS and isinstance(node, str) else node


def _tool_components(tools):
    """`metadata.tools` as components; before CycloneDX 1.5 it was a plain list."""
    if isinstance(tools, dict):
        return tools.get("components", [])
    return [{"type": "application", **{k: t[k] for k in ("name", "version") if k in t}} for t in tools if "name" in t]


def _subject_to_component(doc, subject, new_ref):
    """Make `subject` a component of `doc` that depends on every asset in it."""
    assets = [h for h in _crypto_holders(doc.get("components", [])) if h.get("type") == "cryptographic-asset"]
    for h in [subject, *assets]:
        h["bom-ref"] = h.get("bom-ref") or new_ref()
    deps = doc.get("dependencies", [])
    own = [d for d in deps if d.get("ref") == subject["bom-ref"]]
    targets = [t for d in own for t in d.get("dependsOn", [])] + [h["bom-ref"] for h in assets]
    entry = {"ref": subject["bom-ref"], "dependsOn": list(dict.fromkeys(targets))}
    provides = list(dict.fromkeys(t for d in own for t in d.get("provides", [])))
    if provides:
        entry["provides"] = provides
    # Last, so a library that provides an asset is still named before the subject.
    doc["dependencies"] = [d for d in deps if d not in own] + [entry]
    doc["components"] = [*doc.get("components", []), subject]


def merge_cboms(docs):
    """One CycloneDX 1.7 document holding every list of `docs` (components, dependencies...).

    A consumer must read each asset as it would from its own file, or a merged run and a single one
    give it two identities. So a bom-ref changes only when an earlier file uses it (scanners put it
    in names: `key@<bom-ref>`), and each file's subject, which its assets belong to when no
    dependency says otherwise, becomes a component that depends on them. A document's signature,
    serial number and timestamp do not survive: they are about a file that no longer exists.
    """
    taken, tools, props, lists = set(), [], [], {"components": [], "dependencies": []}

    def fresh(ref, n):
        while ref in taken:
            ref = f"cbom-{n}:{ref}"
        taken.add(ref)
        return ref

    for n, doc in enumerate(docs, 1):
        own = list(dict.fromkeys(_bom_refs(doc)))
        clashes = [r for r in own if r in taken]
        taken.update(own)
        doc = _rename_refs(doc, {r: fresh(r, n) for r in clashes})
        meta = doc.get("metadata") or {}
        tools += _tool_components(meta.get("tools") or [])
        props += meta.get("properties", [])
        if meta.get("component"):
            _subject_to_component(doc, meta["component"], lambda: fresh("ref", n))
        for key, value in doc.items():
            if isinstance(value, list):
                lists.setdefault(key, []).extend(value)

    def unique(items):
        return list({json.dumps(i, sort_keys=True): i for i in items}.values())

    metadata = {"tools": {"components": unique([*tools, {"type": "application", "name": "compliance-artifact-collector",
                                                         "version": __version__}])}}
    if props:
        metadata["properties"] = props
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "metadata": metadata,
            **{k: unique(v) for k, v in lists.items()}}


def _merged_cbom(paths, base, out):
    """Merge the files `paths` into `out`; returns its path relative to `base`, for the artefact's source."""
    if not all(isinstance(p, str) for p in paths):
        raise ValueError("cbom: expected a file or a list of files")
    if len(paths) == 1:
        return paths[0]
    if out is None:
        raise ValueError("cbom: several files need a place to write the merged one")
    docs = [_read_cbom(p, base)[1] for p in paths]
    try:
        doc = merge_cboms(docs)
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError(f"cbom: cannot merge, a file does not follow the CycloneDX schema ({exc})") from None
    Path(out).write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    return os.path.relpath(out, base)


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def signature_artefact(image, base, run=_run, which=shutil.which, lang="en"):
    """Verify the image signature with cosign when it is installed and a key or identity is given.

    cosign checks the signature's entry in a transparency log (public Rekor by default). An image
    signed with `--tlog-upload=false` has none: `"tlog": false` skips that check, and the record
    says so in `data.tlog`. `"rekor_url"` names a private Rekor to check instead.

    Only a verified signature is evidence: an unchecked or failed one supports no clause and adds a
    limitation saying why. The artefact stays, as the record of the image digest.
    """
    ref, digest, cfg = image["ref"], image["digest"], image.get("cosign") or {}
    if not isinstance(cfg, dict):
        raise ValueError("image.cosign: expected an object")
    tlog, rekor_url = cfg.get("tlog", True), cfg.get("rekor_url")
    if not isinstance(tlog, bool):
        raise ValueError("image.cosign.tlog: expected true or false")
    if rekor_url is not None and not (isinstance(rekor_url, str) and re.match(r"^https?://[^/\s]+", rekor_url)):
        raise ValueError("image.cosign.rekor_url: expected an http(s) URL")
    if rekor_url and not tlog:
        raise ValueError("image.cosign: \"tlog\": false skips the log that \"rekor_url\" names; give one or the other")
    repo, _, last = ref.split("@")[0].rpartition("/")
    target = f"{repo + '/' if repo else ''}{last.split(':')[0]}@{digest}"  # verify the digest, never a movable tag
    if "key" in cfg:
        method, args = "cosign-key", ["--key", str(base / cfg["key"])]
    elif "identity" in cfg and "issuer" in cfg:
        method, args = "cosign-keyless", ["--certificate-identity", cfg["identity"], "--certificate-oidc-issuer", cfg["issuer"]]
    else:
        method, args = "none", None
    if args is not None:
        args += ([] if tlog else ["--insecure-ignore-tlog=true"]) + (["--rekor-url", rekor_url] if rekor_url else [])

    if args is None:
        verified, detail = None, "no cosign key or identity configured"
    elif not which("cosign"):
        verified, detail = None, "cosign is not installed"
    else:
        result = run(["cosign", "verify", *args, target])
        verified = result.returncode == 0
        detail = "signature verified" if verified else (result.stderr.strip().splitlines() or ["verification failed"])[-1]
    data = {"image": ref, "digest": digest, "verified": verified, "method": method, "detail": detail}
    if args is not None:
        data["tlog"] = tlog
        if rekor_url:
            data["rekor_url"] = rekor_url
    key = {True: "signature_verified", False: "signature_failed", None: "signature_unchecked"}[verified]
    art = {"type": "signature", "title": title(lang, key),
           "supports": tags(SIGNATURE_SUPPORTS) if verified is True else [], "data": data}
    if verified is not True:
        outcome = "was not checked" if verified is None else "failed verification"
        art["limitations"] = [f"The image signature {outcome} ({detail}); it is not evidence for any clause."]
    return art


def test_summary(item, base):
    """{total, passed, failed, skipped} from a JUnit XML or CTRF JSON report."""
    if "ctrf" in item:
        summary = json.loads((base / item["ctrf"]).read_text())["results"]["summary"]
        # Schema 0.3 has four counts: group pending and other outcomes under skipped.
        counts = {"total": summary["tests"], "passed": summary["passed"], "failed": summary["failed"],
                  "skipped": sum(summary.get(status, 0) for status in ("skipped", "pending", "other"))}
    else:
        root = ET.parse(base / item["junit"]).getroot()
        cases = list(root.iter("testcase"))
        counts = {"total": len(cases),
                  "failed": sum(1 for c in cases if c.find("failure") is not None or c.find("error") is not None),
                  "skipped": sum(1 for c in cases if c.find("skipped") is not None)}
        counts["passed"] = counts["total"] - counts["failed"] - counts["skipped"]
    return counts


def _digest(ref):
    return ref["id"]["digest"]


def aitf_artefact(item, base, lang="en"):
    """An executed AITF module (`<data>/modules/<run>/module.json`): its evaluation, with the run's provenance.

    The module's file:///data/ locations resolve against the data folder the module sits in. A
    scorecard (schema 0.1) next to evaluation.json supplies the metrics and their AI Act clauses;
    without one, every numeric metric of the evaluation groups is taken and `supports` comes from
    the item.
    """
    module_path = base / item["aitf"]
    module = json.loads(module_path.read_text())
    if module.get("type") != 1:
        raise ValueError(f"{item['aitf']}: expected an executed AITF module (type 1), not a template")
    root = module_path.parent.parent.parent
    name = module["uuid"]["name"]

    def local(uri):
        if not uri.startswith("file:///data/"):
            raise ValueError(f"{item['aitf']}: {uri} is not under file:///data/")
        path = (root / uri.removeprefix("file:///data/")).resolve()
        if not path.is_relative_to(root.resolve()):
            raise ValueError(f"{item['aitf']}: {uri} leaves the data folder")
        return path

    nodes = module["graph"]["nodes"]
    artifacts = [n for n in nodes if "node_type" in n]
    [evaluation] = [n for n in artifacts if n["node"] == item.get("node", "evaluation")]
    eval_path = local(evaluation["location"]["uri"])
    scorecard = eval_path.parent / "scorecard.json"
    if scorecard.exists():
        art = evaluation_artefact(str(scorecard), base, lang)
        art["data"]["tool"] = f"AITF: {art['data']['tool']}"
        art["supports"] += tags(item.get("supports", []))
    else:
        groups = json.loads(eval_path.read_text())["evaluations"]
        metrics = [{"name": f"{g['name']}: {k}", "value": m["value"]} for g in groups
                   for k, m in g["metrics"].items() if isinstance(m.get("value"), (int, float))]
        art = {"type": "evaluation", "title": f"AITF: {name}", "supports": tags(item.get("supports", [])),
               "data": {"tool": "AITF", "name": name, "metrics": metrics}}
    art["source"] = {"path": str(eval_path.relative_to(root.resolve())), "sha256": sha256(eval_path)}

    execution_path = root / "executions" / name / "execution.json"
    execution = json.loads(execution_path.read_text()) if execution_path.exists() else {}
    if execution.get("finish") and "date" not in art["data"]:
        art["data"]["date"] = datetime.fromtimestamp(execution["finish"] / 1e9, timezone.utc).date().isoformat()
    art["data"]["aitf"] = {
        "execution": name,
        "module_sha256": _digest(module["uuid"]),
        **({"template": execution["template"]["name"], "template_sha256": _digest(execution["template"]),
            "state": execution["state"]} if execution else {}),
        "artifacts": [{"name": n["node"], "payload_id": n["payload_id"], "output": n["node_type"] == 1}
                      for n in artifacts if n.get("payload_id")],
        "steps": [{"name": n["node"], "image": n["location"]["uri"]} for n in nodes if "environment" in n],
        "modules": {k: _digest(m) for k, m in module["graph"].get("modules", {}).items()},
    }
    return art


def evaluation_artefact(item, base, lang="en"):
    """A benchmark scorecard (schema 0.1), a JUnit/CTRF test report, an AITF run, or an inline evaluation."""
    if isinstance(item, dict) and "aitf" in item:
        return aitf_artefact(item, base, lang)
    if isinstance(item, str):
        card = json.loads((base / item).read_text())
        if card.get("schema_version") != "0.1":
            raise ValueError(f"{item}: expected a scorecard with schema_version 0.1")
        b = card["benchmark"]
        metrics = [{k: m[k] for k in ("name", "value", "n", "higher_is_better") if k in m} for m in card["metrics"]]
        data = {"tool": card["subject"]["system"], "name": b["name"], "version": b["version"],
                "dataset_sha256": b["dataset_sha256"], "date": card["run"]["date"], "metrics": metrics}
        supports = [ref for m in card["metrics"] for ref in m["ai_act_refs"]]
        art = {"type": "evaluation", "title": f"{b['name']} {b['version']} ({b.get('split', 'all')})",
               "supports": tags(supports), "source": _source(item, base), "data": data}
        if card.get("limitations"):
            art["limitations"] = [card["limitations"]]
        return art
    if "junit" in item or "ctrf" in item:
        path = item.get("junit") or item.get("ctrf")
        counts = test_summary(item, base)
        run = counts["total"] - counts["skipped"]
        metrics = [{"name": "pass_rate", "value": round(counts["passed"] / run, 4), "n": run,
                    "higher_is_better": True}] if run else []
        data = {"tool": item.get("tool", "JUnit" if "junit" in item else "CTRF"), "name": item["name"],
                "tests": counts, "metrics": metrics}
        return {"type": "evaluation", "title": title(lang, "tests", name=item["name"], **counts),
                "supports": tags(item.get("supports", [])), "source": _source(path, base), "data": data}
    # Inline form: a tool's metrics written into product.json. TAI Scan has its own key ("tai_scan").
    data = {k: item[k] for k in ("tool", "name", "version", "dataset_sha256", "date", "metrics") if k in item}
    if "result" in item:  # one check's outcome: "pass", "fail", or anything else (inconclusive) as skipped
        outcome = {"pass": "passed", "fail": "failed"}.get(item["result"], "skipped")
        data["tests"] = {"total": 1, "passed": 0, "failed": 0, "skipped": 0, outcome: 1}
    name = f"{item['tool']}: {item['name']}"
    art = {"type": "evaluation", "title": title(lang, "tests", name=name, **data["tests"]) if "tests" in data else name,
           "supports": tags(item.get("supports", [])), "data": data}
    if item.get("file"):
        art["source"] = _source(item["file"], base)
    return art


def certificate_artefact(item, base, lang="en"):
    data = {k: v for k, v in item.items() if k not in ("file", "supports")}
    art = {"type": "certificate", "title": title(lang, item["kind"], issuer=item["issuer"]),
           "supports": tags(item.get("supports", CERTIFICATE_SUPPORTS[item["kind"]])), "data": data}
    if item.get("file"):
        art["source"] = _source(item["file"], base)
    return art


def classification_artefact(item, scope_blocks, lang="en", client=None, today=None):
    """AIoD TAI Scan's risk level for the five fields, set against the engine's tier.

    TAI Scan is a second opinion: its answer is recorded with the engine's tier, and a disagreement
    becomes a limitation for a person to resolve. Neither one changes the scope.
    """
    from cdb import taiscan
    fields = {k: item[k] for k in ("role", "domain", "type", "input_data", "intended_use")}
    answer = item.get("answer")
    if answer is None:
        if not (os.environ.get("TAI_TOKEN") or (os.environ.get("TAI_USER") and os.environ.get("TAI_PASS"))) and client is None:
            raise ValueError("tai_scan: set TAI_TOKEN, or TAI_USER and TAI_PASS (an AIoD account), or supply its \"answer\"")
        client = client or taiscan.Client()
        answer = {**client.call("risk_level", fields), **client.call("relevant_resources", fields)}
    ai_act = next((b for b in scope_blocks if b["framework"]["key"] == AI_ACT), None)
    engine_tier = taiscan.TIERS[ai_act["tier"]] if ai_act and "tier" in ai_act else None
    tier = taiscan.level_to_tier(answer.get("level"))
    data = {"tool": "AIoD TAI Scan", "service": taiscan.API, "date": (today or datetime.now(timezone.utc).date()).isoformat(),
            "input": fields, "level": str(answer.get("level", "")).strip(), "tier": tier,
            "articles": sorted(taiscan.articles(str(answer.get("articles", ""))), key=lambda a: (len(a), a))}
    for k in ("annexes", "recitals"):  # TAI Scan sends lists as text: "['VIII', 'III', 'VIII']"
        if answer.get(k):
            data[k] = ", ".join(dict.fromkeys(re.findall(r"[0-9A-Za-z]+", str(answer[k]))))
    if answer.get("obligations"):
        data["obligations"] = str(answer["obligations"])
    art = {"type": "classification", "title": title(lang, "tai_scan", level=data["level"] or "?"),
           "supports": tags([c for c in (ai_act or {}).get("clauses", []) if c.startswith("Art.6(")]), "data": data}
    if engine_tier:
        data["engine_tier"], data["agrees"] = engine_tier, tier == engine_tier
        if tier != engine_tier:
            art["limitations"] = [f"TAI Scan reads the risk level as {tier}, the engine as {engine_tier}; a person should decide."]
    return art


def collect(config, base=Path("."), read=None, run=_run, which=shutil.which, now=None, cbom_out=None):
    """Returns (record, warnings). Raises ValueError or jsonschema.ValidationError on bad input.

    Several `"cbom"` files are merged into the file `cbom_out`."""
    base = Path(base)
    lang = config["subject"].get("language", "en")
    scope_blocks, limitations = scopes(config, read)
    artefacts = []
    if config.get("sbom"):
        artefacts.append(sbom_artefact(config["sbom"], base, lang))
    if config.get("cbom"):
        cbom = config["cbom"]
        path = _merged_cbom(cbom, base, cbom_out) if isinstance(cbom, list) else cbom
        artefacts.append(cbom_artefact(path, base, lang))
    if config.get("image"):
        artefacts.append(signature_artefact(config["image"], base, run, which, lang))
    artefacts += [evaluation_artefact(e, base, lang) for e in config.get("evaluations", [])]
    artefacts += [certificate_artefact(c, base, lang) for c in config.get("certificates", [])]
    if config.get("tai_scan"):
        artefacts.append(classification_artefact(config["tai_scan"], scope_blocks, lang))

    counts = {}
    for art in artefacts:
        counts[art["type"]] = counts.get(art["type"], 0) + 1
        art["id"] = f"{art['type']}-{counts[art['type']]}"
        limitations.extend(f"{art['id']}: {note}" for note in art.get("limitations", []))

    scoped = {b["framework"]["key"] for b in scope_blocks}
    ai_act_tags = [(a, t) for a in artefacts for t in a["supports"] if t["framework"] == AI_ACT]
    known = set()
    if ai_act_tags:
        from cdb import pack
        known = set(pack.leaves())
    warnings = [f"{a['id']} supports {t['citation']}, which is not a clause of the EU AI Act pack"
                for a, t in ai_act_tags if t["citation"] not in known and not t["citation"].startswith("Annex ")]
    warnings += [f"{a['id']} supports {t['framework']}, which no scope in this record covers"
                 for a in artefacts for t in a["supports"] if t["framework"] not in scoped]
    warnings += [f"{a['id']}: {a['title'].lower()} ({a['data']['detail']})"
                 for a in artefacts if a["type"] == "signature" and a["data"]["verified"] is not True]

    subject = {k: v for k, v in config["subject"].items()
               if k in ("name", "version", "provider", "intended_purpose", "language")}
    record = {
        "schema_version": "0.3",
        "record_id": str(uuid.uuid4()),
        "created_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        "collector": {"name": "compliance-artifact-collector", "version": __version__},
        "subject": subject,
        "scopes": scope_blocks,
        "artefacts": [{k: a[k] for k in ("id", "type", "title", "supports", "source", "data") if k in a} for a in artefacts],
    }
    if limitations:
        record["limitations"] = limitations
    jsonschema.validate(record, SCHEMA, format_checker=jsonschema.FormatChecker())
    return record, warnings


def push(record_path, url, key, opener=urllib.request.urlopen):
    """POST the record to Complear's conformity records API. Returns (status, response JSON)."""
    return _post(url.rstrip("/") + "/api/conformity-records/v1", Path(record_path).read_bytes(),
                 "application/json", key, opener)


def push_test_results(report_path, url, key, run, opener=urllib.request.urlopen):
    """POST a JUnit XML or CTRF JSON report to Complear's test results API (`test_results_upload`
    key): one Result per test case, pass or fail, on the Design Verification it names. `run` is
    `ci_run()`'s. Returns (status, response JSON)."""
    body = Path(report_path).read_bytes()
    fmt = "ctrf" if body.lstrip()[:1] == b"{" else "junit"
    query = urllib.parse.urlencode({"format": fmt, **{k: v for k, v in run.items() if v}})
    return _post(f"{url.rstrip('/')}/api/test-results/v1?{query}", body,
                 "application/json" if fmt == "ctrf" else "application/xml", key, opener)


def ci_run(env=os.environ):
    """The run the test reports came from: CAC_RUN_* variables, else GitHub Actions' or GitLab
    CI's own. A Result's identity is (key, run_id, attempt, case), so sending the same run again is
    a retry, never a second Result."""
    github = env.get("GITHUB_RUN_ID")
    github_url = (f"{env.get('GITHUB_SERVER_URL', 'https://github.com')}/{env['GITHUB_REPOSITORY']}/actions/runs/{github}"
                  if github and env.get("GITHUB_REPOSITORY") else None)
    return {"run_id": env.get("CAC_RUN_ID") or github or env.get("CI_PIPELINE_ID"),
            "attempt": env.get("CAC_RUN_ATTEMPT") or env.get("GITHUB_RUN_ATTEMPT") or "1",
            "commit": env.get("CAC_RUN_COMMIT") or env.get("GITHUB_SHA") or env.get("CI_COMMIT_SHA"),
            "url": env.get("CAC_RUN_URL") or github_url or env.get("CI_PIPELINE_URL"),
            "source": "compliance-artifact-collector"}


def _post(full_url, body, content_type, key, opener):
    request = urllib.request.Request(
        full_url, data=body, method="POST",
        headers={"Authorization": f"Bearer {key}", "Content-Type": content_type,
                 "Content-Length": str(len(body)), "User-Agent": f"compliance-artifact-collector/{__version__}"})
    try:
        with opener(request, timeout=60) as response:
            return response.status, _json(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, _json(exc.read())


def _json(raw):
    """A reply's JSON; a proxy's HTML error page becomes {"error": <its start>}."""
    try:
        return json.loads(raw or b"{}")
    except ValueError:
        return {"error": raw[:200].decode("utf-8", "replace")}


def sign(record_path, key, transparency_log=False, run=_run, which=shutil.which):
    """Sign the written record with cosign sign-blob; the bundle sits next to it.

    Off by default, the public Sigstore transparency log would record the record's hash, the
    signature and the public key, which tells the world a provider signed a record at that time.
    """
    if not which("cosign"):
        raise RuntimeError("--sign-key needs cosign on PATH")
    bundle = f"{record_path}.bundle"
    tlog = [] if transparency_log else ["--tlog-upload=false"]
    result = run(["cosign", "sign-blob", "--yes", *tlog, "--key", str(key), "--bundle", bundle, str(record_path)])
    if result.returncode != 0:
        raise RuntimeError(f"cosign sign-blob failed: {result.stderr.strip()}")
    return bundle
