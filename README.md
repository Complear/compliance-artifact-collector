# Compliance Artifact Collector

> **Open source under the Apache 2.0 licence**, published on the AI-on-Demand (AIoD) platform as
> part of the AGILE-AI programme.

The Collector gathers the compliance evidence of an AI system into one file, the **conformity
record**. Each piece of evidence is fingerprinted (SHA-256) and tagged with the framework clauses
it supports. The **EU AI Act** (Regulation (EU) 2024/1689) is scoped by the Collector itself;
other frameworks (ISO/IEC 42001, NIST AI RMF, your own) are carried as scopes and tags you supply
(step 4). You hand the record to an auditor, a notified body, or a compliance tool such as
Complear OS, which attaches each item to the matching obligation and shows what is still missing.

```
product.json ──► 1. scope         which AI Act tier applies, which clauses are in scope
             ──► 2. SBOM          models, datasets, libraries, licences
             ──► 3. signature     is the shipped container image signed?
             ──► 4. evaluations   test results (accuracy, robustness, bias)
             ──► 5. certificates  notified body, declaration of conformity, CE, registration
             ──► 6. TAI Scan      optional: AIoD TAI Scan's risk level, set against step 1
                                    │
                                    ▼
                         record.json (+ record.json.bundle when signed)
```

The Collector collects and tags. It does **not** decide whether the evidence is sufficient, and
it is not legal advice.

## On the AI-on-Demand platform

The Collector turns the output of AIoD services into evidence in the record:

| AIoD service | What the Collector does with it |
| --- | --- |
| **AI Builder** with the **AI Testing Framework** (AITF, Fraunhofer IAIS) | Reads an executed AITF run, on the AI Builder's AI-Runner or a local one, and files it as an `evaluation` artefact with its metrics, clause tags and the hash of every input and output (step 7). The Collector does not start AITF runs itself. |
| **TAI Scan** | Records TAI Scan's risk level as a `classification` artefact, a second opinion beside the Collector's own tier; it never changes the scope (step 8a). |
| **AIoD account** | One sign-in for both: the AI Builder and TAI Scan use your AIoD account. |

**From AIoD to a record:**

1. Sign in to the AI Builder (https://ai-builder.aiodp.ai) with your AIoD account.
2. Run an AITF test. Complear's EU AI Act benchmark is published there as the solution
   **ComplearAITF** (catalogue *Public Models*, submitted on 18 Nov 2026 and listed once the catalogue
   admins approve it). Deploy it, or your own AITF solution, to the AI-Runner and press **Run**.
3. Take the executed run from the deployment's `/data` shared folder and list it in `product.json`:
   `{"aitf": "data/modules/<run>/module.json"}` (step 7).
4. Optionally add your TAI Scan result (step 8a), then run the Collector (step 9).

**Getting the Collector:** a listing on the AIoD Marketplace is in preparation. Until then, take it
from this repository or as the signed image `ghcr.io/complear/compliance-artifact-collector`
(step 1). The terms of use below apply wherever you get it.

---

## 1. Install

You need two Complear repositories:
`Complear/compliance-artifact-collector` (this one) and `Complear/aiod-compliance-benchmark`
(it holds the EU AI Act rules the Collector uses for scoping). A record that leaves the AI Act out
(`"frameworks": []`) does not use the benchmark, so for that the Python install needs only `jsonschema`.

**Option A: the published image** (nothing to build; the image includes cosign)

```sh
docker pull ghcr.io/complear/compliance-artifact-collector:0.7.0
```

Each release is signed keylessly from this repository's release workflow, with its CycloneDX SBOM
attached as a signed attestation. Check it before you use it:

```sh
cosign verify ghcr.io/complear/compliance-artifact-collector:0.7.0 \
  --certificate-identity-regexp 'https://github.com/Complear/compliance-artifact-collector/.github/workflows/release-image.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Option B: build the image yourself**

```sh
git clone https://github.com/Complear/compliance-artifact-collector.git
git clone https://github.com/Complear/aiod-compliance-benchmark.git
cd compliance-artifact-collector
make image          # builds compliance-artifact-collector:0.7.0
```

**Option C: Python 3.11+**

```sh
# the two clones side by side, as above
cd compliance-artifact-collector
make setup          # creates .venv with jsonschema and the benchmark engine
make test           # runs the test suite, should print OK
```

Optional tools, used only if you ask for them:

| Tool | For | Install |
| --- | --- | --- |
| [syft](https://github.com/anchore/syft) | generating the SBOM | `brew install syft` |
| [cosign](https://github.com/sigstore/cosign) | checking image signatures, signing the record | `brew install cosign` (already in the Docker image) |

## 2. Try the example

```sh
.venv/bin/python -m cac collect examples/nodesight/product.json --out out/record.json
```

```
warning: signature-1: image signature not checked (no cosign key or identity configured)
out/record.json: 5 artefacts; eu_ai_act 39 clauses (tier high_risk_6_1)
```

`examples/nodesight/` is a **fictional** class IIb medical-imaging product; its company, notified
body and certificate numbers are made up. Copy that folder as the starting point for your own system.

With Docker, mount your folder at `/work`:

```sh
docker run --rm -v "$PWD/examples/nodesight:/work" compliance-artifact-collector:0.7.0 \
  collect product.json --out out/record.json
```

## 3. Describe your system: `product.json`

Every input is listed in one file. File paths are relative to `product.json`. Only `subject` is
required, plus either `facts` or `subject.description`; leave out any artefact you do not have yet.

```json
{
  "subject": {
    "name": "NodeSight",
    "version": "2.3.0",
    "provider": "Example Imaging Ltd",
    "intended_purpose": "Segments lung nodules on chest CT and reports a malignancy likelihood to the radiologist.",
    "description": "Free text describing what the system does, used when facts are not given.",
    "language": "en"
  },
  "facts": { "...": "see step 4" },
  "sbom": "sbom.cdx.json",
  "cbom": "cbom.cdx.json",
  "image": { "ref": "registry.example.com/nodesight", "digest": "sha256:<64 hex>", "cosign": { "key": "cosign.pub" } },
  "evaluations": [ "scorecard.json", { "junit": "report.xml", "name": "...", "supports": [] } ],
  "certificates": [ { "kind": "declaration_of_conformity", "issuer": "Example Imaging Ltd", "number": "DoC-1" } ]
}
```

`subject.language` (a BCP 47 tag such as `de` or `pt-PT`, default `en`) is the language of your
texts. The titles the Collector writes follow it in English, German, French, Spanish, Italian,
Portuguese, Dutch and Polish; any other language gets English titles. Names, issuers and tool
output stay as you wrote them. Complear OS shows the rest of each item in its reader's language.

## 4. Scope

### Other frameworks

Only the EU AI Act is scoped by the Collector (`"frameworks": ["eu_ai_act"]`, the default). For
any other framework, put the scope you or another tool decided under `"scopes"`. It is carried as
given, with `"method": "supplied"`:

```json
"scopes": [
  {"framework": {"key": "iso42001", "version": "2023"},
   "answers": {"organisation_role": "AI provider"},
   "clauses": ["6.1.2", "8.2", "9.1"]}
]
```

`key` is the framework's key in Complear OS (the pack key, in lower case). Tag evidence with
`"<key>:<citation>"`, for example `"iso42001:9.1"`. A bare citation such as `"Art.15(3)"` means
the EU AI Act. Set `"frameworks": []` to leave the AI Act out.

### The AI Act: 11 facts and one optional

The Collector decides the AI Act tier and the clauses in scope from 11 facts about your system, plus
`safety_component` for a medical device.
**Give them yourself** in `"facts"` (recommended), or leave `"facts"` out and let a language model
read them from `subject.description` (see step 10).

| Fact | Values | Set it to true / a value when |
| --- | --- | --- |
| `ai_system` | true/false | the system infers outputs (predictions, recommendations, content, decisions) with machine learning or another learned method. Fixed hand-written rules are false. |
| `prohibited_practice` | true/false | it does something Art. 5 bans: harmful manipulation, exploiting vulnerabilities, social scoring, crime prediction from profiling alone, untargeted face scraping, emotion recognition of workers or students (non-medical), biometric inference of sensitive traits, real-time remote identification in public for law enforcement. |
| `mdr_class` | `none`, `I`, `IIa`, `IIb`, `III` | it is a medical device; use its MDR class. |
| `safety_component` (optional, default true) | true/false | (only with an MDR class) the AI is the device itself or a safety component of it. Set false when it is used solely for non-safety aspects (user assistance, performance optimisation, service efficiency, automation, convenience, quality control) and its failure would not endanger health or safety (Art. 6(1a), 6(1b)); it is then not high-risk under Art. 6(1). |
| `annex_iii_area` | `none`, `biometrics`, `critical_infrastructure`, `education`, `employment`, `essential_services`, `law_enforcement`, `migration`, `justice_democracy` | it is used in an Annex III area. Emergency patient triage and health-insurance pricing are `essential_services`. |
| `art6_3_exception` | true/false | (only with an Annex III area) it only does a narrow procedural task, improves finished human work, flags patterns for a human, or prepares a human decision. |
| `profiling` | true/false | it automatically evaluates personal aspects of individuals (health, behaviour, reliability, performance). Profiling cancels the Art. 6(3) exception. |
| `special_category_data` | true/false | sensitive data (health, biometric…) is processed **specifically to detect or correct bias**. Training on it alone is false. |
| `remote_biometric_id` | true/false | it identifies people at a distance against a database. One-to-one identity confirmation is false. |
| `interacts_with_persons` | true/false | people talk or chat with it directly. |
| `synthetic_content` | true/false | it generates text, images, audio or video. |
| `emotion_or_biometric_categorisation` | true/false | it recognises emotions or sorts people by biometric data. |

Tiers in the record: `out_of_scope`, `prohibited`, `high_risk_6_1` (regulated product such as an MDR
class IIa+ device whose AI is a safety component), `high_risk_6_2` (Annex III), `limited` (transparency duties only), `minimal`.

## 5. SBOM

Generate a CycloneDX JSON SBOM of your shipped image (or source tree) and point `"sbom"` at it:

```sh
syft registry.example.com/nodesight@sha256:<digest> -o cyclonedx-json > sbom.cdx.json
# or for a folder:  syft dir:. -o cyclonedx-json > sbom.cdx.json
```

The Collector records the component count, licences, and every component of CycloneDX type
`machine-learning-model` and `data`. Scanners rarely know which files are models or datasets: add
them by hand to `components` if they are missing, for example

```json
{"type": "data", "name": "training-ct-scans", "version": "2025-09", "licenses": [{"license": {"name": "Proprietary"}}]}
```

Declaring a dataset adds Art. 10(2) (data governance) to the SBOM's tags. Only CycloneDX is read;
convert SPDX first.

## 5a. Cryptographic inventory (CBOM)

A CBOM lists the cryptography your system uses: algorithms, keys, certificates and protocols. Scan
the shipped image or folder with [cbomkit-theia](https://github.com/PQCA/cbomkit-theia), or your
source with [sonar-cryptography](https://github.com/PQCA/sonar-cryptography), and point `"cbom"` at
its CycloneDX 1.6 or 1.7 JSON output:

```sh
cbomkit-theia image registry.example.com/nodesight@sha256:<digest> > cbom.cdx.json
# or for a folder:  cbomkit-theia dir . > cbom.cdx.json
```

Unlike the SBOM, the record carries the whole file (base64 in `data.content_base64`, with the
number of cryptographic assets), so Complear OS can import each asset and show which ones a quantum
computer could break. The decoded bytes hash to the artefact's `source.sha256`, so a signed record
covers the CBOM too. The artefact supports no clause: it is an inventory, not evidence for one.

The Collector refuses a CBOM that holds secret key material (a `relatedCryptoMaterialProperties`
`value` on anything but a public key, or a "public key" holding a `PRIVATE KEY` block), naming the
`bom-ref`s and never the value. It also refuses a file with a repeated JSON key or crypto properties
that are not objects, which could otherwise hide a secret from the check. Remove the values and
collect again. A CBOM may be at most 600 KB, so the record stays under the API's 1 MB.

Run it on a schedule (step 11) and the inventory stays current. Complear OS accepts `cbom`
artefacts from the version that lists the type; an older one refuses the record.

### What your TLS servers accept

A code scan shows what your software can do; a server shows what it actually accepts. `tls-probe`
asks each server you list, and writes what it found as a CBOM:

```sh
python -m cac tls-probe endpoints.json --out tls.cdx.json
```

```json
[
  {"host": "api.nodesight.example"},
  {"host": "10.0.4.12", "port": 8443, "sni": "internal.nodesight.example", "ca_file": "internal-ca.pem"}
]
```

Only `host` is required; `port` defaults to 443, `sni` to the host, and `ca_file` (relative to the
file) adds a CA to the system store for the certificate check. For each server, one at a time:

- one handshake per TLS version, 1.0 to 1.3, recording the cipher suite each one negotiated;
- on each accepted version, one handshake per key-exchange group, offering that group alone (and
  again with the NIST curves after it, where an ECDSA certificate needs its own curve), from the
  classical curves to the ML-KEM hybrids such as `X25519MLKEM768` (ML-KEM groups exist in 1.3
  only), limited to the groups your OpenSSL knows;
- on 1.0 to 1.2, one handshake offering only RSA key transport, which uses no group: the key size
  of the RSA certificate the server then presents is recorded;
- on 1.0 to 1.2, one handshake offering only finite-field Diffie-Hellman: the size of the prime the
  server sends is recorded, whether it is a standard one or the server's own, weak ones included;
- the certificate's SHA-256 fingerprint, subject, issuer, serial number and dates, an expired one
  included, and whether it verifies against the system store and `ca_file` for `sni`.

That is about 25 to 65 handshakes per server, more when it accepts older versions, with a 5-second timeout each. An
intrusion-detection system may notice them. Nothing else is probed: no port scan, no discovery.
The file holds no key material.

Each server and version is a `protocol` component (`TLSv1.2`, with `tlsGroups` on its cipher suite)
with the occurrence `tls://host:port`; each distinct certificate is a `certificate` component with
an occurrence per server that serves it. A version that accepts RSA key transport lists that
cipher suite too, and the key size in the property `complear:tls:rsa-key-transport`; one that
accepts finite-field Diffie-Hellman, likewise, the prime's size in `complear:tls:dh-key-exchange`. A server that
does not answer, or refuses every version, is listed in `metadata.properties` as
`complear:tls:unreachable`; a certificate that does not verify, as `complear:tls:unverified`. The
record repeats both in its `limitations`. An unchanged
server gives a byte-identical file.

### A code scan and the probe in one record

A record holds one CBOM. Name several files and `collect` merges them:

```json
"cbom": ["cbom.cdx.json", "tls.cdx.json"]
```

The merged CycloneDX 1.7 file is written beside the record as `<out>.cbom.cdx.json`; the artefact's
`source` names it and hashes it, so keep it with the record. Every list in the files is kept
(components, dependencies and so on), and each asset still belongs to the package its own file gave
it. A `bom-ref` changes only when two files use the same one. A file's own signature, serial number
and timestamp are dropped, since they describe the file before the merge. A single file is carried
unchanged. The key material check runs on each file, and the 600 KB limit applies to each file and
to the merged one.

`tls-probe` needs Python 3.15 (the image has it). It offers TLS 1.0 and 1.1 at OpenSSL security
level 0, so old versions are found rather than hidden by the client; this was checked against
OpenSSL 3.5 (the image) and 4.1.

## 6. Image signature

Give the image and its **digest** (never only a tag; tags can be moved):

```sh
docker buildx imagetools inspect registry.example.com/nodesight:2.3.0 --format '{{json .Manifest.Digest}}'
```

Then say how it was signed:

| You signed with | `"cosign"` value |
| --- | --- |
| a key pair (`cosign sign --key cosign.key …`) | `{"key": "cosign.pub"}` |
| keyless, from CI (e.g. GitHub Actions) | `{"identity": "https://github.com/ORG/REPO/.github/workflows/release.yml@refs/heads/main", "issuer": "https://token.actions.githubusercontent.com"}` |

For example, the Collector's own image is signed by
`https://github.com/Complear/compliance-artifact-collector/.github/workflows/release-image.yml@refs/tags/v<version>`.

The record says `verified: true`, `false` (the check failed; the Collector warns) or `null` (not
checked: no cosign, or no key/identity given). Checking needs network access to your registry.

Only a verified signature is evidence: it `supports` Art. 15(5) and Art. 17(1). A signature that
failed or was not checked supports nothing, and the record's `limitations` say why (e.g.
`signature-1: The image signature was not checked (cosign is not installed); …`). The artefact stays,
as the record of the image digest.

**Signed privately?** `cosign verify` also checks the signature's entry in a transparency log, the
public Rekor by default. If you sign internal images without one (`cosign sign --tlog-upload=false`),
a valid signature fails with `signature not found in transparency log`. Add one of:

| Your signatures are | Add to `"cosign"` | cosign runs with | The record says |
| --- | --- | --- | --- |
| kept off any log | `"tlog": false` | `--insecure-ignore-tlog=true` | `"tlog": false`: checked against the key only, no log was consulted |
| in your own Rekor | `"rekor_url": "https://rekor.internal.example"` | `--rekor-url https://rekor.internal.example` | `"tlog": true, "rekor_url": "…"` |

Without either, `"tlog": true` (the public log was checked). `"tlog": false` is meant for key pairs:
a keyless certificate is short-lived and needs the log's timestamp to be checked. `--rekor-url` is a
cosign 2 flag (the Docker image ships cosign 2.4.1); cosign 3 still accepts it but deprecates it.

## 7. Evaluations

Three forms:

- **A benchmark scorecard** (schema 0.1), e.g. from the compliance benchmark's `make scorecard`:
  list its path, `"evaluations": ["scorecard.json"]`. Metrics and clause tags are taken from it.
  Its limitations are preserved in the record’s `limitations`, prefixed with the evaluation’s artefact id.
- **A test report**, JUnit XML or [CTRF](https://ctrf.io) JSON, from any test runner in any
  language (pytest `--junitxml`, Jest, JUnit, Go `gotestsum`, …):
  `{"junit": "report.xml", "name": "Robustness suite", "supports": ["Art.15(4)"]}`, or `"ctrf": "ctrf.json"`.
  The record keeps the counts (`tests`: total, passed, failed, skipped) and a `pass_rate` metric.
  CTRF `pending` and `other` outcomes are included in `skipped`; the reported `passed` count
  is preserved. The pass rate excludes skipped outcomes; no rate is emitted when all tests are skipped.
- **An AI Testing Framework (AITF) run**: point at the executed module in the AITF data folder,
  `{"aitf": "data/modules/<run>/module.json", "supports": ["Art.9(2)"]}`. Its `file:///data/`
  locations resolve against that folder. A `scorecard.json` beside the run's `evaluation.json`
  supplies the metrics and clause tags; without one, every numeric metric of the evaluation is
  taken. `data.aitf` records the run: the executed module and template SHA-256, the payload id of
  every input and output artifact, and the image of each step. `examples/aitf` is a sample run.
- **Any other test** (TAI Scan, your own validation): enter it inline.

```json
{
  "tool": "AI Testing Framework",
  "name": "Nodule detection, held-out test set",
  "version": "2026-11",
  "date": "2026-11-10",
  "metrics": [
    {"name": "sensitivity", "value": 0.94, "n": 1200, "higher_is_better": true},
    {"name": "sensitivity_gap_by_sex", "value": 0.02, "n": 1200, "higher_is_better": false}
  ],
  "supports": ["Art.15(1)", "Art.15(3)", "Art.4a(1)", "Annex IV(2)(g)"]
}
```

`supports` lists the clauses the result is evidence for (accuracy: Art. 15(1)/(3); robustness:
Art. 15(4); bias: Art. 4a(1), formerly Art. 10(5); test documentation: Annex IV(2)(g)). Add other frameworks' clauses
as `"iso42001:9.1"`.

A single check with a pass/fail outcome needs no metrics: give `"result"` (`"pass"`, `"fail"`, or
anything else, such as `"inconclusive"`, which is recorded as skipped) and the record keeps it as a
one-test count. Add `"file"` (relative to `product.json`) to fingerprint the check's own evidence file.

```json
{"tool": "Release checklist", "name": "Penetration test sign-off", "date": "2026-11-16",
 "result": "pass", "file": "evidence/pentest-signoff.json", "supports": ["Art.15(5)"]}
```

## 8. Certificates

```json
{"kind": "notified_body_certificate", "issuer": "Your Notified Body", "notified_body_id": "1234",
 "number": "MDR-0042", "regulation": "MDR (EU) 2017/745 Annex IX",
 "valid_from": "2025-03-01", "valid_until": "2030-02-28", "file": "certificate.pdf"}
```

| `kind` | Default tag |
| --- | --- |
| `notified_body_certificate` | Art. 43(3) |
| `declaration_of_conformity` | Art. 47(1) |
| `ce_marking` | Art. 48 |
| `eu_database_registration` | Art. 49(1) |

`file` is optional; when given, its SHA-256 goes into the record. `notified_body_id` is the
four-digit NANDO number. Dates are `YYYY-MM-DD`.

## 8a. A second opinion: AIoD TAI Scan

Add a `tai_scan` block with TAI Scan's five fields and the record gets a `classification-1`
artefact: TAI Scan's risk level in its own words, mapped to a tier, its relevant articles, and
whether it agrees with the scope's tier. A disagreement becomes a limitation for a person to
resolve; TAI Scan never changes the scope.

```json
"tai_scan": {"role": "provider", "domain": "healthcare", "type": "medical device software",
             "input_data": "chest CT images", "intended_use": "detects and measures lung nodules"}
```

```sh
TAI_USER=... TAI_PASS=... python -m cac collect product.json --out out/record.json
```

`examples/nodesight/product-taiscan.json` is the NodeSight example with this block filled in.

`TAI_USER` and `TAI_PASS` are your AIoD account (the one you sign in with on the AIoD
marketplace); they go only to `aiodp-auth.aiodp.ai`. If that login is refused ("Invalid user
credentials") although the web form accepts you, sign in at https://tai-scan.aiodp.ai, run
`copy(sessionStorage.getItem("keycloak_token"))` in the browser console, and pass it as
`TAI_TOKEN` instead; it lasts a few minutes, enough for one record.
To collect offline, put a saved answer in the block: `"answer": {"level": "...", "articles": "..."}`.
Complear OS accepts `classification` artefacts from the version that lists the type; an older one
refuses the record.

## 9. Run, read the output, sign

```sh
python -m cac collect product.json --out out/record.json
python -m cac validate out/record.json        # prints "valid"
```

The record (`schema/conformity-record.schema.json`, version 0.3):

| Part | Holds |
| --- | --- |
| `record_id`, `created_at`, `collector` | a unique id, UTC time, Collector version |
| `subject` | name, version, provider, intended purpose, language |
| `scopes[]` | per framework: `framework` (key, version), `method` (`facts_supplied`, `reader` or `supplied`), `answers` to its scoping questions, `clauses` in scope; for the AI Act also the facts and `tier` |
| `artefacts[]` | `id` (`sbom-1`, `cbom-1`, `evaluation-2`, `classification-1`…), `type`, `title`, `supports` (`{framework, citation}` pairs), `source` (path + SHA-256), `data` |
| `limitations` | caveats, e.g. facts extracted by a language model, or an image signature that was not verified |

**Gaps** are the clauses in a scope that no artefact `supports`. The Collector does not list
them; Complear OS (or a `jq` one-liner) does:

```sh
jq -r '[.artefacts[].supports[] | "\(.framework) \(.citation)"] as $s
       | .scopes[] | .framework.key as $f | .clauses[] | "\($f) \(.)" | select(. as $c | $s | index($c) | not)' out/record.json
```

**Sign the record** so a recipient can check it was not changed:

```sh
cosign generate-key-pair                                   # once; keep cosign.key secret
python -m cac collect product.json --out out/record.json --sign-key cosign.key
cosign verify-blob --key cosign.pub --bundle out/record.json.bundle --insecure-ignore-tlog out/record.json
```

Send `record.json`, `record.json.bundle` and `cosign.pub`. Signing is offline by default.
`--transparency-log` also writes the signature to the **public** Sigstore log, which publishes the
record's hash, the signature and your public key (not the record's content); use it only if you
want that public timestamp.

**Send it to Complear OS.** Ask Complear to turn on *Conformity records API* for your
workspace (an alpha feature, switched on by Complear support). You then create an API key in *Settings → API keys* with the purpose
*Conformity record upload*, choosing the Project (the AI system) and *Project Documentation*.

```sh
export COMPLEAR_URL=https://<workspace>.complear.com COMPLEAR_UPLOAD_KEY=ck_live_...
python -m cac push out/record.json
```

Each artefact becomes a Project Documentation item, offered for review (never approved) and
connected to the Project's applied requirement for each tag. The reply lists what was `recorded`,
`duplicate` (sending the same record again is safe), `unmatched` tags, and the `scopes` whose
answers differ from those recorded in Complear. Complear never changes what applies; a person
does. A changed artefact under the same `record_id` is refused (409); collect a new record.
To send records from your own tool, the API is described in
[`schema/conformity-records-api.openapi.yaml`](schema/conformity-records-api.openapi.yaml)
(OpenAPI 3.1; the body is `schema/conformity-record.schema.json`).

**Send the test results too.** The record keeps a test report's counts as one evaluation, evidence
for the clauses it is tagged with. Complear OS can also record each test case, pass or fail, on the
**Design Verification** it verifies, so the requirements that verification covers show passing
or failing. Name the verification in the test: a `complear` property (`VR-3`), or `[VR-3]` in the
test's name. With pytest:

```python
def test_metal_artefact_density_does_not_saturate(record_property):
    record_property("complear", "VR-3")   # written into the JUnit report's <properties>
```

`record_property` needs pytest's `junit_family = xunit1` (in `pytest.ini`): the default xunit2
report has no per-test properties, and pytest warns on every such test.

Ask Complear to turn on *Test results API* too; you create a second API key with the purpose
*Test results upload*, choosing the branch that holds the Design Verifications. Then send the
record and the reports together:

```sh
export COMPLEAR_TEST_RESULTS_KEY=ck_live_...   # with COMPLEAR_URL and COMPLEAR_UPLOAD_KEY
python -m cac push out/record.json --test-results reports/junit.xml
```

`--test-results` takes JUnit XML or a CTRF JSON report, and repeats; it works without a record too.
Each report is sent as one run: in GitHub Actions or GitLab CI the run is that pipeline's (its id,
attempt, commit and URL), elsewhere set `CAC_RUN_ID` (and optionally `CAC_RUN_ATTEMPT`,
`CAC_RUN_COMMIT`, `CAC_RUN_URL`). Sending the same run again changes nothing. A result counts as
verification evidence only against an approved version of its Design Verification. With reports,
the reply is `{"record": …, "test_results": [{"report", "recorded", "duplicate", "unmatched"}]}`;
`unmatched` lists the cases that name no verification on the key's branch.

## 10. Letting a language model read the facts

Leave `"facts"` out and write a plain `subject.description`. The Collector then calls an
OpenAI-compatible endpoint:

```sh
# a local Ministral 3B, from the benchmark repo
(cd ../aiod-compliance-benchmark && make serve)            # http://127.0.0.1:8080/v1
READER_URL=http://127.0.0.1:8080/v1 python -m cac collect product.json --out out/record.json
# the example without facts: examples/nodesight/product-reader.json
# any other endpoint: READER_URL=..., READER_MODEL=..., READER_API_KEY=...
```

The record then says `"method": "reader"` and carries a limitation: **a person must confirm the
facts.** The description may be in any language the model reads; the benchmark measures English
only, so confirm the facts with extra care for other languages. On the benchmark, the small baseline model over-claims the Art. 6(3) exception; check that
fact in particular. In Docker, pass the variables with `-e` and make sure the container can reach
the endpoint.

## 11. In CI and on Kubernetes

**GitHub Actions.** The repository is also an action. It runs the published image on your checkout:

```yaml
- uses: Complear/compliance-artifact-collector@main
  with:
    product: compliance/product.json        # paths relative to the repository root
    out: compliance/record.json
    sign-key: ${{ secrets.COSIGN_PRIVATE_KEY }}     # optional
    cosign-password: ${{ secrets.COSIGN_PASSWORD }}
    # push: "true", complear-url: ..., complear-upload-key: ${{ secrets.COMPLEAR_UPLOAD_KEY }}
    # test-results: reports/junit.xml, complear-test-results-key: ${{ secrets.COMPLEAR_TEST_RESULTS_KEY }}
- uses: actions/upload-artifact@v4
  with:
    name: conformity-record
    path: compliance/record.json*
```

**GitLab CI.** Include the job template and extend it:

```yaml
include:
  - remote: https://raw.githubusercontent.com/Complear/compliance-artifact-collector/main/ci/gitlab/compliance-artifact-collector.gitlab-ci.yml

conformity-record:
  extends: .compliance-artifact-collector
  variables:
    CAC_PRODUCT: compliance/product.json
```

The record is kept as a job artefact. Optional CI/CD variables: `CAC_SIGN_KEY` (a *File* variable
with a cosign key) and `COSIGN_PASSWORD`; `CAC_PUSH: "true"` with `COMPLEAR_URL` and
`COMPLEAR_UPLOAD_KEY`; `CAC_TEST_RESULTS` (report paths) with `COMPLEAR_TEST_RESULTS_KEY`;
`TAI_TOKEN`; `CAC_TLS_ENDPOINTS` (a list of TLS servers, step 5a), which runs `tls-probe` first and
writes `tls.cdx.json` beside product.json, whose `"cbom"` must name it, or the job stops.

To keep the inventory current, run the job on a schedule: `tls-probe`, then `collect`, then `push`.

**Kubernetes.** `charts/compliance-artifact-collector` runs the Collector as a Job, or as a
CronJob with `cronJob.enabled=true`. The input folder (product.json and the files it names) comes
from `input.files` and `input.binaryFiles` (a ConfigMap; base64 for binary files such as PDFs) or `input.existingClaim` (a volume); the record goes to an
`emptyDir` and is printed to the pod log, or to a volume with `output.persistence.enabled=true`.

```sh
helm install nodesight charts/compliance-artifact-collector \
  --set-file 'input.files.product\.json=examples/nodesight/product.json' \
  --set-file 'input.files.sbom\.cdx\.json=examples/nodesight/sbom.cdx.json' \
  --set "input.binaryFiles.certificate\.pdf=$(base64 < examples/nodesight/certificate.pdf | tr -d '\n')"
kubectl logs job/nodesight-compliance-artifact-collector
```

Signing takes `signing.enabled=true` and `signing.existingSecret` (keys `cosign.key`, optional
`COSIGN_PASSWORD`); `envFromSecret` passes `TAI_*`, `COMPLEAR_*` or `READER_*` variables;
`push.enabled=true` sends the record. Pin `image.digest` to run exactly a signed release. The pod
runs as a non-root user with a read-only root filesystem.

## 12. Warnings and errors

| Message | Meaning, what to do |
| --- | --- |
| `signature-1: image signature not checked (…)` | no cosign or no key/identity: add `"cosign"` (step 6) |
| `signature-1: image signature failed verification (…)` | the image is not signed by that key/identity; the record still says `verified: false` |
| `signature-1: image signature failed verification (… signature not found in transparency log)` | the image was signed without a transparency log: add `"tlog": false` or `"rekor_url"` (step 6) |
| `error: image.cosign.tlog: expected true or false` (or `.rekor_url`) | fix the `"cosign"` block; `"tlog": false` and `"rekor_url"` exclude each other |
| `… supports Art.99(1), which is not a clause of the EU AI Act pack` | a typo or a clause outside the pack; citations look like `Art.15(3)`, `Art.48`, `Annex IV(2)(g)` |
| `… supports iso42001, which no scope in this record covers` | add that framework under `"scopes"`, or fix the `"<key>:"` prefix |
| `error: frameworks: iso42001 has no built-in scoping` | only `eu_ai_act` is built in; move it to `"scopes"` |
| `error: facts: bad value mdr_class='IV'` | a fact outside its allowed values (step 4) |
| `error: …: not a CycloneDX JSON SBOM` | the SBOM is SPDX or another format; regenerate with `-o cyclonedx-json` |
| `error: --sign-key needs cosign on PATH` | install cosign, or use the Docker image |
| `error: set COMPLEAR_TEST_RESULTS_KEY, CAC_RUN_ID (…)` | `--test-results` needs its own key, and a run id outside GitHub Actions and GitLab CI |
| `"unmatched": ["test_…"]` in `test_results` | those cases name no Design Verification on the key's branch: add a `complear` property or `[VR-n]` |

## Limits

- Only the EU AI Act is scoped by the Collector; other frameworks' scopes are carried as supplied.
- The default clause tags are Complear's reading of the AI Act; change any artefact's `supports`
  in `product.json` if your assessment differs.
- A CBOM is carried whole and may be at most 600 KB; the Collector does not run the code scanner.
- `tls-probe` sees only the servers you list, from where it runs. On TLS 1.2 with an ECDSA
  certificate, a group the server ranks below the certificate's own curve is not seen. A server that
  picks between several Diffie-Hellman primes shows the one it picks for the probe. Where a server's only key
  exchange is a prime under 1024 bits, its certificate is listed as unverified: no handshake completes.
- Not scoped: MDR class I devices that need a notified body, IVDR devices, general-purpose AI models.
- Image signature checking is tested against a stub, and was checked end to end against the
  Collector's own release image on ghcr.io (keyless, 0.3.0): `verified: true` for the release
  workflow's identity, `false` for any other. `--insecure-ignore-tlog=true` was checked end to end
  against a local registry with cosign 2.4.1 and 3.1.4 (an image signed with a key and no log
  fails without it and verifies with it), and the Collector's `"tlog": false` with cosign 3.1.4; `"rekor_url"` is tested against the stub only. Record signing and verification are
  tested with cosign 2.4.1.

## Terms of use

These terms apply to the Collector wherever you obtain it, including its listing on the AIoD
Marketplace. They add nothing to, and take nothing from, the Apache License 2.0 (`LICENSE`), which
governs your use, copying and modification of the code.

- **Free of charge, as is.** The Collector is provided without warranties or conditions of any
  kind and without liability, as set out in sections 7 and 8 of the licence.
- **Not legal advice.** The Collector gathers and tags evidence. It does not decide whether the
  evidence is sufficient, does not certify conformity, and does not replace a notified body, an
  auditor or your own regulatory assessment. Its clause tags are Complear's reading of the AI Act
  (see Limits).
- **Your data stays with you.** The Collector runs in your own environment and sends nothing to
  Complear. It contacts another service only when you ask it to, and that service's terms apply:
  - AIoD TAI Scan (sign-in at `aiodp-auth.aiodp.ai`, then the TAI Scan API), with the five fields
    of the `tai_scan` block, when you set `TAI_USER`/`TAI_PASS` or `TAI_TOKEN` (section 8a);
  - the language-model endpoint you name in `READER_URL`, with `subject.description` (section 10);
  - the public Sigstore log, with the record's hash, signature and public key, when you pass
    `--transparency-log` (section 9);
  - your own Complear workspace, with the record, when you run `push` (section 9).

  Keep personal data out of the descriptions you send.
- **Your records are yours.** You are responsible for the records you produce and share, and for
  your right to include each piece of evidence in them.
- **Complear OS is separate.** It is a commercial product under its own terms and conditions;
  sending a record to it is governed by those terms.
- **Support** is best effort, through GitHub issues on this repository, with no service levels.
  Contact: contact@complear.com.
- **Changes.** These terms are versioned with the code; the version in the release you use applies.

## Licence

Apache 2.0 (see `LICENSE`). Built by Complear for AIoD, programme AGILE-AI.
