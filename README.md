# IoTBOM Sentinel

**An offline, evidence-first SBOM/CBOM quality auditor for embedded and IoT software supply chains.** Python 3.9+, standard library only. No network, cloud, API, AI provider, or dependency installation required.

> **Research prototype, not a vulnerability scanner or compliance verdict.** Keyword indicators are heuristics. Local advisory matches are exact-match results against user-provided data, not verified findings.

## Why this tool?
BOMs are inputs to downstream supply-chain reviews. Missing versions, weak identifiers, malformed purls/checksums, duplicated package identifiers, dangling dependency edges, and absent license/provenance metadata can make inventories difficult to audit. IoTBOM Sentinel focuses on transparent, offline checks that can run on small machines and inside build pipelines.

## Features
- CycloneDX JSON and SPDX JSON inventory parsing (selected fields; not full schema validation)
- Stable rule IDs, severity, evidence, and actionable recommendation in each finding
- Checks for document metadata, empty/malformed component entries, missing version/name/license/supplier, purl shape, duplicate name/version or purl, checksum formatting and legacy hash indicators
- Dependency/relationship reference checks for dangling IDs
- Crypto-related metadata indicators, explicitly heuristic
- Optional **local advisory file** exact component name or purl + version matching
- Text, JSON, and SARIF 2.1.0 output; CI exit-code gate
- Input size limit, deterministic ordering, zero third-party dependencies

## Quick start
```bash
python3 src/iotbom_sentinel.py fixtures/sample-clean-cyclonedx.json
python3 src/iotbom_sentinel.py fixtures/sample-risky-cyclonedx.json
python3 src/iotbom_sentinel.py fixtures/sample-spdx.json --format json --output report.json
python3 src/iotbom_sentinel.py fixtures/sample-cyclonedx.json --format sarif --output findings.sarif
python3 -m unittest discover -s tests -v
python3 benchmark/run_synthetic_evaluation.py
```

For GitHub code scanning or compatible SARIF consumers, use `--format sarif`. Text output is for humans, JSON for automation, and SARIF for result interchange.

## Local advisory data (optional)
The tool does not fetch vulnerabilities or infer CVEs. You may supply a local JSON file, for example:
```bash
python3 src/iotbom_sentinel.py fixtures/sample-cyclonedx.json --advisory-db fixtures/local-advisories.example.json
```
Schema:
```json
{"advisories":[{"id":"LOCAL-EXAMPLE-1","purl":"pkg:pypi/example@1.0.0","version":"1.0.0"}]}
```
Matching is exact version + purl (preferred) or exact component name + version. This is only a matching convenience: advisory content, affected ranges, and applicability must be independently checked. Do not treat the sample advisory as real.

## Rules (v0.2)
| Rule | Severity | Description |
|---|---|---|
| BOM-001 | ERROR | CycloneDX marker inconsistent |
| BOM-002 | WARNING | Spec version missing |
| BOM-003 | INFO | CycloneDX serial missing |
| BOM-004 | WARNING | SPDX document ID missing |
| BOM-005 | WARNING | Inventory empty |
| BOM-006 | ERROR | Component entry malformed |
| BOM-007 | INFO | Document timestamp/creation metadata missing |
| BOM-008 | ERROR | Dependency/relationship structure malformed |
| BOM-009 | WARNING | Dangling dependency or relationship reference |
| BOM-010 | ERROR | Duplicate component reference identifier |
| COMP-001 | ERROR | Component name missing |
| COMP-002 | WARNING | Version missing or non-specific |
| COMP-003 | WARNING | Duplicate name/version |
| COMP-004 | INFO | purl absent |
| COMP-005 | WARNING | License absent/unknown |
| COMP-006 | INFO | Supplier absent |
| COMP-007 | WARNING | purl basic syntax appears malformed |
| COMP-008 | WARNING | Duplicate purl |
| COMP-009 | INFO | License needs interpretation |
| COMP-010 | WARNING | Checksum record incomplete/malformed |
| COMP-011 | WARNING | Checksum length/encoding invalid for recognized algorithm |
| COMP-012 | WARNING | Legacy MD5/SHA-1 checksum indicator |
| COMP-013 | INFO | Artifact checksum metadata absent |
| CRYPTO-001 | INFO | Crypto-related metadata indicator |
| CRYPTO-002 | WARNING | Weak/deprecated crypto keyword indicator |
| VULN-001 | WARNING | Exact match to a user-supplied local advisory |
| INPUT-001 | ERROR | Input file could not be analyzed |

Severity is a prioritization label, not a risk score. Rules operate on selected JSON fields and may not reflect full specification semantics.

## Evaluation
The included 14-case controlled synthetic test checks seven selected rules with one positive and one negative case each. The cases all matched their designed labels in this release. **This is a functional smoke test, not an accuracy benchmark**: it is tiny, constructed, and does not establish real-world precision, recall, false-positive rates, or IoT security efficacy. A separate 23-test unit suite exercises parser/CLI behaviors.

Reproduce:
```bash
python3 benchmark/run_synthetic_evaluation.py
```
It writes `benchmark/synthetic-results.json`.

## CI
GitHub Actions runs the unittest suite and the synthetic smoke evaluation on push and pull request. See `.github/workflows/tests.yml`.

## Limitations
- Selected-field inspection; no full CycloneDX/SPDX schema conformance
- No source, binary, firmware, image, runtime, or network inspection
- No CVE feed or version-range engine
- No proof a cryptographic algorithm is enabled or used
- purl validation is intentionally lightweight, not a complete package-url parser
- license identifiers/expressions are not legal advice or full SPDX validation
- local advisory matches are exact and unverified
- synthetic tests are not a representative dataset

## Research and competition positioning
The defensible current contribution is a small offline, dependency-free, evidence-oriented checker with cross-reference checks and interchange outputs. Do **not** claim that the approach is novel or outperforms established tools without a systematic comparison. The paper is a research manuscript draft; it must be adapted to the competition's official template and authorship details before submission.

## License
MIT. See `LICENSE`.
