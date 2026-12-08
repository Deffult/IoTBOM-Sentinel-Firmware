# IoTBOM Sentinel Firmware Edition 0.4.0

**IoTBOM Sentinel is the verification core; BomLens performs firmware unpacking/component discovery; the TRIDENT reconciliation layer compares the supplier-declared BOM with the firmware-observed BOM.**

This is an orchestration integration. It does not copy or reimplement BomLens. BomLens must be installed separately and requires Docker Engine 20.10+ plus its firmware image. The firmware image contains the unpacking and binary identification toolchain. See https://sktelecom.github.io/bomlens/guides/firmware/.

## Capabilities

- All IoTBOM Sentinel 0.4.0 checks retained: CycloneDX/SPDX selected-field checks, artifact checksum verification, CBOM, AI-BOM, VEX, local advisories, NTIA profile, JSON/SARIF outputs.
- BomLens firmware scan: delegates unpacking and firmware component identification to BomLens.
- TRIDENT-style evidence reconciliation: PURL/CPE/name-version identity matching; declared-but-not-observed, observed-but-not-declared, version and SHA-256 discrepancies.
- Unified JSON + Markdown report with firmware/BOM SHA-256, component counts, source reports, command provenance and explicit limitations.

## Requirements

- Python 3.9+
- Docker Engine 20.10+ running
- BomLens CLI archive/repository and its firmware image available
- No Python runtime dependencies for the Sentinel engine/integration

## Run

```bash
python3 -m pip install .
sentinel-firmware \
  --firmware ./router-firmware.bin \
  --bomlens-script /opt/bomlens/scripts/scan-sbom.sh \
  --declared-bom ./supplier-bom.cdx.json \
  --project Router --version 1.2.0 \
  --output ./assessment
```

If BomLens has already generated its CycloneDX file:

```bash
sentinel-firmware --firmware ./router-firmware.bin \
  --observed-bom ./Router_1.2.0/Router_1.2.0_bom.json \
  --declared-bom ./supplier-bom.cdx.json --output ./assessment
```

Outputs: `sentinel-firmware-report.json`, `sentinel-firmware-report.md`, and the individual Sentinel JSON reports.

Run tests:

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s src -p 'test_*.py' -v
```

## Important interpretation limits

- BomLens must complete the firmware scan; this wrapper does not claim to unpack firmware itself.
- A component missing from BomLens output is not proven absent. Encryption, unsupported formats, static linking and incomplete extraction can affect discovery.
- Matching a declared checksum proves equality to that digest, not trustworthiness of the supplier declaration.
- Name/version matching can be ambiguous; PURL and CPE are preferred.
- Sentinel does selected-field BOM checks, not full CycloneDX/SPDX schema validation.
- Risk priority score is deterministic triage only, not probability, exploitability, certification, or compliance attestation.

## Upstream projects

- BomLens (Apache-2.0): https://github.com/sktelekom/bomlens
- CycloneDX: https://cyclonedx.org/specification/overview/
- SPDX: https://spdx.dev/specifications/

BomLens is invoked as a separately installed tool. Its upstream source and license remain unchanged; consult its repository for its current license and notices.

---

## Core IoTBOM Sentinel Documentation

# IoTBOM Sentinel

### Evidence-Driven SBOM & CBOM Quality Analysis for Embedded and IoT Supply Chains

**IoTBOM Sentinel is an offline-first, deterministic SBOM/CBOM quality auditor designed to identify structural weaknesses, incomplete component metadata, suspicious inventory patterns, and traceability gaps in software bills of materials used across embedded and IoT projects.**

It transforms raw CycloneDX and SPDX JSON inventories into structured, evidence-backed findings that developers and security reviewers can inspect, reproduce, automate, and integrate into existing engineering workflows.

<p align="center">

**Offline by Design · Evidence First · Dependency Free · CI Ready**

</p>

---

## Overview

Software and firmware supply chains depend on accurate component inventories. However, an SBOM is only useful when its contents are sufficiently complete, internally consistent, and traceable.

Missing versions, ambiguous licensing information, malformed package identifiers, duplicate components, invalid checksums, and unresolved dependency references can undermine inventory reliability before a security review even begins.

IoTBOM Sentinel addresses this quality-assurance layer.

Rather than presenting opaque security scores or claiming to discover every vulnerability, it evaluates selected SBOM/CBOM fields using deterministic rules. Each finding includes a rule identifier, severity, supporting evidence, and a practical recommendation.

The result is an auditable assessment that can be reproduced locally without sending inventory data to external services.

## Core Capabilities

| Capability | Description |
|---|---|
| Multi-format inventory analysis | Parses selected fields from CycloneDX JSON and SPDX JSON |
| Evidence-backed findings | Provides stable rule IDs, severity, evidence, and remediation guidance |
| Component metadata auditing | Examines names, versions, suppliers, licenses, and package identifiers |
| Identifier consistency | Detects duplicate component identifiers and repeated package URLs |
| Dependency integrity | Identifies malformed structures and unresolved dependency or relationship references |
| Checksum quality checks | Examines checksum records, recognized algorithms, encoding, and legacy hash indicators |
| Cryptographic metadata indicators | Flags crypto-related and potentially weak or deprecated algorithm keywords |
| Local advisory matching | Supports optional exact matching against user-provided advisory data |
| Machine-readable reporting | Generates JSON and SARIF 2.1.0 alongside human-readable text |
| CI integration | Provides configurable exit-code gating for automated workflows |
| Offline execution | Operates locally without network access or external API calls |
| Minimal attack surface | Uses Python's standard library without third-party runtime dependencies |

## Design Principles

### 1. Evidence Before Conclusions

Every finding is intended to be inspectable.

IoTBOM Sentinel does not simply label an inventory as secure or insecure. It identifies the specific condition that triggered a rule and provides evidence that a reviewer can independently verify.

### 2. Offline-First Processing

SBOM and CBOM files can contain sensitive information about internal software architecture and product composition.

The analyzer processes supplied files locally. It does not require a cloud account, external vulnerability API, AI service, or online database.

### 3. Deterministic Analysis

The same input and configuration should produce consistently ordered findings.

This makes the tool suitable for repeatable local reviews, automated testing, and CI pipeline checks.

### 4. Actionable Output

Findings are structured around four elements:

- Rule identifier
- Severity classification
- Evidence from the analyzed inventory
- Recommended corrective action

### 5. Explicit Scope Boundaries

IoTBOM Sentinel focuses on inventory quality and selected metadata indicators. It does not confuse metadata validation with vulnerability discovery, exploitability analysis, or security certification.

---

## Architecture

The analysis workflow is organized around a straightforward processing pipeline:

```text
SBOM / CBOM Input
|
v
Input Validation & Limits
|
v
Format Identification
/           \
v             v
CycloneDX JSON   SPDX JSON
\             /
v           v
Inventory Extraction
|
v
Deterministic Rule Engine
|
+---------+---------+
|         |         |
v         v         v
Metadata  Structural  Crypto &
Checks    Checks     Advisory
|         |         |
+---------+---------+
|
v
Evidence Collection
|
v
Finding Aggregation
|
+---------+---------+
|         |         |
v         v         v
Text      JSON     SARIF 2.1.0
|
v
CI Exit-Code Gate
```

The implementation is contained in a lightweight Python application and uses the standard library for its runtime functionality.

For additional implementation details, see [`docs/architecture.md`](docs/architecture.md).

## Supported Input Formats

### CycloneDX JSON

Supports inspection of selected document and component fields, including:

- BOM metadata
- Component names and versions
- Suppliers and licenses
- Package URLs
- Component identifiers
- Hash metadata
- Dependency references
- Crypto-related metadata indicators

### SPDX JSON

Supports inspection of selected document, package, and relationship fields, including:

- SPDX document identifiers
- Package names and versions
- License metadata
- Supplier information
- Package references
- Checksums
- Relationship references

**Compatibility note:** This release does not implement complete CycloneDX or SPDX schema validation. It inspects selected JSON fields and structures.

## Rule Engine

IoTBOM Sentinel uses stable rule identifiers to make findings easier to reference in reports, tests, and automation.

### Rule Categories

| Category | Coverage |
|---|---|
| BOM | Document metadata, inventory structure, dependencies, and references |
| COMP | Component identity, versions, licenses, suppliers, purls, duplicates, and checksums |
| CRYPTO | Cryptographic metadata indicators and weak/deprecated keyword indicators |
| VULN | Exact matching against optional local advisory data |
| INPUT | Input analysis failures |

### Severity Model

- **ERROR:** A structural or analysis condition that requires attention.
- **WARNING:** A potential quality or consistency issue.
- **INFO:** An informational observation or missing optional metadata.

Severity is a prioritization label, not a calculated risk score.

### Complete Rule Reference

| Rule | Severity | Description |
|---|---|---|
| BOM-001 | ERROR | CycloneDX marker inconsistency |
| BOM-002 | WARNING | Missing specification version |
| BOM-003 | INFO | Missing CycloneDX serial number |
| BOM-004 | WARNING | Missing SPDX document ID |
| BOM-005 | WARNING | Empty inventory |
| BOM-006 | ERROR | Malformed component entry |
| BOM-007 | INFO | Missing document timestamp or creation metadata |
| BOM-008 | ERROR | Malformed dependency or relationship structure |
| BOM-009 | WARNING | Dangling dependency or relationship reference |
| BOM-010 | ERROR | Duplicate component reference identifier |
| COMP-001 | ERROR | Missing component name |
| COMP-002 | WARNING | Missing or non-specific version |
| COMP-003 | WARNING | Duplicate name/version combination |
| COMP-004 | INFO | Missing package URL |
| COMP-005 | WARNING | Missing or unknown license |
| COMP-006 | INFO | Missing supplier |
| COMP-007 | WARNING | Potentially malformed package URL |
| COMP-008 | WARNING | Duplicate package URL |
| COMP-009 | INFO | License metadata requires interpretation |
| COMP-010 | WARNING | Incomplete or malformed checksum record |
| COMP-011 | WARNING | Invalid checksum length or encoding for a recognized algorithm |
| COMP-012 | WARNING | Legacy MD5/SHA-1 checksum indicator |
| COMP-013 | INFO | Missing artifact checksum metadata |
| CRYPTO-001 | INFO | Crypto-related metadata indicator |
| CRYPTO-002 | WARNING | Weak/deprecated crypto keyword indicator |
| VULN-001 | WARNING | Exact match against a user-supplied local advisory |
| INPUT-001 | ERROR | Input file could not be analyzed |

## Reporting & Interoperability

IoTBOM Sentinel provides three output formats for different stages of the engineering workflow.

### Text Reports

Designed for direct terminal inspection and interactive analysis.

### JSON Reports

Designed for scripting, downstream processing, and custom automation.

### SARIF 2.1.0

Designed for interoperability with SARIF-compatible tooling and code-scanning workflows.

Example:

```bash
python3 src/iotbom_sentinel.py \
fixtures/sample-risky-cyclonedx.json \
--format sarif \
--output findings.sarif
```

SARIF output provides a standardized representation of analysis results. Compatibility with a particular platform depends on that platform's SARIF ingestion support and configuration.

---

## Installation & Quick Start

### Requirements

- Python 3.9 or later
- Linux, macOS, or another Python-compatible environment
- No third-party Python packages required

### Clone the Repository

```bash
git clone https://github.com/Deffult/IoTBOM-Sentinel-Firmware.git
cd IoTBOM-Sentinel-Firmware
```

### Analyze a Clean CycloneDX Inventory

```bash
python3 src/iotbom_sentinel.py \
fixtures/sample-clean-cyclonedx.json
```

### Analyze a Risky CycloneDX Inventory

```bash
python3 src/iotbom_sentinel.py \
fixtures/sample-risky-cyclonedx.json
```

### Analyze an SPDX Inventory

```bash
python3 src/iotbom_sentinel.py \
fixtures/sample-spdx.json
```

### Export JSON

```bash
python3 src/iotbom_sentinel.py \
fixtures/sample-cyclonedx.json \
--format json \
--output report.json
```

### Export SARIF

```bash
python3 src/iotbom_sentinel.py \
fixtures/sample-cyclonedx.json \
--format sarif \
--output findings.sarif
```

### Inspect CLI Options

```bash
python3 src/iotbom_sentinel.py --help
```

---

## Local Advisory Matching

IoTBOM Sentinel optionally supports a local JSON advisory file.

This feature enables exact matching against advisory information supplied by the user without downloading vulnerability feeds or contacting external services.

Example:

```bash
python3 src/iotbom_sentinel.py \
fixtures/sample-cyclonedx.json \
--advisory-db fixtures/local-advisories.example.json
```

Expected structure:

```json
{
	"advisories": [
	{
		"id": "LOCAL-EXAMPLE-1",
		"purl": "pkg:pypi/example@1.0.0",
		"version": "1.0.0"
	}
	]
}
```

Matching uses exact version and package URL where available, or exact component name and version.

**Important:** The tool does not verify advisory authenticity, affected version ranges, exploitability, or actual vulnerability status. The included example is illustrative, not a real vulnerability record.

---

## Continuous Integration

The repository includes a GitHub Actions workflow that runs:

- Python unit tests
- The controlled synthetic evaluation

The CLI also supports configurable exit-code gating through `--fail-on`, enabling automated workflows to fail when findings reach a selected severity threshold.

Example:

```bash
python3 src/iotbom_sentinel.py \
fixtures/sample-risky-cyclonedx.json \
--fail-on error
```

The CI workflow is available at:

[` .github/workflows/tests.yml `](.github/workflows/tests.yml)

---

## Testing & Evaluation

The project includes a dedicated unit test suite and a controlled synthetic evaluation script.

### Unit Tests

The current release includes **23 unit tests** covering selected parser and CLI behaviors.

Run:

```bash
python3 -m unittest discover -s tests -v
```

### Synthetic Evaluation

The included evaluation contains 14 controlled cases covering seven selected rules.

Each selected rule has:

- One designed positive case
- One designed negative case

In the recorded evaluation, all 14 cases matched their expected labels.

| Metric | Recorded result |
|---|---:|
| Test cases | 14 |
| Passed | 14 |
| Failed | 0 |
| Selected rules | 7 |
| Precision | 1.00 |
| Recall | 1.00 |
| F1-score | 1.00 |

**Interpretation matters:** These values describe a small, constructed test set. They do not establish real-world detection accuracy, generalization, IoT security effectiveness, or superiority over other SBOM tools.

Reproduce the evaluation:

```bash
python3 benchmark/run_synthetic_evaluation.py
```

---

## Example Use Cases

IoTBOM Sentinel can support:

- Pre-release SBOM quality checks for embedded software
- Metadata review during IoT component inventory preparation
- Detection of missing or inconsistent component identifiers
- Dependency-reference integrity checks
- Local review of supplied component advisory records
- Automated inventory-quality gates in CI pipelines
- Repeatable offline assessment in restricted environments
- Generation of structured reports for engineering review

These are intended application scenarios, not claims of validated production deployment.

---

## Security & Privacy

The analyzer is designed to operate locally and avoid unnecessary data exposure.

Its current operating model includes:

- No external network dependency for analysis
- No cloud processing
- No external API requirement
- No AI provider integration
- No third-party Python runtime dependencies
- Configurable input size limits
- Structured and deterministic reporting

For vulnerability disclosure and security-related concerns, see [`SECURITY.md`](SECURITY.md).

---

## Limitations & Non-Goals

IoTBOM Sentinel is an SBOM/CBOM quality auditor, not a complete software supply-chain security platform.

The current release does not provide:

- Full CycloneDX or SPDX schema conformance validation
- Source-code analysis
- Binary, firmware, or filesystem inspection
- Container or firmware image scanning
- Runtime behavior monitoring
- Network traffic analysis
- CVE database synchronization
- Version-range vulnerability resolution
- Exploitability assessment
- Cryptographic implementation verification
- Legal license compliance decisions
- Security certification or compliance verdicts

Cryptographic checks are metadata-based heuristics. Local advisory results are exact-match convenience checks, not verified vulnerability determinations.

---

## Project Status

**Release:** v0.2.0  
**Language:** Python  
**Minimum Python version:** 3.9  
**Runtime dependencies:** Python standard library only  
**Input formats:** CycloneDX JSON and SPDX JSON selected fields  
**Output formats:** Text, JSON, SARIF 2.1.0  
**Execution model:** Offline-first  
**License:** MIT

This release is a research-oriented engineering prototype focused on transparent, reproducible SBOM/CBOM quality checks.

---

## Roadmap

Potential future research and engineering directions include:

- Broader CycloneDX and SPDX field coverage
- Stronger standards-aware validation
- More comprehensive package URL parsing
- Expanded dependency graph analysis
- Optional integration with trusted vulnerability intelligence sources
- Version-range-aware advisory matching
- Larger real-world evaluation datasets
- Comparative evaluation against established SBOM analysis tools
- Additional firmware and embedded-system inventory workflows

Roadmap items are prospective and are not represented as implemented features in v0.2.0.

---

## Contributing

Contributions that improve correctness, reproducibility, standards coverage, testing, and documentation are welcome.

Before proposing a change:

1. Review the existing architecture and rule definitions.
2. Add or update tests for behavioral changes.
3. Preserve deterministic output where applicable.
4. Clearly document heuristic behavior and limitations.
5. Avoid introducing unnecessary runtime dependencies.

---

## License

Released under the MIT License. See [`LICENSE`](LICENSE).

## Author & Project

**IoTBOM Sentinel**  
Repository: https://github.com/Deffult/IoTBOM-Sentinel-Firmware  
Developer profile: https://github.com/Deffult/

**Built for transparent inventory analysis, reproducible evidence, and practical embedded software supply-chain quality assurance.**
