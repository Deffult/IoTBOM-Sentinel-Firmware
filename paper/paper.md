# IoTBOM Sentinel: Offline Verification of SBOM, CBOM and AI-BOM Claims for IoT Firmware

**Author(s):** [Complete before submission]  
**Affiliation:** [Complete before submission]  
**Manuscript status:** pre-submission draft of a research prototype report  
**Software release:** 0.4.0 (2026-12-08)

## Abstract
Bills of materials for software (SBOM), cryptography (CBOM) and AI (AI-BOM) are increasingly requested for IoT products, but a BOM is only a claim about what a firmware image contains. Most tooling checks that a BOM is well formed; far less checks it against the artifacts that are actually shipped. This paper presents IoTBOM Sentinel, an offline, dependency-free verifier written in the Python standard library. It checks (i) the internal consistency of CycloneDX and SPDX JSON documents, (ii) declared checksums against the real files in a release directory, reporting tampered, missing and undeclared artifacts, and (iii) structured CBOM, AI-BOM and VEX content, such as deprecated algorithms or protocol versions, expired certificates, model weights without an integrity digest and unjustified not-affected statements. Findings carry stable rule identifiers, evidence and recommendations and are emitted as text, JSON or SARIF 2.1.0. We evaluate the tool with a 915-mutant mutation analysis over clean synthetic BOMs, metamorphic invariance tests, a scalability measurement and a 43-test suite including structural fuzzing. All injected defects were detected and benign transformations never changed the findings. These experiments were designed by the tool's author; they show rule sensitivity, regression safety and low cost, not accuracy on real firmware BOMs, a measurement we identify as the necessary next step. The tool is not a vulnerability scanner, schema validator or compliance certifier.

**Keywords:** IoT security; SBOM; CBOM; AI-BOM; software supply chain; artifact verification; SARIF; reproducibility

## 1. Introduction
IoT and embedded products combine an operating system, protocol stacks, third-party libraries, cryptographic code and, increasingly, machine-learning models. Regulation and procurement practice now ask manufacturers for machine-readable inventories of these components [7, 4, 3]. The value of such an inventory depends on its accuracy: a library may be replaced after the BOM was generated, an extra binary may ship without any BOM line, a checksum may be a dummy value, a CBOM may still list SHA-1 or TLS 1.0, and a model file may have no integrity digest at all.

We therefore treat a BOM as a *claim to be verified* rather than only a document to be validated. IoTBOM Sentinel makes three kinds of checks, all offline and with no dependencies beyond the Python standard library so that it can run on small build machines and in air-gapped pipelines:

1. **Consistency:** identity, version pinning, purl shape, licenses, duplicate and dangling references, checksum shape, document metadata.
2. **Evidence:** recompute digests of the real artifacts and compare them with the BOM; report missing and undeclared files.
3. **Content of CBOM, AI-BOM and VEX:** structured checks on cryptographic assets, ML models, datasets and embedded vulnerability-exploitability statements.

### Contributions
1. An offline artifact verifier that confines paths to the release directory, ignores symbolic links and supports SHA-2, SHA-3, BLAKE2b, SHA-1 and MD5 declared digests.
2. A rule engine with one rule catalog (48 rules) that drives output, SARIF metadata, documentation and tests, covering SBOM, CBOM, AI-BOM, VEX and an NTIA minimum-element profile.
3. Evidence-bearing findings in text, JSON and SARIF 2.1.0 with artifact locations and stable fingerprints, a baseline mechanism and CI-oriented exit codes.
4. An evaluation methodology that is explicit about its limits: mutation analysis, metamorphic invariance, scalability and structural fuzzing, with all scripts and fixtures included.

We do **not** claim algorithmic novelty of individual checks, superiority over other tools, or real-world detection accuracy.

## 2. Background and related tooling
CycloneDX [2] and SPDX [1] are the dominant machine-readable BOM formats. CycloneDX 1.6 describes cryptographic assets for CBOMs [8], and CycloneDX also carries machine-learning model cards and VEX statements [2]. The NTIA minimum elements [4] define a baseline set of fields; package URLs [5] give components portable identifiers; SARIF [6] is a common interchange format for analysis results.

Existing BOM tooling falls broadly into schema validators, quality scorers, vulnerability scanners and generators. We did not perform a systematic survey or run a head-to-head comparison, so we make no claim about what other tools do or do not support; `docs/feature-matrix.md` describes the comparison that would be required. Our aim is a small verifier whose distinguishing scope is offline checking of the BOM *against shipped artifacts* together with structured CBOM and AI-BOM review.

## 3. Threat model and scope
The BOM, advisory file, baseline file and artifact directory are untrusted inputs. We consider: replacement or addition of shipped files after BOM generation (T1, T2); BOM entries without artifacts (T3); dummy or malformed checksums (T4); weak or expired cryptography declared in a CBOM (T5); swapped or unprovenanced models and datasets (T6); unjustified or dangling VEX statements (T7); and attacks on the checker itself through huge, deeply nested or path-traversing input (T8).

Out of scope are a forged BOM accompanied by forged artifacts that agree with each other (which needs signatures or attestations), compromised build systems, runtime behavior, exploitability, firmware unpacking, CVE retrieval, and confirming that a declared algorithm is actually used by the code. A matching digest shows only that a file equals what the BOM says.

## 4. Design
### 4.1 Pipeline
A size-bounded reader parses JSON, detects CycloneDX or SPDX, and normalizes both into one internal component model (name, version, type, reference, purl, licenses, supplier, normalized hashes, path hint). Rules run on this model, so each rule is format independent. Findings are sorted deterministically, optionally filtered by a baseline, and rendered as text, JSON or SARIF. A rule catalog is the single source of IDs, severities and titles.

### 4.2 Rule families
**Table.** Rule families (48 rules; all listed by `--list-rules`).

| Family | IDs | # | Checks |
|---|---|---|---|
| Document and graph | BOM-001 ... BOM-012 | 12 | format marker, spec version, serial, timestamp, author/tool; malformed entries; dangling and duplicate references; orphan components |
| Component | COMP-001 ... COMP-014 | 14 | name, pinned version, duplicates, purl shape, license, supplier, checksum shape, legacy and placeholder digests |
| Crypto heuristics | CRYPTO-001 ... CRYPTO-002 | 2 | keyword indicators on ordinary components (low confidence) |
| CBOM | CBOM-001 ... CBOM-006 | 6 | weak algorithms, quantum-vulnerable public-key note, deprecated TLS/SSL, expired certificates, incomplete assets |
| AI-BOM | AI-001 ... AI-004 | 4 | model card, model checksum, training-data references, dataset provenance |
| VEX | VEX-001 ... VEX-002 | 2 | dangling affects-refs, unjustified not-affected |
| Verification | VER-001 ... VER-005 | 4 | tampered, missing, undeclared artifacts; path escape |
| Profile, advisory, input | INPUT-001 ... VULN-001 | 4 | NTIA minimum elements; local advisory match; unreadable input; internal error |

### 4.3 Artifact verification
Given a directory, the verifier indexes regular files (at most 20,000; symbolic links skipped). For each component with at least one well-formed, non-placeholder declared checksum:

- If the BOM gives a path (a `iotbom:path` property, CycloneDX `evidence.occurrences[].location`, or SPDX `packageFileName`), the path is resolved and must stay inside the directory (otherwise `VER-005`); a missing file gives `VER-002`; each declared digest is recomputed and a difference gives `VER-001`.
- Otherwise the verifier searches for any file whose digest equals the strongest declared algorithm; failure gives `VER-002` with a note that file absence and content change cannot be told apart without a path.
- Files not referenced by any component are reported as `VER-003`.

Digests are computed lazily, cached per file and algorithm, in 1 MiB chunks.

### 4.4 CBOM, AI-BOM, VEX
For CycloneDX `cryptographic-asset` components the tool reads `cryptoProperties`: algorithm names and parameters are checked against deprecated or weak sets (MD5, SHA-1, DES/3DES, RC4, ECB, RSA below 2048 bits); public-key algorithms without a post-quantum security level yield an informational readiness note (`CBOM-003`, not a defect); TLS/SSL versions below 1.2 and certificates whose `notValidAfter` precedes a reference date (`--as-of`, default today) are flagged. Machine-learning models are checked for a model card, an integrity checksum and training-dataset references; `data` components for provenance. Embedded VEX statements are checked for references to components absent from the BOM and for *not_affected* or *false_positive* without justification.

### 4.5 Advisories, profiles and coverage
An optional local advisory file supports exact matches and version ranges (for example `>=3.0.0,<3.3.0`) using a small numeric comparator; unparsable versions never match. No vulnerability data is fetched, and matches must be verified independently. `--profile ntia` adds checks for the NTIA minimum elements [4]. Every report includes per-field coverage percentages (version, purl, license, supplier, checksum), a simple metric for comparing BOM completeness across releases.

## 5. Implementation
The tool is a single Python module (954 lines) targeting Python 3.9 or later and using only the standard library. Hardening: input size limit, bounded recursion, path containment, no symlink following, bounded file index, and internal errors reported as a finding (`INPUT-002`) rather than a crash. Exit status is 0 below the threshold, 1 for findings at or above `--fail-on`, and 2 for input or usage errors. A GitHub Actions workflow runs the tests on Python 3.9 to 3.13, checks that the verified fixture passes and the tampered fixture fails, and uploads SARIF.

## 6. Evaluation
### 6.1 Setup and caveats
All experiments use synthetic data created by the tool's author with deterministic seeds (`benchmark/run_evaluation.py`). Clean seeds are three device-like CycloneDX BOMs with 6, 12 and 24 components whose artifacts are real files with real digests; each yields no findings, with and without artifact verification. **The experiments measure whether rules fire as specified, not how well they perform on real BOMs.** While building the harness, three kinds of mistakes in the operator specifications (a wrong expected rule, added components left unconnected in the dependency graph, and undeclared but legitimate side effects of some operators) were found and corrected before the reported run; separately, a review of release 0.4.0 found four defects fixed here (SPDX checksum values were not read, `NOASSERTION` licence ids in CycloneDX were not flagged, one rule was unreachable, and fixtures used dummy digests).

### 6.2 Mutation analysis
Each of 36 fault operators injects one defect into a seed; operators are applied to every applicable component. A mutant counts as detected if all expected rules fire; a mutant has collateral findings if other rules fire that are neither in the seed nor an expected consequence of the operator.

**Table.** Mutation analysis on synthetic seeds (author-constructed; not accuracy).

| Fault family | Ops | Mutants | Detected | Collat. |
|---|---|---|---|---|
| Component identity and metadata | 10 | 420 | 420 | 0 |
| Checksums | 4 | 168 | 168 | 0 |
| Document and graph | 6 | 84 | 84 | 0 |
| Crypto keyword heuristics | 2 | 45 | 45 | 0 |
| CBOM | 5 | 15 | 15 | 0 |
| AI-BOM | 3 | 9 | 9 | 0 |
| VEX | 2 | 6 | 6 | 0 |
| Artifact verification | 4 | 168 | 168 | 0 |
| Total | 36 | 915 | 915 | 0 |

### 6.3 Metamorphic invariance
Six semantics-preserving transformations (reordering components or dependencies, adding extension fields, upper-casing digest hex, consistently renaming references, changing descriptions) are applied to each seed with different random orders. The multiset of rule IDs must not change.

**Table.** Metamorphic invariance of rule-ID multisets.

| Transformation | Cases | Invariant |
|---|---|---|
| reorder components | 15 | 15 |
| add extension fields | 15 | 15 |
| uppercase hash hex | 15 | 15 |
| reorder dependencies | 15 | 15 |
| rename refs consistently | 15 | 15 |
| add benign description | 15 | 15 |

### 6.4 Scalability
**Table.** Scan time versus BOM size (machine dependent).

| Components | Median ms | Findings |
|---|---|---|
| 100 | 2.6 | 5 |
| 1,000 | 22.7 | 5 |
| 10,000 | 288.8 | 5 |
Times are medians of three runs on the development machine (Linux-6.18.44-fc-v1362-x86_64, Python 3.12.3), with 100 range advisories; they are machine dependent and indicate roughly linear growth rather than a performance guarantee. Artifact verification adds I/O proportional to the bytes hashed.

### 6.5 Tests and fuzzing
The suite has 43 tests covering every rule family, regression cases for the 0.4.0 defects, the command-line interface and exit codes, SARIF structure, path traversal and symlinks, and 1,200 structurally mutated documents (random fields replaced by values of wrong type) that must never raise an uncaught exception. A test also asserts that every catalog rule is exercised.

### 6.6 What was not evaluated
No real IoT BOM corpus, independent annotation, comparison with other tools, user study or deployment in a real pipeline has been performed. Precision and recall on real BOMs are therefore unknown, in particular for the heuristic crypto-keyword rules.

## 7. Discussion and limitations
The tool inspects selected fields and does not validate full schemas. CBOM checks trust what a BOM declares; they cannot show what the firmware really uses. Checksum verification needs the artifacts and a way to map components to files, and it detects mismatch, not malice: a forged BOM paired with forged files passes. SPDX 3.x and AI profiles are not supported. Severities are prioritization labels, not risk scores, and some rules (duplicate name and version, missing supplier) can be legitimate in particular BOMs.

Future work should (i) assemble an openly licensed corpus of embedded BOMs with independent labels and report per-rule precision and recall, (ii) compare against established validators, scorers and scanners on the same corpus, (iii) run a case study on a real firmware image produced by a build system, and (iv) integrate signature or attestation verification so that the BOM itself is authenticated.

## 8. Availability and reproducibility
Source, fixtures, tests, evaluation scripts and CI configuration are in the repository under the MIT licence. `make test`, `make eval`, `make demo` and `make demo-tampered` reproduce the experiments and demonstrations; `tools/make_fixtures.py` regenerates the demo artifacts. Repository URL: [add public repository link before submission].

## 9. Conclusion
IoTBOM Sentinel adds offline verification of BOM claims against real artifacts to consistency checks and structured CBOM, AI-BOM and VEX review, in a dependency-free tool suited to small and air-gapped pipelines. The synthetic evaluation shows that the rules behave as specified and are cheap to run. Whether they are accurate and useful on real firmware BOMs is the open question and is where further effort should go.

## References
1. SPDX Project. *SPDX Specification*. https://spdx.github.io/spdx-spec/
2. CycloneDX. *CycloneDX Specification*. https://cyclonedx.org/specification/overview/
3. NIST. *Secure Software Development Framework (SSDF), SP 800-218*. https://csrc.nist.gov/pubs/sp/800/218/final
4. NTIA. *The Minimum Elements for a Software Bill of Materials (SBOM)*, 2021. https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom
5. Package URL Project. *purl specification*. https://github.com/package-url/purl-spec
6. OASIS. *Static Analysis Results Interchange Format (SARIF) Version 2.1.0*. https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
7. European Union. *Regulation (EU) 2024/2847 (Cyber Resilience Act)*. https://eur-lex.europa.eu/eli/reg/2024/2847/oj
8. CycloneDX. *Cryptographic Bill of Materials (CBOM)*. https://cyclonedx.org/capabilities/cbom/

**Submission preparation note:** replace author and affiliation placeholders, verify the references and the competition's current requirements, apply the official template, add the repository link, and obtain an independent review. This draft is not peer reviewed.
