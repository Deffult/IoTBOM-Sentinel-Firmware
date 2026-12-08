# Competition positioning - SafeIoT

Target: the **BOM verification** track (SBOM / CBOM / AI-BOM). Track name and scope are from third-party public material; confirm with the official rules.

| Likely expectation | How 0.4.0 addresses it | Evidence in repo |
|---|---|---|
| Verification of BOM *claims*, not just format | Declared checksums recomputed against real files; missing and undeclared artifacts | `--verify-dir`, VER-*, `tests` class `Verification`, `examples/tampered-verification.*` |
| SBOM | CycloneDX and SPDX, nested components, NTIA profile, coverage | BOM-/COMP-/PROF- rules |
| CBOM | Structured CycloneDX 1.6 cryptographic-asset checks, PQC readiness note | CBOM-001…006, `fixtures/sample-cbom-aibom-cyclonedx.json` |
| AI-BOM | ML model / dataset integrity and provenance | AI-001…004 |
| IoT-suitable | Python stdlib only, offline, 10k components in ~0.3 s, runs on small CI runners | `benchmark/evaluation-results.json` |
| Reproducibility | One-command tests/eval/demo, deterministic fixtures, CI matrix 3.9-3.13 | `Makefile`, `.github/workflows/tests.yml` |
| Pipeline integration | SARIF with locations/fingerprints, exit codes, baseline | `--format sarif`, `--baseline` |
| Honest evaluation | Synthetic results labeled as such; limitations listed | README, paper |

**Not demonstrated:** real-world accuracy, superiority over other tools, full schema validation, CVE coverage, firmware/binary analysis, deployment in a SafeIoT pipeline. Do not describe the project as accepted, deployed or prize-eligible.
