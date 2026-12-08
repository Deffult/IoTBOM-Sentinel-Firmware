# Feature matrix and comparison plan

**Status: no head-to-head experiment has been run.** The "Sentinel" column is verified by this repository's tests. For other tools the table lists *categories* of BOM tooling, not measurements; confirm each tool's current behavior from its own documentation before citing anything in a submission.

| Capability | IoTBOM Sentinel 0.4.0 | Schema validators | BOM quality scorers | Vulnerability scanners |
|---|---|---|---|---|
| Full JSON-schema validation | No (selected fields) | Typical purpose | Varies | No |
| Metadata completeness / coverage | Yes (rules + coverage %) | Limited | Typical purpose | No |
| NTIA minimum elements | Yes (`--profile ntia`) | Varies | Varies | No |
| Cross-reference integrity (dangling/duplicate refs) | Yes | Partial (schema level) | Varies | No |
| Declared checksum vs real files | **Yes** | No | No | Not typical |
| Undeclared / missing artifacts | **Yes** | No | No | Not typical |
| CBOM structural checks | **Yes** (CycloneDX 1.6) | Schema only | Varies | No |
| AI-BOM checks | **Yes** (CycloneDX ML model/data) | Schema only | Varies | No |
| VEX consistency | Yes (embedded VEX) | Schema only | Varies | Consumes VEX |
| Vulnerability database matching | Local file only, ranges | No | No | **Yes** |
| Works fully offline, zero dependencies | **Yes** | Varies | Varies | Varies |
| SARIF output | Yes | Varies | Varies | Often |

## Proposed fair comparison (to do)
1. Pick one tool per category (e.g. a CycloneDX/SPDX validator, a BOM quality scorer, a vulnerability scanner), pin versions, record commands.
2. Run all tools on the same corpus: the synthetic mutants **and** a real corpus (see roadmap).
3. Report which defect classes each tool surfaces, with false positives/negatives adjudicated independently. Do not claim superiority from feature counts; the artifact-verification and CBOM/AI-BOM rows are *scope differences*, not accuracy results.
