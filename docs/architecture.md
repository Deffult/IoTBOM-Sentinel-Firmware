# Architecture

```mermaid
flowchart TD
  A[BOM JSON file / directory] --> B[Size-bounded reader, UTF-8 BOM tolerant]
  B --> C[Format detection: CycloneDX or SPDX]
  C --> D[Normalization to one component model, nested components flattened]
  D --> E1[Document and graph rules]
  D --> E2[Component rules]
  D --> E3[CBOM / AI-BOM / VEX rules]
  D --> E4[Advisory matcher: exact and range]
  F[Artifact directory] --> G[ArtifactIndex: no symlinks, path containment, lazy digests]
  D --> H[Verifier: declared checksums vs real files]
  G --> H
  E1 & E2 & E3 & E4 & H --> I[Deterministically sorted findings]
  I --> J[Baseline suppression]
  J --> K[Text / JSON / SARIF 2.1.0 + coverage + exit code]
```

Design decisions
- **One rule catalog** (`RULES`) drives scanner output, SARIF rule metadata, `--list-rules`, docs and tests, so IDs, severities and titles cannot drift apart.
- **One internal component model.** CycloneDX and SPDX are normalized once (SPDX `checksumValue`, `packageFileName`, purl external refs; CycloneDX nested components, `properties`, `evidence`), so every rule is format-independent.
- **Failures are findings.** Unreadable or hostile input yields `INPUT-001`; an analyzer bug yields `INPUT-002`; the fuzz test asserts the scanner never raises on structurally broken documents.
- **Determinism.** Findings are sorted; the only time-dependent rule (certificate expiry) takes `--as-of`.
- **Verification is lazy and bounded.** Digests are computed only for algorithms actually declared, cached per (file, algorithm), in 1 MiB chunks; at most 20,000 files are indexed.
