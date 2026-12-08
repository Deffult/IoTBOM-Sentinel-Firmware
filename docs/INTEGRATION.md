# Integration design

1. BomLens receives the raw firmware and runs its firmware container pipeline (unpack -> package metadata and binary identification -> CycloneDX output).
2. Sentinel validates the generated CycloneDX and, if supplied, the supplier BOM. Existing Sentinel functionality is retained.
3. The TRIDENT reconciliation module compares supplier declarations against the independently generated firmware BOM using PURL, CPE, then name/version.
4. The unified report records hashes, findings, tool invocation status, and caveats.

No upstream BomLens source is vendored. BomLens is an external runtime prerequisite.
