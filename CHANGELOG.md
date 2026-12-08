# Changelog

## 0.4.0 - 2026-12-08
Added: artifact verification (`--verify-dir`, VER-*), CBOM/AI-BOM/VEX rules, NTIA profile and coverage, advisory version ranges, baseline suppression, multi-file input, SARIF locations and fingerprints, `--list-rules`, `--as-of`, nested-component support, placeholder-checksum detection (COMP-014), orphan components (BOM-012), BOM author/tool (BOM-011), internal-error finding (INPUT-002), pyproject, CI matrix, threat model, mutation/metamorphic/scalability evaluation, 43 tests with structural fuzzing.
Fixed: SPDX `checksumValue` was not read (all SPDX checksums reported incomplete); `NOASSERTION` license ids inside CycloneDX license objects were never flagged; COMP-009 was unreachable; version check missed ranges and moving tags; fixtures used placeholder digests; demo script and roadmap quoted outdated test counts.
Changed: exit code 2 now takes precedence for input errors; crypto-asset components are no longer required to carry package metadata; the 14-case smoke test was replaced by the mutation evaluation.

## 0.4.0 - 2026-11-29
Initial competition draft: CycloneDX/SPDX selected-field checks, purl/checksum shape, dangling references, local exact advisories, text/JSON/SARIF output.
