# Security policy

IoTBOM Sentinel is a research prototype and an offline triage aid. It must not be the sole security control, vulnerability scanner or compliance mechanism.

Hardening in the tool itself: input size limit, bounded recursion, no network access, artifact paths confined to `--verify-dir`, symlinks not followed, bounded file index, internal errors reported as findings. See `docs/threat-model.md`.

## Reporting
Report bugs, crashes, false positives/negatives through the public issue tracker. For a vulnerability in the tool itself, contact the maintainer privately first. Never post confidential BOMs, proprietary firmware inventories, credentials or personal data in public issues.
