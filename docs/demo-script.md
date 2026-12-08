# 5-minute demo script (all commands run offline)

**0:00-0:30 Problem.** "A BOM is a claim. Format validators check the claim is well-formed; nothing checks it against the files you ship. Sentinel does, offline, in CI."

**0:30-1:15 Verified release.**
```bash
make demo
```
0 findings, "4 verified". Point at coverage percentages and `--profile ntia`.

**1:15-2:15 Tampered release (the key moment).**
```bash
make demo-tampered
```
Show VER-001 (one flipped byte), VER-002 (missing model), VER-003 (extra `backdoor.bin`) and exit code 1. Say: this is a constructed fixture.

**2:15-3:15 CBOM, AI-BOM, VEX.**
```bash
make cbom
```
Show CBOM-002 (RSA-1024, SHA-1), CBOM-006 (TLS 1.0), CBOM-005 (expired certificate), CBOM-003 (quantum readiness note, an INFO), AI-001/002/004, VEX-001/002.

**3:15-3:55 Pipeline.**
```bash
python3 src/iotbom_sentinel.py fixtures/sample-cbom-aibom-cyclonedx.json --format sarif --output findings.sarif --fail-on none
```
Open the SARIF / GitHub code-scanning view; show the baseline option.

**3:55-4:30 Evidence.**
```bash
make test && make eval
```
43 tests; 915 mutants all detected; 90 metamorphic cases invariant; 10,000 components in ~0.3 s. **Say clearly:** author-constructed, not real-world accuracy.

**4:30-5:00 Limits and next step.** No firmware unpacking, no CVE feed, no schema validation, forged BOM + forged files not detected (needs signatures). Next: real corpus with independent labels and a baseline comparison.
