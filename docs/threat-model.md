# Threat model

**Assets.** The integrity of the statement "this firmware contains exactly these components, with these properties".

**Adversaries and failure modes considered**
| # | Scenario | Covered by |
|---|---|---|
| T1 | A shipped library is replaced after the BOM was generated (BOM drift or tampering) | VER-001 |
| T2 | An extra binary is added to the image without a BOM entry | VER-003 |
| T3 | A BOM lists an artifact that is not in the release | VER-002 |
| T4 | Dummy or truncated checksums make the BOM look complete | COMP-010/011/014 |
| T5 | Weak or deprecated cryptography remains in the CBOM; certificates expired | CBOM-002/005/006 |
| T6 | An AI model or dataset is swapped, or has no provenance | AI-002/004 |
| T7 | VEX statements silence findings without justification, or point at nothing | VEX-001/002 |
| T8 | A hostile BOM or artifact directory attacks the checker (huge input, deep nesting, path traversal, symlinks) | size limit, recursion handling, path containment (VER-005), symlinks skipped, fuzz test |

**Trust boundaries.** The BOM, the advisory file, the baseline file and the artifact directory are all untrusted input. Tool output is a triage report, not an attestation.

**Explicitly out of scope.** A forged BOM *and* forged artifacts that agree with each other (needs signatures/attestations such as in-toto or Sigstore); compromised build systems; runtime behavior; vulnerability exploitability; confirming that a declared algorithm is actually used by the code.

**Residual risks.** Time-of-check/time-of-use between verification and shipping; hash-collision resistance depends on the algorithm declared (MD5/SHA-1 are flagged); a path property controlled by an attacker can only point inside the artifact directory, but may point at a benign file whose digest matches.
