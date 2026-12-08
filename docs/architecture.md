# Architecture

```mermaid
flowchart TD
  A[BOM JSON input] --> B[Size-bounded file reader]
  B --> C[JSON parser and format detection]
  C --> D[Selected-field normalization]
  D --> E[Rule engine]
  E --> F[Deterministic findings]
  F --> G[Text / JSON / SARIF]
  H[Optional local advisory JSON] --> E
```

The scanner deliberately performs no network requests. A local advisory match is exact and does not authenticate or interpret advisory ranges. Each rule emits a structured finding with evidence and a recommendation. The tool's exit status can be configured for CI policy.

## Trust boundaries
- BOM input is untrusted data.
- Advisory JSON is untrusted user-supplied data.
- Tool output is a triage report, not an attestation or certification.
- A metadata keyword is not proof of code behavior.
