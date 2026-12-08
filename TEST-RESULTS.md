# Test results — 0.4.0

Environment: Python 3.13, Linux container.

## Automated tests

- IoTBOM Sentinel inherited regression suite plus new fusion and orchestration tests: **49 passed, 0 failed**.
- End-to-end wrapper smoke test: passed using a temporary mock BomLens CLI that emitted a CycloneDX BOM. This verified argument construction, report generation, and cross-BOM version/undeclared-component findings.
- Packaging check: passed; package installed into an isolated target directory and both `sentinel_firmware` and `iotbom_sentinel` imported successfully.

## Firmware validation status

**Not run against a real firmware image in this environment.** Docker is not installed (`docker: command not found`), and BomLens firmware scanning requires Docker Engine 20.10+ and its firmware image. No real firmware binary was provided in the task. The mocked CLI test is an orchestration test, not firmware extraction or component-discovery evidence.

To complete this validation, run on a host with Docker and BomLens installed, or provide a firmware image and a BomLens scan output. Record the exact firmware SHA-256, BomLens version/image tag, scan logs, generated BOM, and unified report.
