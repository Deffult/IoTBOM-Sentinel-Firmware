#!/usr/bin/env python3
"""Regenerate deterministic demo fixtures (artifact files + BOMs with real digests)."""
import hashlib, json, shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"
ART = FIX / "artifacts"
TAMP = FIX / "artifacts-tampered"


def blob(tag: str, n: int) -> bytes:
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(f"{tag}:{i}".encode()).digest()
        i += 1
    return out[:n]


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> None:
    for d in (ART, TAMP):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
    files = {"firmware/app.bin": blob("app", 4096), "lib/libsensor.so": blob("sensor", 2048), "models/anomaly.tflite": blob("model", 3072),
             "data/sensor-dataset.manifest": blob("dataset", 1024)}
    for rel, data in files.items():
        for d in (ART, TAMP):
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / rel).write_bytes(data)
    # tampered copy: one byte flipped, one file removed, one unexpected file added
    t = bytearray(files["lib/libsensor.so"]); t[10] ^= 0xFF
    (TAMP / "lib/libsensor.so").write_bytes(bytes(t))
    (TAMP / "models/anomaly.tflite").unlink()
    (TAMP / "data/sensor-dataset.manifest").write_bytes(files["data/sensor-dataset.manifest"])
    (TAMP / "firmware/backdoor.bin").write_bytes(blob("unexpected", 512))

    def comp(name, ver, rel, typ="library", lic="Apache-2.0"):
        return {"type": typ, "bom-ref": name, "name": name, "version": ver, "purl": f"pkg:generic/{name}@{ver}",
                "supplier": {"name": "Example IoT Labs"}, "licenses": [{"license": {"id": lic}}],
                "hashes": [{"alg": "SHA-256", "content": sha256(ART / rel)}],
                "properties": [{"name": "iotbom:path", "value": rel}]}

    model = comp("anomaly-model", "1.0.0", "models/anomaly.tflite", "machine-learning-model")
    model["modelCard"] = {"modelParameters": {"datasets": [{"type": "dataset", "ref": "sensor-dataset"}]},
                          "considerations": {"useCases": ["vibration anomaly detection"], "technicalLimitations": ["trained on one motor type"]}}
    clean = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555", "version": 1,
             "metadata": {"timestamp": "2026-11-29T00:00:00Z", "tools": {"components": [{"type": "application", "name": "iotbom-sentinel-fixture-generator", "version": "0.4.0"}]}},
             "components": [comp("device-app", "3.2.0", "firmware/app.bin", "firmware"), comp("libsensor", "2.4.1", "lib/libsensor.so"), model,
                            {"type": "data", "bom-ref": "sensor-dataset", "name": "sensor-dataset", "version": "2026.1", "licenses": [{"license": {"id": "CC-BY-4.0"}}],
                             "supplier": {"name": "Example IoT Labs"}, "purl": "pkg:generic/sensor-dataset@2026.1",
                             "hashes": [{"alg": "SHA-256", "content": sha256(ART / "data/sensor-dataset.manifest")}],
                             "properties": [{"name": "iotbom:path", "value": "data/sensor-dataset.manifest"}]}],
             "dependencies": [{"ref": "device-app", "dependsOn": ["libsensor", "anomaly-model"]}, {"ref": "anomaly-model", "dependsOn": ["sensor-dataset"]}, {"ref": "libsensor", "dependsOn": []}]}
    (FIX / "sample-clean-cyclonedx.json").write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")

    # CBOM + AI-BOM + VEX problems in one CycloneDX 1.6 document
    def crypto(ref, name, asset, **props):
        return {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                "cryptoProperties": dict({"assetType": asset}, **props)}
    cb = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:22222222-3333-4444-5555-666666666666", "version": 1,
          "metadata": {"timestamp": "2026-11-29T00:00:00Z", "authors": [{"name": "Example IoT Labs"}]},
          "components": [
              crypto("alg-rsa1024", "RSA-1024", "algorithm", algorithmProperties={"primitive": "signature", "parameterSetIdentifier": "1024", "classicalSecurityLevel": 80, "nistQuantumSecurityLevel": 0}),
              crypto("alg-sha1", "SHA-1", "algorithm", algorithmProperties={"primitive": "hash", "classicalSecurityLevel": 63}),
              crypto("alg-aes", "AES-256-GCM", "algorithm", algorithmProperties={"primitive": "ae", "classicalSecurityLevel": 256, "nistQuantumSecurityLevel": 1}),
              crypto("alg-ecdsa", "ECDSA-P256", "algorithm", algorithmProperties={"primitive": "signature", "curve": "secp256r1", "classicalSecurityLevel": 128}),
              crypto("proto-tls10", "TLS", "protocol", protocolProperties={"type": "tls", "version": "1.0"}),
              crypto("cert-old", "device-cert", "certificate", certificateProperties={"notValidAfter": "2025-01-01T00:00:00Z", "signatureAlgorithmRef": "alg-missing"}),
              {"type": "cryptographic-asset", "bom-ref": "alg-bare", "name": "bare-asset"},
              {"type": "machine-learning-model", "bom-ref": "model-x", "name": "model-x", "version": "0.1", "purl": "pkg:generic/model-x@0.1", "supplier": {"name": "x"}, "licenses": [{"license": {"id": "MIT"}}]},
              {"type": "data", "bom-ref": "ds-x", "name": "ds-x", "version": "1", "purl": "pkg:generic/ds-x@1", "supplier": {"name": "x"},
               "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(b"ds").hexdigest()}]}],
          "vulnerabilities": [{"id": "LOCAL-VEX-1", "affects": [{"ref": "no-such-component"}], "analysis": {"state": "not_affected"}}]}
    (FIX / "sample-cbom-aibom-cyclonedx.json").write_text(json.dumps(cb, indent=2) + "\n", encoding="utf-8")

    spdx = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "sample-iot-firmware",
            "documentNamespace": "https://example.invalid/spdx/sample",
            "creationInfo": {"created": "2026-11-29T00:00:00Z", "creators": ["Tool: fixture-generator-0.4.0"]},
            "packages": [
                {"name": "sensor-lib", "SPDXID": "SPDXRef-Package-sensor", "versionInfo": "1.0.0", "supplier": "Organization: Example IoT Labs", "licenseConcluded": "MIT",
                 "checksums": [{"algorithm": "SHA256", "checksumValue": sha256(ART / "lib/libsensor.so")}], "packageFileName": "lib/libsensor.so",
                 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:generic/sensor-lib@1.0.0"}]},
                {"name": "crypto-old", "SPDXID": "SPDXRef-Package-old", "versionInfo": "2.0", "licenseConcluded": "NOASSERTION", "supplier": "NOASSERTION", "externalRefs": []}],
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package-sensor", "relationshipType": "DESCRIBES"},
                              {"spdxElementId": "SPDXRef-Package-sensor", "relatedSpdxElement": "SPDXRef-Package-old", "relationshipType": "DEPENDS_ON"}]}
    (FIX / "sample-spdx.json").write_text(json.dumps(spdx, indent=2) + "\n", encoding="utf-8")
    (FIX / "local-advisories.example.json").write_text(json.dumps({"advisories": [
        {"id": "LOCAL-EXAMPLE-1", "purl": "pkg:generic/libsensor@2.4.1", "version": "2.4.1"},
        {"id": "LOCAL-EXAMPLE-RANGE", "purl": "pkg:generic/device-app", "affected": ">=3.0.0,<3.3.0", "fixed": "3.3.0"}]}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
