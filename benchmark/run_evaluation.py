#!/usr/bin/env python3
"""Reproducible *synthetic* evaluation of IoTBOM Sentinel. NOT a real-world benchmark.

Three experiments, all constructed by the tool's author (so they measure rule
sensitivity, regression safety and cost, not real-world detection accuracy):

A. Mutation analysis: start from clean synthetic embedded-device BOMs (0 findings),
   inject ONE known defect with a fault operator, and check the expected rule fires.
   Collateral findings (rules that fire but were not expected) are counted too.
B. Metamorphic invariance: semantics-preserving transformations must not change
   the multiset of rule IDs (guards against false positives from formatting/order).
C. Scalability: wall-clock time versus BOM size (machine dependent).
"""
import copy, hashlib, json, os, platform, random, shutil, statistics, sys, tempfile, time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from iotbom_sentinel import ArtifactIndex, RULES, VERSION, scan_document  # noqa: E402

AS_OF = __import__("datetime").date(2026, 12, 1)
NAMES = ["sensor-hal", "bootloader", "rtos-kernel", "net-stack", "json-parser", "flash-fs", "cbor-codec", "mqtt-client", "coap-lib",
         "ota-agent", "power-mgr", "ble-host", "uart-driver", "log-ring", "ringbuf", "shell-lite", "i2c-driver", "spi-driver",
         "rtc-service", "watchdog", "adc-driver", "pwm-driver", "dma-engine", "usb-device", "fota-delta", "telemetry"]
LICENSES = ["Apache-2.0", "MIT", "BSD-3-Clause", "MPL-2.0"]


# ------------------------------------------------------------------ seeds
def make_seed(seed: int, n: int, art: Path):
    rng = random.Random(seed)
    names = rng.sample(NAMES, n)
    comps = []
    art.mkdir(parents=True, exist_ok=True)
    for name in names:
        ver = f"{rng.randint(0, 4)}.{rng.randint(0, 12)}.{rng.randint(0, 9)}"
        data = bytes(rng.getrandbits(8) for _ in range(rng.randint(256, 1024)))
        rel = f"{name}.bin"
        (art / rel).write_bytes(data)
        comps.append({"type": "library", "bom-ref": name, "name": name, "version": ver, "purl": f"pkg:generic/{name}@{ver}",
                      "supplier": {"name": "Synthetic Vendor"}, "licenses": [{"license": {"id": rng.choice(LICENSES)}}],
                      "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}],
                      "properties": [{"name": "iotbom:path", "value": rel}]})
    deps = [{"ref": names[0], "dependsOn": names[1:]}] + [{"ref": x, "dependsOn": []} for x in names[1:]]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{seed:08d}-0000-0000-0000-000000000000", "version": 1,
            "metadata": {"timestamp": "2026-11-29T00:00:00Z", "authors": [{"name": "Synthetic Vendor"}]},
            "components": comps, "dependencies": deps}


def rules_of(doc, art=None):
    idx = ArtifactIndex(art) if art else None
    return Counter(f["rule_id"] for f in scan_document(doc, advisories=None, verify_index=idx, as_of=AS_OF))


# ------------------------------------------------------------------ fault operators
def _c(doc, i): return doc["components"][i % len(doc["components"])]
def _set(doc, i, key, val): _c(doc, i)[key] = val
def _del(doc, i, key): _c(doc, i).pop(key, None)

def op_dup(doc, i):
    doc["components"].append(copy.deepcopy(_c(doc, i)))

def op_orphan(doc, i):
    ref = _c(doc, i)["bom-ref"]
    if ref == doc["dependencies"][0]["ref"]:  # keep root; pick another
        ref = doc["components"][-1]["bom-ref"] if doc["components"][-1]["bom-ref"] != ref else doc["components"][1]["bom-ref"]
    doc["dependencies"] = [{"ref": d["ref"], "dependsOn": [x for x in d["dependsOn"] if x != ref]} for d in doc["dependencies"] if d["ref"] != ref]

def op_dangling(doc, i):
    doc["dependencies"][0]["dependsOn"].append("ghost-component")

def op_dupref(doc, i):
    a, b = _c(doc, i), _c(doc, i + 1)
    b["bom-ref"] = a["bom-ref"]

def _add(doc, comp):
    """Add a component AND connect it in the dependency graph so only the intended defect is injected."""
    doc["components"].append(comp)
    doc["dependencies"][0]["dependsOn"].append(comp["bom-ref"])
    doc["dependencies"].append({"ref": comp["bom-ref"], "dependsOn": []})

CRYPTO = {"assetType": "algorithm"}
def op_weak_alg(doc, i): _add(doc, {"type": "cryptographic-asset", "bom-ref": "x-md5", "name": "MD5", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash", "classicalSecurityLevel": 0}}})
def op_expired(doc, i): _add(doc, {"type": "cryptographic-asset", "bom-ref": "x-cert", "name": "cert", "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"notValidAfter": "2020-01-01T00:00:00Z"}}})
def op_tls10(doc, i): _add(doc, {"type": "cryptographic-asset", "bom-ref": "x-tls", "name": "tls", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.0"}}})
def op_rsa(doc, i): _add(doc, {"type": "cryptographic-asset", "bom-ref": "x-rsa", "name": "RSA-3072", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke", "classicalSecurityLevel": 128, "nistQuantumSecurityLevel": 0}}})
def op_bare(doc, i): _add(doc, {"type": "cryptographic-asset", "bom-ref": "x-bare", "name": "bare"})
def op_model_nocard(doc, i): _add(doc, {"type": "machine-learning-model", "bom-ref": "x-m", "name": "m", "version": "1.0.0", "purl": "pkg:generic/m@1.0.0", "supplier": {"name": "v"}, "licenses": [{"license": {"id": "MIT"}}], "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(b"m").hexdigest()}]})
def op_model_nohash(doc, i):
    m = {"type": "machine-learning-model", "bom-ref": "x-m", "name": "m", "version": "1.0.0", "purl": "pkg:generic/m@1.0.0", "supplier": {"name": "v"}, "licenses": [{"license": {"id": "MIT"}}],
         "modelCard": {"modelParameters": {"datasets": [{"ref": "d"}]}, "considerations": {"useCases": ["u"]}}}
    _add(doc, m)
def op_dataset(doc, i): _add(doc, {"type": "data", "bom-ref": "x-d", "name": "d", "version": "1", "purl": "pkg:generic/d@1", "supplier": {"name": "v"}, "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(b"d").hexdigest()}]})
def op_crypto_kw(doc, i): _add(doc, {"type": "library", "bom-ref": "x-ssl", "name": "mbedtls", "version": "3.6.0", "purl": "pkg:generic/mbedtls@3.6.0", "supplier": {"name": "v"}, "licenses": [{"license": {"id": "Apache-2.0"}}], "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(b"k").hexdigest()}]})
def op_vex_dangling(doc, i): doc["vulnerabilities"] = [{"id": "V-1", "affects": [{"ref": "ghost"}], "analysis": {"state": "exploitable"}}]
def op_vex_nojust(doc, i): doc["vulnerabilities"] = [{"id": "V-1", "affects": [{"ref": _c(doc, i)["bom-ref"]}], "analysis": {"state": "not_affected"}}]

# (operator name, expected rule set, function, needs_artifact_dir, targets_component)
OPS = [
    ("drop_version", {"COMP-002"}, lambda d, i: _del(d, i, "version")),
    ("moving_tag_version", {"COMP-002"}, lambda d, i: _set(d, i, "version", "^1.2.0")),
    ("drop_name", {"COMP-001"}, lambda d, i: _del(d, i, "name")),
    ("corrupt_purl", {"COMP-007"}, lambda d, i: _set(d, i, "purl", "not a purl")),
    ("drop_purl", {"COMP-004"}, lambda d, i: _del(d, i, "purl")),
    ("drop_license", {"COMP-005"}, lambda d, i: _del(d, i, "licenses")),
    ("noassertion_license", {"COMP-005"}, lambda d, i: _set(d, i, "licenses", [{"license": {"id": "NOASSERTION"}}])),
    ("freetext_license", {"COMP-009"}, lambda d, i: _set(d, i, "licenses", [{"license": {"name": "Vendor proprietary EULA"}}])),
    ("drop_supplier", {"COMP-006"}, lambda d, i: _del(d, i, "supplier")),
    ("truncate_hash", {"COMP-011"}, lambda d, i: _set(d, i, "hashes", [{"alg": "SHA-256", "content": "abcd"}])),
    ("md5_hash", {"COMP-012"}, lambda d, i: _set(d, i, "hashes", [{"alg": "MD5", "content": hashlib.md5(b"x").hexdigest()}])),
    ("placeholder_hash", {"COMP-014"}, lambda d, i: _set(d, i, "hashes", [{"alg": "SHA-256", "content": "0" * 64}])),
    ("drop_hashes", {"COMP-013"}, lambda d, i: _del(d, i, "hashes")),
    ("duplicate_component", {"COMP-003", "COMP-008", "BOM-010"}, op_dup),
    ("dangling_dependency", {"BOM-009"}, op_dangling),
    ("duplicate_ref", {"BOM-010"}, op_dupref),
    ("orphan_component", {"BOM-012"}, op_orphan),
    ("drop_timestamp", {"BOM-007"}, lambda d, i: d["metadata"].pop("timestamp")),
    ("drop_serial", {"BOM-003"}, lambda d, i: d.pop("serialNumber")),
    ("drop_author", {"BOM-011"}, lambda d, i: d["metadata"].pop("authors")),
    ("crypto_keyword_component", {"CRYPTO-001"}, op_crypto_kw),
    ("weak_crypto_keyword_component", {"CRYPTO-001", "CRYPTO-002"}, lambda d, i: _set(d, i, "description", "uses md5 for integrity; tls transport")),
    ("cbom_weak_algorithm", {"CBOM-002"}, op_weak_alg),
    ("cbom_expired_certificate", {"CBOM-005"}, op_expired),
    ("cbom_tls10", {"CBOM-006"}, op_tls10),
    ("cbom_quantum_vulnerable", {"CBOM-003"}, op_rsa),
    ("cbom_missing_assettype", {"CBOM-001"}, op_bare),
    ("aibom_model_without_card", {"AI-001"}, op_model_nocard),
    ("aibom_model_without_hash", {"AI-002"}, op_model_nohash),
    ("aibom_dataset_no_provenance", {"AI-004"}, op_dataset),
    ("vex_dangling_ref", {"VEX-001"}, op_vex_dangling),
    ("vex_unjustified_not_affected", {"VEX-002"}, op_vex_nojust),
]

# Rules that are a *correct consequence* of an operator (not counted as collateral).
ALLOWED = {"duplicate_ref": {"BOM-009"}, "verify_path_escape": {"VER-003"}, "aibom_model_without_hash": {"COMP-013"},
           "aibom_dataset_no_provenance": {"COMP-005"}}

# verification operators act on the artifact directory (and sometimes the BOM)
def v_tamper(doc, art, i):
    p = art / _c(doc, i)["properties"][0]["value"]
    b = bytearray(p.read_bytes()); b[0] ^= 0xFF; p.write_bytes(bytes(b))
def v_delete(doc, art, i): (art / _c(doc, i)["properties"][0]["value"]).unlink()
def v_extra(doc, art, i): (art / "unexpected.bin").write_bytes(b"unexpected")
def v_escape(doc, art, i): _c(doc, i)["properties"][0]["value"] = "../outside.bin"
VOPS = [("verify_tampered_artifact", {"VER-001"}, v_tamper), ("verify_missing_artifact", {"VER-002"}, v_delete),
        ("verify_undeclared_artifact", {"VER-003"}, v_extra), ("verify_path_escape", {"VER-005"}, v_escape)]

# metamorphic (benign) transformations: rule-ID multiset must stay identical
def b_reorder(doc, rng): rng.shuffle(doc["components"])
def b_extension_field(doc, rng): [c.__setitem__("x-vendor-note", "free text") for c in doc["components"]]
def b_upper_hash(doc, rng):
    for c in doc["components"]: c["hashes"][0]["content"] = c["hashes"][0]["content"].upper()
def b_reorder_deps(doc, rng): [d["dependsOn"].reverse() for d in doc["dependencies"]]; doc["dependencies"].reverse()
def b_rename_ref(doc, rng):
    m = {c["bom-ref"]: "ref-" + c["bom-ref"] for c in doc["components"]}
    for c in doc["components"]: c["bom-ref"] = m[c["bom-ref"]]
    for d in doc["dependencies"]: d["ref"] = m[d["ref"]]; d["dependsOn"] = [m[x] for x in d["dependsOn"]]
def b_description(doc, rng): [c.__setitem__("description", "A small driver for the board.") for c in doc["components"]]
BENIGN = [("reorder_components", b_reorder), ("add_extension_fields", b_extension_field), ("uppercase_hash_hex", b_upper_hash),
          ("reorder_dependencies", b_reorder_deps), ("rename_refs_consistently", b_rename_ref), ("add_benign_description", b_description)]


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="iotbom-eval-"))
    try:
        seeds = []
        for sid, n in ((1, 6), (2, 12), (3, 24)):
            art = tmp / f"seed{sid}"
            doc = make_seed(sid, n, art)
            seeds.append((sid, doc, art))
        clean_rep = {}
        for sid, doc, art in seeds:
            clean_rep[f"seed{sid}"] = {"components": len(doc["components"]), "findings_default": sum(rules_of(doc).values()), "findings_with_artifact_verification": sum(rules_of(doc, art).values())}

        per_op = defaultdict(lambda: {"mutants": 0, "detected": 0, "collateral_mutants": 0})
        per_rule = defaultdict(lambda: {"TP": 0, "FN": 0})
        collateral_examples = []
        for sid, doc, art in seeds:
            base = rules_of(doc)
            n = len(doc["components"])
            for name, expected, fn in OPS:
                doc_level = name in {"drop_timestamp", "drop_serial", "drop_author", "dangling_dependency"} or name.startswith(("cbom_", "aibom_", "vex_", "crypto_keyword", "weak_crypto")) and not name.startswith("weak_crypto")
                targets = [0] if doc_level else list(range(n))
                if name in {"duplicate_ref", "orphan_component"}:
                    targets = list(range(1, n - 1))
                for t in targets:
                    m = copy.deepcopy(doc)
                    fn(m, t)
                    got = rules_of(m)
                    hit = expected <= set(got)
                    extra = set(got) - set(base) - expected - ALLOWED.get(name, set())
                    s = per_op[name]; s["mutants"] += 1; s["detected"] += hit; s["collateral_mutants"] += bool(extra)
                    for r in expected: per_rule[r]["TP" if r in got else "FN"] += 1
                    if extra and len(collateral_examples) < 12: collateral_examples.append({"operator": name, "seed": sid, "target": t, "unexpected_rules": sorted(extra)})
            for name, expected, fn in VOPS:
                for t in range(n):
                    m = copy.deepcopy(doc)
                    work = tmp / f"mut-{sid}-{name}-{t}"
                    shutil.copytree(art, work)
                    fn(m, work, t)
                    got = rules_of(m, work)
                    hit = expected <= set(got)
                    extra = set(got) - set(base) - expected - ALLOWED.get(name, set())
                    s = per_op[name]; s["mutants"] += 1; s["detected"] += hit; s["collateral_mutants"] += bool(extra)
                    for r in expected: per_rule[r]["TP" if r in got else "FN"] += 1
                    if extra and len(collateral_examples) < 12: collateral_examples.append({"operator": name, "seed": sid, "target": t, "unexpected_rules": sorted(extra)})
                    shutil.rmtree(work)

        meta = {}
        for name, fn in BENIGN:
            same = total = 0
            for sid, doc, art in seeds:
                for rep in range(5):
                    m = copy.deepcopy(doc); fn(m, random.Random(rep * 100 + sid))
                    total += 1; same += rules_of(m, art) == rules_of(doc, art)
            meta[name] = {"cases": total, "invariant": same}

        scal = []
        for n in (100, 1000, 10000):
            doc = make_seed(99, 26, tmp / "scal")
            base = doc["components"][0]
            doc["components"] = [dict(base, **{"bom-ref": f"c{i}", "name": f"comp-{i}", "purl": f"pkg:generic/comp-{i}@1.0.{i}", "version": f"1.0.{i}"}) for i in range(n)]
            doc["dependencies"] = [{"ref": "c0", "dependsOn": [f"c{i}" for i in range(1, n)]}] + [{"ref": f"c{i}", "dependsOn": []} for i in range(1, n)]
            adv = {"advisories": [{"id": f"A{i}", "purl": f"pkg:generic/comp-{i}", "affected": "<1.0.5"} for i in range(100)]}
            times = []
            for _ in range(3):
                t0 = time.perf_counter(); res = scan_document(doc, advisories=adv, as_of=AS_OF); times.append((time.perf_counter() - t0) * 1000)
            scal.append({"components": n, "advisories": 100, "median_ms": round(statistics.median(times), 1), "findings": len(res)})

        tot = sum(s["mutants"] for s in per_op.values()); det = sum(s["detected"] for s in per_op.values())
        out = {"tool_version": VERSION, "evaluation_type": "synthetic mutation analysis + metamorphic invariance + scalability; NOT a real-world benchmark",
               "environment": {"python": platform.python_version(), "platform": platform.platform()},
               "clean_seed_reports": clean_rep,
               "mutation": {"total_mutants": tot, "detected": det, "operators": {k: per_op[k] for k in sorted(per_op)},
                            "per_rule": {k: dict(v) for k, v in sorted(per_rule.items())}, "collateral_examples": collateral_examples},
               "metamorphic": meta, "scalability": scal,
               "rules_in_catalog": len(RULES), "rules_exercised_by_mutation": sorted(per_rule)}
        (Path(__file__).with_name("evaluation-results.json")).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out, indent=2))
        bad = (det != tot) or any(v["findings_default"] or v["findings_with_artifact_verification"] for v in clean_rep.values()) or any(v["cases"] != v["invariant"] for v in meta.values())
        return 1 if bad else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
