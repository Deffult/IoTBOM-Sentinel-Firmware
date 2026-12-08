#!/usr/bin/env python3
"""IoTBOM Sentinel 0.3 - offline verification of SBOM / CBOM / AI-BOM claims.

Python standard library only. No network access. Findings are evidence flags
for triage, not security verdicts or compliance attestations.

What it does
  * checks selected CycloneDX JSON / SPDX JSON fields (inventory quality,
    identity, cross-references, checksum shape, licenses);
  * verifies BOM claims against real files on disk (--verify-dir): declared
    checksums vs. actual artifact digests, missing and undeclared artifacts;
  * checks structured CBOM assets (CycloneDX 1.6 cryptographic-asset);
  * checks AI-BOM assets (machine-learning-model / data components);
  * checks embedded VEX statements for dangling references;
  * optional local advisory matching (exact version or version range);
  * text / JSON / SARIF 2.1.0 output and a CI exit-code gate.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

VERSION = "0.4.0"
SEVERITY = {"ERROR": 0, "WARNING": 1, "INFO": 2}

# --------------------------------------------------------------------------
# Rule catalog: single source of truth for IDs, severities, titles (used by the
# scanner, SARIF output, --list-rules, docs and the paper tables).
# --------------------------------------------------------------------------
RULES: Dict[str, Tuple[str, str, str]] = {
    # id: (severity, category, title)
    "BOM-001": ("ERROR", "document", "CycloneDX format marker missing or invalid"),
    "BOM-002": ("WARNING", "document", "Specification version missing"),
    "BOM-003": ("INFO", "document", "CycloneDX serial number missing"),
    "BOM-004": ("WARNING", "document", "SPDX document identifier missing"),
    "BOM-005": ("WARNING", "document", "No components listed"),
    "BOM-006": ("ERROR", "document", "Malformed component entry"),
    "BOM-007": ("INFO", "document", "Timestamp / creation metadata missing"),
    "BOM-008": ("ERROR", "document", "Dependency or relationship structure malformed"),
    "BOM-009": ("WARNING", "graph", "Dangling reference"),
    "BOM-010": ("ERROR", "graph", "Duplicate component reference identifier"),
    "BOM-011": ("INFO", "document", "BOM author / tool information missing"),
    "BOM-012": ("INFO", "graph", "Component not connected in dependency graph"),
    "COMP-001": ("ERROR", "component", "Component name missing"),
    "COMP-002": ("WARNING", "component", "Version missing or non-specific"),
    "COMP-003": ("WARNING", "component", "Duplicate name/version"),
    "COMP-004": ("INFO", "component", "Package URL absent"),
    "COMP-005": ("WARNING", "component", "License not declared"),
    "COMP-006": ("INFO", "component", "Supplier absent"),
    "COMP-007": ("WARNING", "component", "Package URL appears malformed"),
    "COMP-008": ("WARNING", "component", "Duplicate package URL"),
    "COMP-009": ("INFO", "component", "License needs interpretation"),
    "COMP-010": ("WARNING", "component", "Checksum record incomplete or malformed"),
    "COMP-011": ("WARNING", "component", "Checksum length/encoding invalid for algorithm"),
    "COMP-012": ("WARNING", "component", "Legacy MD5/SHA-1 checksum"),
    "COMP-013": ("INFO", "component", "Artifact checksum absent"),
    "COMP-014": ("WARNING", "component", "Checksum looks like a placeholder"),
    "CRYPTO-001": ("INFO", "crypto-heuristic", "Crypto-related component indicator"),
    "CRYPTO-002": ("WARNING", "crypto-heuristic", "Weak crypto keyword indicator"),
    "CBOM-001": ("WARNING", "cbom", "Cryptographic asset metadata incomplete"),
    "CBOM-002": ("WARNING", "cbom", "Deprecated or weak cryptographic algorithm declared"),
    "CBOM-003": ("INFO", "cbom", "Quantum-vulnerable public-key algorithm declared"),
    "CBOM-004": ("INFO", "cbom", "Algorithm asset lacks primitive or security-level metadata"),
    "CBOM-005": ("WARNING", "cbom", "Certificate asset expired at reference date"),
    "CBOM-006": ("WARNING", "cbom", "Deprecated protocol version declared"),
    "AI-001": ("WARNING", "aibom", "ML model has no model card"),
    "AI-002": ("WARNING", "aibom", "ML model has no integrity checksum"),
    "AI-003": ("INFO", "aibom", "Model card lacks use/limitation or training-data information"),
    "AI-004": ("WARNING", "aibom", "Dataset provenance unclear"),
    "VEX-001": ("WARNING", "vex", "VEX statement references a component not in the BOM"),
    "VEX-002": ("WARNING", "vex", "Not-affected statement without justification"),
    "VER-001": ("ERROR", "verification", "Declared checksum does not match artifact on disk"),
    "VER-002": ("WARNING", "verification", "Declared artifact not found on disk"),
    "VER-003": ("WARNING", "verification", "Artifact on disk is not described by the BOM"),
    "VER-005": ("ERROR", "verification", "Artifact path escapes the verification directory"),
    "PROF-001": ("WARNING", "profile", "NTIA minimum element incomplete"),
    "VULN-001": ("WARNING", "advisory", "Local advisory match"),
    "INPUT-001": ("ERROR", "input", "Input could not be analyzed"),
    "INPUT-002": ("ERROR", "input", "Internal analysis error"),
}

PURL_RE = re.compile(r"^pkg:[a-z][a-z0-9.+-]*/[^\s?#]+(?:@[^\s?#]+)?(?:\?[^\s#]*)?(?:#[^\s]*)?$", re.I)
SPDX_ID_RE = re.compile(r"^[A-Za-z0-9.+-]+$")
NON_SPECIFIC_VERSION = re.compile(
    r"^(?:|unknown|unspecified|latest|\*|master|main|head|trunk|snapshot|dev|n/?a|none|"
    r"[\^~<>=!].*|.*\s(?:-|\|\|)\s.*|.*[-.]snapshot|.*\.x|.*\*)$", re.I)
CRYPTO_TERMS = re.compile(r"\b(openssl|libcrypto|mbedtls|wolfssl|boringssl|cryptography|crypto|tls|ssl|aes|rsa|ecdsa|ed25519|pkcs|sodium|ssh)\b", re.I)
WEAK_CRYPTO_TERMS = re.compile(r"\b(md[245]|sha-?1|3?des|rc[24]|ecb|blowfish|pbe.?with.?md5)\b", re.I)
QUANTUM_VULNERABLE = re.compile(r"\b(rsa|dsa|ecdsa|ecdh|ecc|dh|diffie.?hellman|ed25519|ed448|x25519|x448|secp\d+\w*|prime\d+v\d)\b", re.I)
PLACEHOLDER_HEX = re.compile(r"^(.)\1+$")

HASH_LENGTHS = {"MD5": 32, "SHA1": 40, "SHA256": 64, "SHA384": 96, "SHA512": 128,
                "SHA3256": 64, "SHA3384": 96, "SHA3512": 128,
                "BLAKE2B256": 64, "BLAKE2B384": 96, "BLAKE2B512": 128}
HASH_PREFERENCE = ["SHA512", "SHA3512", "BLAKE2B512", "SHA384", "SHA3384", "BLAKE2B384",
                   "SHA256", "SHA3256", "BLAKE2B256", "SHA1", "MD5"]
PATH_PROPERTY_NAMES = {"iotbom:path", "path", "file", "filename", "artifact", "evidence:path"}
NTIA_ELEMENTS = ("supplier", "name", "version", "unique identifier",
                 "dependency relationship", "author of SBOM data", "timestamp")


class Finding(dict):
    """A finding; severity and title come from the rule catalog."""

    def __init__(self, rule_id: str, message: str, component: str = "", evidence: str = "",
                 recommendation: str = ""):
        sev, _cat, title = RULES[rule_id]
        super().__init__(rule_id=rule_id, severity=sev, title=title, message=message,
                         component=component, evidence=evidence, recommendation=recommendation)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _s(x: Any) -> str:
    if x is None:
        return ""
    if isinstance(x, (dict, list)):
        try:
            return json.dumps(x, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError):
            return json.dumps(x, ensure_ascii=False, default=str)
    return str(x).strip()


def _as_list(x: Any) -> list:
    return x if isinstance(x, list) else []


def _as_dict(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def norm_alg(alg: Any) -> str:
    return re.sub(r"[-_ /]", "", _s(alg)).upper()


def purl_base(purl: str) -> str:
    return re.split(r"[@?#]", purl, maxsplit=1)[0].casefold() if purl else ""


def detect_format(doc: dict) -> str:
    if "bomFormat" in doc or "components" in doc:
        return "cyclonedx"
    if "spdxVersion" in doc or "packages" in doc:
        return "spdx"
    raise ValueError("Unrecognized BOM format; expected CycloneDX JSON or SPDX JSON")


# --------------------------------------------------------------------------
# normalization to one internal component model
# --------------------------------------------------------------------------
def _cdx_licenses(c: dict) -> List[dict]:
    out = []
    raw = c.get("licenses")
    items = raw if isinstance(raw, list) else ([raw] if isinstance(raw, dict) else [])
    for it in items:
        if not isinstance(it, dict):
            continue
        if isinstance(it.get("license"), dict):
            lic = it["license"]
            out.append({"id": _s(lic.get("id")), "name": _s(lic.get("name")), "expression": ""})
        elif it.get("expression"):
            out.append({"id": "", "name": "", "expression": _s(it.get("expression"))})
    return out


def _cdx_supplier(c: dict) -> str:
    for key in ("supplier", "manufacturer"):
        v = c.get(key)
        if isinstance(v, dict) and _s(v.get("name")):
            return _s(v.get("name"))
        if isinstance(v, str) and v.strip():
            return v.strip()
    return _s(c.get("publisher"))


def _cdx_flatten(items: Any, out: list, depth: int = 0) -> None:
    for c in _as_list(items):
        out.append(c)
        if isinstance(c, dict) and depth < 32:
            _cdx_flatten(c.get("components"), out, depth + 1)


def _path_hint_cdx(c: dict) -> str:
    for p in _as_list(c.get("properties")):
        if isinstance(p, dict) and _s(p.get("name")).lower() in PATH_PROPERTY_NAMES and _s(p.get("value")):
            return _s(p.get("value"))
    ev = _as_dict(c.get("evidence"))
    for occ in _as_list(ev.get("occurrences")):
        if isinstance(occ, dict) and _s(occ.get("location")):
            return _s(occ.get("location"))
    return ""


def normalize_components(doc: dict, fmt: str) -> List[Any]:
    """Return a list of normalized component dicts (or the raw non-dict entry)."""
    out: List[Any] = []
    if fmt == "cyclonedx":
        comps = doc.get("components", [])
        if not isinstance(comps, list):
            raise ValueError("CycloneDX 'components' must be an array")
        flat: list = []
        _cdx_flatten(comps, flat)
        for c in flat:
            if not isinstance(c, dict):
                out.append(c)
                continue
            hashes = []
            for h in _as_list(c.get("hashes")):
                hashes.append(h)
            if isinstance(c.get("hashes"), dict):
                hashes = [{"alg": k, "content": v} for k, v in c["hashes"].items()]
            out.append({"name": _s(c.get("name")), "version": _s(c.get("version")), "type": _s(c.get("type")),
                        "ref": _s(c.get("bom-ref")), "purl": _s(c.get("purl")), "cpe": _s(c.get("cpe")),
                        "licenses": _cdx_licenses(c), "supplier": _cdx_supplier(c), "hashes": hashes,
                        "description": _s(c.get("description")), "path": _path_hint_cdx(c), "raw": c})
        return out
    packages = doc.get("packages", [])
    if not isinstance(packages, list):
        raise ValueError("SPDX 'packages' must be an array")
    for p in packages:
        if not isinstance(p, dict):
            out.append(p)
            continue
        purl = cpe = ""
        for r in _as_list(p.get("externalRefs")):
            if isinstance(r, dict):
                t = _s(r.get("referenceType")).lower()
                if t == "purl" and not purl:
                    purl = _s(r.get("referenceLocator"))
                if t.startswith("cpe") and not cpe:
                    cpe = _s(r.get("referenceLocator"))
        lic = _s(p.get("licenseConcluded"))
        if not lic or lic.upper() == "NOASSERTION":
            lic = _s(p.get("licenseDeclared")) or lic
        sup = _s(p.get("supplier"))
        if sup.upper() in {"NOASSERTION", "NONE"}:
            sup = ""
        out.append({"name": _s(p.get("name")), "version": _s(p.get("versionInfo")), "type": _s(p.get("primaryPackagePurpose")),
                    "ref": _s(p.get("SPDXID")), "purl": purl, "cpe": cpe,
                    "licenses": [{"id": "", "name": "", "expression": lic}] if lic else [],
                    "supplier": sup, "hashes": _as_list(p.get("checksums")),
                    "description": _s(p.get("description")), "path": _s(p.get("packageFileName")), "raw": p})
    return out


def _hash_pairs(hashes: list) -> List[Tuple[str, str, Any]]:
    """Normalize CycloneDX (alg/content) and SPDX (algorithm/checksumValue) entries."""
    pairs = []
    for h in hashes:
        if not isinstance(h, dict):
            pairs.append(("", "", h))
            continue
        alg = norm_alg(h.get("alg") or h.get("algorithm"))
        val = _s(h.get("content") or h.get("checksumValue") or h.get("value"))
        pairs.append((alg, val, h))
    return pairs


# --------------------------------------------------------------------------
# version handling for local advisories
# --------------------------------------------------------------------------
def _vparse(v: str) -> Optional[tuple]:
    v = v.strip().lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)(?:[-+_]?([0-9A-Za-z.\-]+))?$", v)
    if not m:
        return None
    nums = tuple(int(x) for x in m.group(1).split("."))
    pre = m.group(2) or ""
    return (nums, pre)


def compare_versions(a: str, b: str) -> Optional[int]:
    pa, pb = _vparse(a), _vparse(b)
    if pa is None or pb is None:
        return None
    na, nb = list(pa[0]), list(pb[0])
    n = max(len(na), len(nb))
    na += [0] * (n - len(na))
    nb += [0] * (n - len(nb))
    if na != nb:
        return -1 if na < nb else 1
    if pa[1] == pb[1]:
        return 0
    if not pa[1]:
        return 1  # release > pre-release
    if not pb[1]:
        return -1
    return -1 if pa[1] < pb[1] else 1


def version_in_range(version: str, expr: str) -> Optional[bool]:
    """Evaluate comma-separated constraints such as '>=1.0,<1.2.3'. None if unparsable."""
    result = True
    for part in [p.strip() for p in expr.split(",") if p.strip()]:
        m = re.match(r"^(<=|>=|==|!=|<|>|=)\s*(.+)$", part)
        if not m:
            return None
        cmpv = compare_versions(version, m.group(2))
        if cmpv is None:
            return None
        op = m.group(1)
        ok = {"<": cmpv < 0, "<=": cmpv <= 0, ">": cmpv > 0, ">=": cmpv >= 0,
              "=": cmpv == 0, "==": cmpv == 0, "!=": cmpv != 0}[op]
        result = result and ok
    return result


# --------------------------------------------------------------------------
# artifact verification (offline evidence against real files)
# --------------------------------------------------------------------------
def _hasher(alg: str):
    table = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256", "SHA384": "sha384", "SHA512": "sha512",
             "SHA3256": "sha3_256", "SHA3384": "sha3_384", "SHA3512": "sha3_512"}
    if alg in table:
        return hashlib.new(table[alg])
    if alg.startswith("BLAKE2B") and alg in HASH_LENGTHS:
        return hashlib.blake2b(digest_size=HASH_LENGTHS[alg] // 2)
    return None


class ArtifactIndex:
    def __init__(self, directory: Path, ignore: Iterable[str] = (), max_files: int = 20000):
        self.root = directory.resolve()
        self.files: Dict[str, Path] = {}
        self.truncated = False
        patterns = list(ignore)
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames.sort()
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                if p.is_symlink():
                    continue
                rel = p.relative_to(self.root).as_posix()
                if any(fnmatch.fnmatch(rel, pat) for pat in patterns):
                    continue
                if len(self.files) >= max_files:
                    self.truncated = True
                    break
                self.files[rel] = p
        self._cache: Dict[Tuple[str, str], str] = {}

    def digest(self, rel: str, alg: str) -> Optional[str]:
        key = (rel, alg)
        if key not in self._cache:
            h = _hasher(alg)
            if h is None:
                return None
            with open(self.files[rel], "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            self._cache[key] = h.hexdigest()
        return self._cache[key]

    def resolve_hint(self, hint: str) -> Tuple[Optional[str], bool]:
        """Return (relative key or None, escapes_root)."""
        target = (self.root / hint).resolve()
        try:
            rel = target.relative_to(self.root).as_posix()
        except ValueError:
            return None, True
        return (rel if rel in self.files else None), False


def verify_artifacts(comps: list, index: ArtifactIndex) -> Tuple[List[Finding], dict]:
    findings: List[Finding] = []
    stats = {"directory": str(index.root), "files_in_directory": len(index.files), "components_with_checksums": 0,
             "verified": 0, "mismatched": 0, "missing": 0, "undeclared": 0}
    referenced = set()
    for c in comps:
        if not isinstance(c, dict):
            continue
        label = c["name"] or "(unnamed)"
        usable = [(a, v.lower(), h) for a, v, h in _hash_pairs(c["hashes"])
                  if a in HASH_LENGTHS and len(v) == HASH_LENGTHS[a] and re.fullmatch(r"[0-9a-fA-F]+", v)
                  and not PLACEHOLDER_HEX.match(v)]
        if c["path"]:
            rel, escapes = index.resolve_hint(c["path"])
            if escapes:
                findings.append(Finding("VER-005", "Component artifact path points outside the verification directory.",
                                        label, c["path"], "Use a relative path inside the artifact directory."))
                continue
            if rel is None:
                stats["missing"] += 1
                findings.append(Finding("VER-002", "The artifact path declared by the BOM does not exist in the verification directory.",
                                        label, c["path"], "Provide the artifact or correct the BOM path."))
                continue
            referenced.add(rel)
            if not usable:
                continue
            stats["components_with_checksums"] += 1
            bad = False
            for alg, declared, _h in usable:
                actual = index.digest(rel, alg)
                if actual is not None and actual != declared:
                    bad = True
                    findings.append(Finding("VER-001", "Declared checksum differs from the digest of the file on disk.",
                                            label, f"{c['path']} {alg} declared={declared[:16]}... actual={actual[:16]}...",
                                            "Rebuild the BOM from the shipped artifact or investigate possible tampering."))
            if bad:
                stats["mismatched"] += 1
            else:
                stats["verified"] += 1
        elif usable:
            stats["components_with_checksums"] += 1
            alg, declared, _h = sorted(usable, key=lambda t: HASH_PREFERENCE.index(t[0]))[0]
            hit = next((rel for rel in index.files if index.digest(rel, alg) == declared), None)
            if hit:
                referenced.add(hit)
                stats["verified"] += 1
            else:
                stats["missing"] += 1
                findings.append(Finding("VER-002", "No file in the verification directory matches the declared checksum "
                                        "(file absent or content changed; add a path property to distinguish).",
                                        label, f"{alg}:{declared[:16]}...", "Add an iotbom:path property and re-check."))
    for rel in sorted(set(index.files) - referenced):
        stats["undeclared"] += 1
        d = index.digest(rel, "SHA256")
        findings.append(Finding("VER-003", "A file in the verification directory is not described by any BOM component.",
                                rel, f"sha256={d[:16]}...", "Add the artifact to the BOM or exclude it from the artifact directory."))
    return findings, stats


# --------------------------------------------------------------------------
# main analysis
# --------------------------------------------------------------------------
def _license_findings(c: dict, label: str, add) -> None:
    lics = c["licenses"]
    texts = [l["id"] or l["expression"] or l["name"] for l in lics]
    if not texts or any(t.strip().upper() in {"NOASSERTION", "NONE", "UNKNOWN", ""} for t in texts):
        add(Finding("COMP-005", "License field is missing, unknown, NONE or NOASSERTION.", label, "; ".join(texts) or "(missing)",
                    "Populate license evidence or explicitly document unknown status."))
        return
    for l in lics:
        value = l["id"] or l["expression"] or l["name"]
        name_only = bool(l["name"]) and not l["id"] and not l["expression"]
        if name_only or value.startswith("LicenseRef-") or not SPDX_ID_RE.match(value.replace(" ", "").replace("(", "").replace(")", "")):
            add(Finding("COMP-009", "License is a free-text name, LicenseRef or non-identifier expression.", label, value,
                        "Review the license text; this tool makes no legal conclusion."))


def _crypto_asset_findings(c: dict, label: str, refs: set, as_of: _dt.date, add) -> None:
    raw = c["raw"]
    cp = raw.get("cryptoProperties")
    if c["type"] == "cryptographic-asset" and (not isinstance(cp, dict) or not cp.get("assetType")):
        add(Finding("CBOM-001", "Component is a cryptographic-asset but cryptoProperties.assetType is missing.", label, "",
                    "Describe the asset using CycloneDX 1.6 cryptoProperties."))
        return
    if not isinstance(cp, dict):
        return
    asset = _s(cp.get("assetType")).lower()
    if asset == "algorithm":
        ap = _as_dict(cp.get("algorithmProperties"))
        ident = " ".join([c["name"], _s(ap.get("parameterSetIdentifier")), _s(ap.get("mode")), _s(ap.get("curve")), _s(ap.get("variant"))])
        weak = WEAK_CRYPTO_TERMS.search(ident)
        rsa_small = re.search(r"\brsa\b", ident, re.I) and re.search(r"\b(512|768|1024)\b", ident)
        if weak or rsa_small:
            add(Finding("CBOM-002", "Declared algorithm is deprecated or weak for new designs.", label, ident.strip(),
                        "Replace the algorithm or document why it is retained (e.g. legacy interoperability)."))
        qsl = ap.get("nistQuantumSecurityLevel")
        if QUANTUM_VULNERABLE.search(ident) and (qsl is None or qsl == 0):
            add(Finding("CBOM-003", "Public-key algorithm is vulnerable to a cryptographically relevant quantum computer.", label, ident.strip(),
                        "Record a post-quantum migration plan; this is a readiness note, not a defect."))
        if not ap.get("primitive") or ap.get("classicalSecurityLevel") is None:
            add(Finding("CBOM-004", "algorithmProperties lacks primitive or classicalSecurityLevel.", label, "",
                        "Add primitive and security-level fields for auditable CBOMs."))
    elif asset == "protocol":
        pp = _as_dict(cp.get("protocolProperties"))
        ptype, pver = _s(pp.get("type")).lower(), _s(pp.get("version")).lower()
        if (ptype == "ssl") or (ptype == "tls" and pver in {"1.0", "1.1"}) or re.match(r"^(ssl|sslv)", pver):
            add(Finding("CBOM-006", "Deprecated protocol version declared.", label, f"{ptype} {pver}",
                        "Require TLS 1.2 or newer where interoperability permits."))
    elif asset == "certificate":
        certp = _as_dict(cp.get("certificateProperties"))
        nva = _s(certp.get("notValidAfter"))
        if nva:
            try:
                expiry = _dt.datetime.fromisoformat(nva.replace("Z", "+00:00")).date()
                if expiry < as_of:
                    add(Finding("CBOM-005", "Certificate notValidAfter is earlier than the reference date.", label,
                                f"notValidAfter={nva} as-of={as_of.isoformat()}", "Renew or remove the certificate asset."))
            except ValueError:
                add(Finding("CBOM-001", "certificateProperties.notValidAfter is not an ISO 8601 date.", label, nva))
        for key in ("signatureAlgorithmRef", "subjectPublicKeyRef", "issuerNameRef"):
            ref = _s(certp.get(key))
            if ref and ref not in refs:
                add(Finding("BOM-009", "Cryptographic asset references an identifier absent from the inventory.", label, f"{key}={ref}",
                            "Add the referenced asset or remove the stale reference."))


def _ai_findings(c: dict, label: str, add) -> None:
    raw = c["raw"]
    if c["type"] == "machine-learning-model":
        card = raw.get("modelCard")
        if not isinstance(card, dict) or not card:
            add(Finding("AI-001", "ML model component has no modelCard.", label, "", "Add a model card (CycloneDX 1.5+)."))
        else:
            cons = _as_dict(card.get("considerations"))
            datasets = _as_dict(card.get("modelParameters")).get("datasets")
            if not (cons.get("useCases") or cons.get("technicalLimitations")) or not datasets:
                add(Finding("AI-003", "modelCard lacks use-case/limitation notes or training-dataset references.", label, "",
                            "Document intended use, limitations and training-data provenance."))
        if not c["hashes"]:
            add(Finding("AI-002", "Model weights have no checksum, so substitution cannot be detected.", label, "",
                        "Record a SHA-256 or stronger digest of the model artifact."))
    elif c["type"] == "data":
        if not c["licenses"] and not _as_list(raw.get("externalReferences")) and not raw.get("governance"):
            add(Finding("AI-004", "Dataset has no license, governance data or external reference.", label, "",
                        "Record where the data came from and under which terms."))


def _vex_findings(doc: dict, refs: set, add) -> None:
    for v in _as_list(doc.get("vulnerabilities")):
        if not isinstance(v, dict):
            continue
        vid = _s(v.get("id")) or "(no id)"
        for a in _as_list(v.get("affects")):
            ref = _s(a.get("ref")) if isinstance(a, dict) else ""
            if ref and ref not in refs:
                add(Finding("VEX-001", "VEX statement affects a ref that is not in the component inventory.", vid, ref,
                            "Correct the ref or add the component."))
        an = _as_dict(v.get("analysis"))
        if _s(an.get("state")) in {"not_affected", "false_positive"} and not (_s(an.get("justification")) or _s(an.get("detail"))):
            add(Finding("VEX-002", "Statement says not_affected/false_positive but gives no justification or detail.", vid,
                        _s(an.get("state")), "Add a justification so consumers can audit the claim."))


def _advisory_findings(comps: list, advisories: Any, add) -> None:
    entries = advisories.get("advisories", []) if isinstance(advisories, dict) else []
    by_purl: Dict[str, list] = {}
    by_name: Dict[str, list] = {}
    for c in comps:
        if isinstance(c, dict):
            if c["purl"]:
                by_purl.setdefault(purl_base(c["purl"]), []).append(c)
            if c["name"]:
                by_name.setdefault(c["name"].casefold(), []).append(c)
    for adv in entries:
        if not isinstance(adv, dict):
            continue
        a_purl, a_name = _s(adv.get("purl")), _s(adv.get("name"))
        a_ver, a_range = _s(adv.get("version")), _s(adv.get("affected"))
        candidates = by_purl.get(purl_base(a_purl), []) if a_purl else by_name.get(a_name.casefold(), [])
        for c in candidates:
            kind = ""
            if a_range:
                if version_in_range(c["version"], a_range) is True:
                    kind = f"range {a_range}"
            elif a_ver and c["version"] == a_ver:
                if not a_purl or c["purl"].casefold() == a_purl.casefold():
                    kind = "exact version"
            if kind:
                add(Finding("VULN-001", "Component matches an advisory from the local advisory file. No online verification was performed.",
                            c["name"], f"{_s(adv.get('id'))} | {c['version']} | {kind}",
                            "Verify advisory applicability and source before treating as confirmed."))


def scan_document(doc: Any, fmt: Optional[str] = None, advisories: Any = None, profile: str = "default",
                  verify_index: Optional[ArtifactIndex] = None, as_of: Optional[_dt.date] = None,
                  extras: Optional[dict] = None) -> List[Finding]:
    if not isinstance(doc, dict):
        raise ValueError("Top-level JSON must be an object")
    fmt = fmt or detect_format(doc)
    as_of = as_of or _dt.datetime.now(_dt.timezone.utc).date()
    findings: List[Finding] = []
    add = findings.append
    dependencies: list = []
    relationships: list = []
    has_author = has_time = False

    if fmt == "cyclonedx":
        if doc.get("bomFormat") != "CycloneDX":
            add(Finding("BOM-001", "Expected bomFormat='CycloneDX'."))
        if not doc.get("specVersion"):
            add(Finding("BOM-002", "CycloneDX specVersion is absent."))
        if not doc.get("serialNumber"):
            add(Finding("BOM-003", "A serialNumber supports document traceability."))
        md = _as_dict(doc.get("metadata"))
        has_time = bool(md.get("timestamp"))
        if not has_time:
            add(Finding("BOM-007", "Metadata timestamp supports inventory traceability."))
        has_author = bool(md.get("authors") or md.get("tools") or md.get("manufacture") or md.get("manufacturer"))
        if not has_author:
            add(Finding("BOM-011", "No metadata.authors/tools/manufacturer recorded.", recommendation="Record who or what produced the BOM."))
        dependencies = doc.get("dependencies", [])
        if not isinstance(dependencies, list):
            add(Finding("BOM-008", "CycloneDX dependencies must be an array."))
            dependencies = []
    elif fmt == "spdx":
        if not doc.get("spdxVersion"):
            add(Finding("BOM-002", "SPDX spdxVersion is absent."))
        if not doc.get("SPDXID"):
            add(Finding("BOM-004", "SPDXID is absent."))
        ci = _as_dict(doc.get("creationInfo"))
        has_time = bool(ci.get("created"))
        has_author = bool(ci.get("creators"))
        if not ci:
            add(Finding("BOM-007", "SPDX creationInfo supports traceability."))
        elif not has_author:
            add(Finding("BOM-011", "creationInfo.creators is empty."))
        relationships = doc.get("relationships", [])
        if not isinstance(relationships, list):
            add(Finding("BOM-008", "SPDX relationships must be an array."))
            relationships = []
    else:
        raise ValueError(f"Unsupported format: {fmt}")

    comps = normalize_components(doc, fmt)
    if not comps:
        add(Finding("BOM-005", "The BOM contains no component entries."))

    refs: set = set()
    seen_refs: set = set()
    seen_nv: Dict[tuple, int] = {}
    seen_purl: Dict[str, int] = {}
    # pass 1: collect explicit references so forward references resolve
    for c in comps:
        if isinstance(c, dict) and c["ref"]:
            refs.add(c["ref"])
    if fmt == "spdx":
        refs.update(_s(f.get("SPDXID")) for f in _as_list(doc.get("files")) if isinstance(f, dict))

    cov = {"version": 0, "purl": 0, "license": 0, "supplier": 0, "checksum": 0}
    n_valid = 0
    n_inv = 0  # inventory components (cryptographic assets carry no package metadata)
    for i, c in enumerate(comps, 1):
        if not isinstance(c, dict):
            add(Finding("BOM-006", f"Entry #{i} is not an object."))
            continue
        n_valid += 1
        name, version, purl = c["name"], c["version"], c["purl"]
        label = name or f"component#{i}"
        asset = c["type"] == "cryptographic-asset"
        n_inv += 0 if asset else 1
        if c["ref"]:
            if c["ref"] in seen_refs:
                add(Finding("BOM-010", "Component reference identifier is not unique.", label, c["ref"], "Make component references unique."))
            seen_refs.add(c["ref"])
        if not name:
            add(Finding("COMP-001", "Component has no name.", label, "", "Add a stable component name."))
        if asset:
            pass
        elif NON_SPECIFIC_VERSION.match(version):
            add(Finding("COMP-002", "Version should be a specific pinned version, not empty, a range or a moving tag.", label,
                        version or "(missing)", "Provide a specific version or document why it cannot be pinned."))
        else:
            cov["version"] += 1
        k = (name.casefold(), version.casefold(), c["type"])
        seen_nv[k] = seen_nv.get(k, 0) + 1
        if seen_nv[k] > 1:
            add(Finding("COMP-003", "Same name, version and type occur more than once.", label, version, "Review whether the duplicate is a separate artifact."))
        if purl:
            cov["purl"] += 0 if asset else 1
            if not PURL_RE.match(purl):
                add(Finding("COMP-007", "Package URL does not match a basic purl shape.", label, purl, "Correct the purl per the package-url specification."))
            pk = purl.casefold()
            seen_purl[pk] = seen_purl.get(pk, 0) + 1
            if seen_purl[pk] > 1:
                add(Finding("COMP-008", "The same purl appears multiple times.", label, purl, "Deduplicate or explain multiple BOM references."))
        elif not asset:
            add(Finding("COMP-004", "A purl helps uniquely identify the component.", label, "", "Add a valid purl when available."))
        if c["licenses"] and not any(l["id"] or l["expression"] or l["name"] for l in c["licenses"]):
            c["licenses"] = []
        if not asset:
            _license_findings(c, label, add)
        if not asset and c["licenses"] and not any((l["id"] or l["expression"]).upper() in {"NOASSERTION", "NONE", "UNKNOWN"} for l in c["licenses"]):
            cov["license"] += 1
        if c["supplier"]:
            cov["supplier"] += 0 if asset else 1
        elif not asset:
            add(Finding("COMP-006", "Supplier metadata supports provenance review.", label, "", "Record supplier/author if known."))
        pairs = _hash_pairs(c["hashes"])
        if not pairs and not asset:
            add(Finding("COMP-013", "No checksum metadata is attached to this component record.", label, "",
                        "Record a checksum for a concrete distributable artifact when available."))
        good_hash = False
        for alg, value, rawh in pairs:
            if not isinstance(rawh, dict):
                add(Finding("COMP-010", "Checksum entry is not an object.", label, _s(rawh)))
                continue
            expected = HASH_LENGTHS.get(alg)
            if not alg or not value:
                add(Finding("COMP-010", "Checksum algorithm or content is missing.", label, _s(rawh)))
                continue
            if expected and (len(value) != expected or not re.fullmatch(r"[0-9a-fA-F]+", value)):
                add(Finding("COMP-011", "Checksum length/hex encoding does not match the declared algorithm.", label, f"{alg}:{value[:20]}",
                            "Regenerate the checksum from the trusted artifact."))
            elif expected and PLACEHOLDER_HEX.match(value):
                add(Finding("COMP-014", "Checksum is a single repeated character (placeholder or dummy value).", label, f"{alg}:{value[:16]}...",
                            "Replace with the real digest of the artifact."))
            elif expected:
                good_hash = True
            if alg in {"MD5", "SHA1"}:
                add(Finding("COMP-012", "MD5/SHA-1 are not recommended for integrity protection.", label, alg,
                            "Prefer SHA-256 or stronger for artifact integrity."))
        if good_hash and not asset:
            cov["checksum"] += 1
        if fmt == "cyclonedx":
            _crypto_asset_findings(c, label, refs, as_of, add)
            _ai_findings(c, label, add)
        is_structured_crypto = c["type"] == "cryptographic-asset" or isinstance(c["raw"].get("cryptoProperties"), dict)
        if not is_structured_crypto:
            evidence = " ".join([name, version, c["description"], purl, _s(c["raw"].get("properties"))])
            if CRYPTO_TERMS.search(evidence):
                add(Finding("CRYPTO-001", "Metadata suggests cryptographic functionality; inspect algorithm and configuration.", label, evidence[:200],
                            "Treat as an inventory clue, not proof of algorithm use."))
            if WEAK_CRYPTO_TERMS.search(evidence):
                add(Finding("CRYPTO-002", "Metadata contains a legacy-algorithm keyword; heuristic only.", label, evidence[:200],
                            "Verify source/configuration and determine whether the algorithm is actually used."))

    # graph checks
    connected: set = set()
    if fmt == "cyclonedx":
        for d in dependencies:
            if not isinstance(d, dict):
                add(Finding("BOM-008", "Dependency entry is not an object."))
                continue
            ref = _s(d.get("ref"))
            if ref:
                connected.add(ref)
            if ref and ref not in refs:
                add(Finding("BOM-009", "Dependency ref is not present in the component inventory.", ref, ref, "Ensure the referenced component exists in the BOM."))
            for dep in _as_list(d.get("dependsOn")):
                connected.add(_s(dep))
                if _s(dep) not in refs:
                    add(Finding("BOM-009", "dependsOn target is not present in the component inventory.", ref, _s(dep), "Add the target component or remove the stale edge."))
        if dependencies and n_valid > 1:
            for c in comps:
                if isinstance(c, dict) and c["ref"] and c["ref"] not in connected:
                    add(Finding("BOM-012", "Component appears in no dependency edge although a dependency graph exists.", c["name"], c["ref"],
                                "Add its edges or list it as a root/leaf explicitly."))
        _vex_findings(doc, refs, add)
    else:
        for rel in relationships:
            if not isinstance(rel, dict):
                add(Finding("BOM-008", "Relationship entry is not an object."))
                continue
            for side in ("spdxElementId", "relatedSpdxElement"):
                ident = _s(rel.get(side))
                connected.add(ident)
                if ident and ident not in refs and ident != doc.get("SPDXID") and ident.upper() not in {"NOASSERTION", "NONE"}:
                    add(Finding("BOM-009", "Relationship references an ID absent from document/package IDs.", ident, ident, "Check SPDX identifiers and package inventory."))

    if advisories:
        _advisory_findings(comps, advisories, add)
    if verify_index is not None:
        vf, vstats = verify_artifacts(comps, verify_index)
        findings.extend(vf)
        if extras is not None:
            extras["verification"] = vstats
    if profile == "ntia" and n_inv:
        inv = [c for c in comps if isinstance(c, dict) and c["type"] != "cryptographic-asset"]
        gaps = {"supplier": n_inv - cov["supplier"], "name": sum(1 for c in inv if not c["name"]),
                "version": n_inv - cov["version"],
                "unique identifier": sum(1 for c in inv if not (c["purl"] or c["cpe"]))}
        for element, missing in gaps.items():
            if missing:
                add(Finding("PROF-001", f"NTIA minimum element '{element}' incomplete for {missing} of {n_inv} components.", "", element,
                            "Complete the element for every component."))
        if n_valid > 1 and not (dependencies or relationships):
            add(Finding("PROF-001", "NTIA minimum element 'dependency relationship' absent.", "", "dependency relationship", "Add dependency edges."))
        if not has_author:
            add(Finding("PROF-001", "NTIA minimum element 'author of SBOM data' absent.", "", "author of SBOM data", "Record the BOM author."))
        if not has_time:
            add(Finding("PROF-001", "NTIA minimum element 'timestamp' absent.", "", "timestamp", "Record the BOM creation time."))
    if extras is not None:
        extras["coverage"] = {"components": n_inv, "crypto_assets": n_valid - n_inv,
                              **{f"with_{k}": v for k, v in cov.items()},
                              **{f"pct_{k}": (round(100.0 * v / n_inv, 1) if n_inv else None) for k, v in cov.items()}}
    findings.sort(key=lambda f: (SEVERITY.get(f["severity"], 3), f["rule_id"], f.get("component", ""), f.get("evidence", "")))
    return findings


def summarize(findings: list) -> dict:
    return {"total": len(findings), **{s: sum(f["severity"] == s for f in findings) for s in SEVERITY}}


def apply_baseline(findings: list, baseline: Any) -> Tuple[list, int]:
    rules = _as_list(baseline.get("suppress")) if isinstance(baseline, dict) else []
    keep, suppressed = [], 0
    for f in findings:
        hit = any(isinstance(r, dict) and r.get("rule_id") == f["rule_id"] and r.get("component", "*") in ("*", f["component"]) for r in rules)
        if hit:
            suppressed += 1
        else:
            keep.append(f)
    return keep, suppressed


def scan_file(path: Path, max_bytes: int = 10_000_000, advisories: Any = None, profile: str = "default",
              verify_dir: Optional[Path] = None, verify_ignore: Iterable[str] = (), as_of: Optional[_dt.date] = None,
              baseline: Any = None) -> dict:
    base = {"tool": "IoTBOM Sentinel", "version": VERSION, "file": str(path)}
    try:
        if path.stat().st_size > max_bytes:
            raise ValueError(f"Input exceeds size limit ({max_bytes} bytes)")
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
        fmt = detect_format(doc) if isinstance(doc, dict) else "unknown"
        index = ArtifactIndex(verify_dir, verify_ignore) if verify_dir else None
        extras: dict = {}
        findings = scan_document(doc, fmt, advisories, profile, index, as_of, extras)
        suppressed = 0
        if baseline:
            findings, suppressed = apply_baseline(findings, baseline)
        res = dict(base, format=fmt, component_count=len(normalize_components(doc, fmt)), findings=findings, summary=summarize(findings))
        res["summary"]["suppressed"] = suppressed
        res.update(extras)
        return res
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as e:
        f = Finding("INPUT-001", str(e) or e.__class__.__name__, evidence=str(path), recommendation="Check file format, size, encoding, and JSON structure.")
    except Exception as e:  # defensive: surfaces analyzer bugs as a finding instead of a crash
        f = Finding("INPUT-002", f"{e.__class__.__name__}: {e}", evidence=str(path), recommendation="Please report this input as a bug.")
    return dict(base, format="unknown", component_count=0, findings=[f], summary=dict(summarize([f]), suppressed=0))


# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------
def text_report(result: dict) -> str:
    s = result["summary"]
    lines = [f"IoTBOM Sentinel {VERSION} | {result['format']} | {result['file']}",
             f"Components: {result['component_count']} | Findings: {s['total']} (ERROR {s['ERROR']}, WARNING {s['WARNING']}, INFO {s['INFO']})"]
    cov = result.get("coverage")
    if cov and cov["components"]:
        lines.append("Coverage: " + ", ".join(f"{k} {cov['pct_' + k]}%" for k in ("version", "purl", "license", "supplier", "checksum")))
    v = result.get("verification")
    if v:
        lines.append(f"Artifact verification: {v['verified']} verified, {v['mismatched']} mismatched, {v['missing']} missing, "
                     f"{v['undeclared']} undeclared ({v['files_in_directory']} files)")
    for f in result["findings"]:
        lines.append(f"[{f['severity']}] {f['rule_id']} {f['title']}" + (f" - {f['component']}" if f["component"] else ""))
        lines.append("  " + f["message"])
        if f.get("evidence"):
            lines.append("  Evidence: " + f["evidence"])
        if f.get("recommendation"):
            lines.append("  Recommendation: " + f["recommendation"])
    return "\n".join(lines)


def sarif_report(results: List[dict]) -> dict:
    rules, out = {}, []
    for res in results:
        uri = Path(res["file"]).as_posix()
        for f in res["findings"]:
            rid = f["rule_id"]
            sev, cat, title = RULES[rid]
            level = {"ERROR": "error", "WARNING": "warning", "INFO": "note"}[sev]
            rules.setdefault(rid, {"id": rid, "name": title, "shortDescription": {"text": title},
                                   "fullDescription": {"text": f["message"]}, "help": {"text": f.get("recommendation") or f["message"]},
                                   "defaultConfiguration": {"level": level}, "properties": {"category": cat}})
            fp = hashlib.sha256(f"{rid}|{f['component']}|{f['evidence']}".encode()).hexdigest()[:32]
            r = {"ruleId": rid, "level": level, "message": {"text": f["message"]},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                 "partialFingerprints": {"iotbomFinding/v1": fp},
                 "properties": {"severity": sev, "component": f.get("component"), "evidence": f.get("evidence"), "recommendation": f.get("recommendation")}}
            if f.get("component"):
                r["locations"][0]["logicalLocations"] = [{"name": f["component"], "kind": "component"}]
            out.append(r)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "IoTBOM Sentinel", "version": VERSION, "rules": [rules[k] for k in sorted(rules)]}},
                      "results": out,
                      "invocations": [{"executionSuccessful": all(r["format"] != "unknown" for r in results)}],
                      "properties": {"inputs": [{"file": r["file"], "format": r["format"], "componentCount": r["component_count"], "summary": r["summary"]} for r in results]}}]}


def list_rules_text() -> str:
    return "\n".join(f"{rid:9} {sev:8} {cat:16} {title}" for rid, (sev, cat, title) in sorted(RULES.items()))


def _expand_inputs(items: List[str]) -> List[Path]:
    out: List[Path] = []
    for it in items:
        p = Path(it)
        out.extend(sorted(p.rglob("*.json")) if p.is_dir() else [p])
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Offline verification of SBOM/CBOM/AI-BOM claims (Python stdlib only)")
    ap.add_argument("bom", nargs="*", help="CycloneDX/SPDX JSON file(s) or directories of them")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--output", help="write report to path")
    ap.add_argument("--fail-on", choices=["none", "info", "warning", "error"], default="error")
    ap.add_argument("--advisory-db", help="local JSON advisory file (exact version or version range matching)")
    ap.add_argument("--verify-dir", help="directory of real artifacts to verify declared checksums against")
    ap.add_argument("--verify-ignore", action="append", default=[], help="glob of files to ignore in --verify-dir (repeatable)")
    ap.add_argument("--profile", choices=["default", "ntia"], default="default", help="ntia adds NTIA minimum-element checks")
    ap.add_argument("--baseline", help="JSON file with accepted findings: {\"suppress\":[{\"rule_id\":..,\"component\":..}]}")
    ap.add_argument("--as-of", help="reference date YYYY-MM-DD for certificate expiry (default: today UTC)")
    ap.add_argument("--max-bytes", type=int, default=10_000_000, help="maximum input size; default 10 MB")
    ap.add_argument("--list-rules", action="store_true", help="print the rule catalog and exit")
    ap.add_argument("--version", action="version", version=f"IoTBOM Sentinel {VERSION}")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(list_rules_text())
        return 0
    if not args.bom:
        ap.error("at least one BOM file or directory is required")

    def load_json(label: str, path: Optional[str]) -> Any:
        if not path:
            return None
        try:
            return json.loads(Path(path).read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"{label} error: {e}", file=sys.stderr)
            raise SystemExit(2)

    adv, base = load_json("Advisory DB", args.advisory_db), load_json("Baseline", args.baseline)
    as_of = None
    if args.as_of:
        try:
            as_of = _dt.date.fromisoformat(args.as_of)
        except ValueError:
            print("--as-of must be YYYY-MM-DD", file=sys.stderr)
            return 2
    vdir = Path(args.verify_dir) if args.verify_dir else None
    if vdir and not vdir.is_dir():
        print(f"--verify-dir is not a directory: {vdir}", file=sys.stderr)
        return 2
    paths = _expand_inputs(args.bom)
    results = [scan_file(p, args.max_bytes, adv, args.profile, vdir, args.verify_ignore, as_of, base) for p in paths]
    if args.format == "json":
        output = json.dumps(results[0] if len(results) == 1 else {"tool": "IoTBOM Sentinel", "version": VERSION, "results": results}, indent=2, ensure_ascii=False)
    elif args.format == "sarif":
        output = json.dumps(sarif_report(results), indent=2, ensure_ascii=False)
    else:
        output = "\n\n".join(text_report(r) for r in results)
    if args.output:
        try:
            Path(args.output).write_text(output + "\n", encoding="utf-8")
        except OSError as e:
            print(f"Error writing report: {e}", file=sys.stderr)
            return 2
    else:
        print(output)
    if any(r["format"] == "unknown" for r in results):
        return 2
    threshold = {"none": None, "info": 2, "warning": 1, "error": 0}[args.fail_on]
    worst = min((SEVERITY[f["severity"]] for r in results for f in r["findings"]), default=99)
    return 1 if threshold is not None and worst <= threshold else 0


if __name__ == "__main__":
    sys.exit(main())
