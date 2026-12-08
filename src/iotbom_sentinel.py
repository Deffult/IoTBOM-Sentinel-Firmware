#!/usr/bin/env python3
"""IoTBOM Sentinel - offline SBOM/CBOM quality and risk-evidence auditor.
Python standard library only. Findings are evidence flags, not security verdicts.
"""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
from typing import Any

VERSION = "0.2.0"
SEVERITY = {"ERROR": 0, "WARNING": 1, "INFO": 2}
CRYPTO_TERMS = re.compile(r"\b(openssl|libcrypto|mbedtls|wolfssl|boringssl|cryptography|crypto|tls|ssl|aes|rsa|ecdsa|ed25519|pkcs|sodium|ssh)\b", re.I)
WEAK_CRYPTO_TERMS = re.compile(r"\b(md5|sha.?1|des|3des|rc4|ecb|blowfish|pbe.?with.?md5)\b", re.I)
PURL_RE = re.compile(r"^pkg:[a-z][a-z0-9.+-]*/[^\s?#]+(?:@[^\s?#]+)?(?:\?[^\s#]*)?(?:#[^\s]*)?$", re.I)
LICENSE_ID_RE = re.compile(r"^[A-Za-z0-9.+-]+$")

class Finding(dict):
    def __init__(self, rule_id, severity, title, message, component="", evidence="", recommendation=""):
        super().__init__(rule_id=rule_id, severity=severity, title=title, message=message,
                         component=component, evidence=evidence, recommendation=recommendation)

def _safe_str(x):
    if x is None: return ""
    if isinstance(x, (dict, list)): return json.dumps(x, ensure_ascii=False, sort_keys=True)
    return str(x).strip()

def detect_format(doc):
    if "bomFormat" in doc or "components" in doc: return "cyclonedx"
    if "spdxVersion" in doc or "packages" in doc: return "spdx"
    raise ValueError("Unrecognized BOM format; expected CycloneDX JSON or SPDX JSON")

def _normalize(doc, fmt):
    if fmt == "cyclonedx":
        comps = doc.get("components", [])
        if not isinstance(comps, list): raise ValueError("CycloneDX 'components' must be an array")
        return comps
    packages = doc.get("packages", [])
    if not isinstance(packages, list): raise ValueError("SPDX 'packages' must be an array")
    out=[]
    for p in packages:
        if not isinstance(p, dict): out.append(p); continue
        refs=p.get("externalRefs", [])
        purl=next((r.get("referenceLocator") for r in refs if isinstance(r,dict) and r.get("referenceType", "").lower()=="purl"), None) if isinstance(refs,list) else None
        out.append({"name":p.get("name"), "version":p.get("versionInfo"), "purl":purl,
                    "licenses":p.get("licenseConcluded"), "supplier":p.get("supplier"),
                    "description":p.get("description"), "bom_ref":p.get("SPDXID"), "hashes":p.get("checksums",[]), "_raw":p})
    return out

def _license_text(c, fmt):
    if fmt == "spdx": return _safe_str(c.get("licenses"))
    ls=c.get("licenses")
    if not ls: return ""
    return _safe_str(ls)

def _component_ref(c, fmt, idx):
    if fmt == "cyclonedx": return _safe_str(c.get("bom-ref")) or f"component#{idx}"
    return _safe_str(c.get("bom_ref")) or f"component#{idx}"

def _purl(c, fmt):
    if fmt == "spdx": return _safe_str(c.get("purl"))
    return _safe_str(c.get("purl"))

def _hashes(c):
    h=c.get("hashes") or c.get("checksums") or []
    if isinstance(h, dict): return [{"alg":k,"content":v} for k,v in h.items()]
    return h if isinstance(h,list) else []

def scan_document(doc, fmt=None, advisories=None):
    if not isinstance(doc,dict): raise ValueError("Top-level JSON must be an object")
    fmt=fmt or detect_format(doc); findings=[]
    add=findings.append
    if fmt=="cyclonedx":
        if doc.get("bomFormat") != "CycloneDX": add(Finding("BOM-001","ERROR","Format marker missing/invalid","Expected bomFormat='CycloneDX'."))
        if not doc.get("specVersion"): add(Finding("BOM-002","WARNING","Specification version missing","CycloneDX specVersion is absent."))
        if not doc.get("serialNumber"): add(Finding("BOM-003","INFO","Serial number missing","A serialNumber supports document traceability."))
        metadata=doc.get("metadata")
        if not isinstance(metadata,dict) or not metadata.get("timestamp"): add(Finding("BOM-007","INFO","Timestamp missing","Metadata timestamp supports inventory traceability."))
        dependencies=doc.get("dependencies",[])
        if not isinstance(dependencies,list): add(Finding("BOM-008","ERROR","Dependencies malformed","CycloneDX dependencies must be an array.")); dependencies=[]
    elif fmt=="spdx":
        if not doc.get("spdxVersion"): add(Finding("BOM-002","WARNING","Specification version missing","SPDX spdxVersion is absent."))
        if not doc.get("SPDXID"): add(Finding("BOM-004","WARNING","Document identifier missing","SPDXID is absent."))
        if not doc.get("creationInfo"): add(Finding("BOM-007","INFO","Creation information missing","SPDX creationInfo supports traceability."))
        relationships=doc.get("relationships",[])
        if not isinstance(relationships,list): add(Finding("BOM-008","ERROR","Relationships malformed","SPDX relationships must be an array.")); relationships=[]
    else: raise ValueError(f"Unsupported format: {fmt}")
    comps=_normalize(doc,fmt)
    if not comps: add(Finding("BOM-005","WARNING","No components listed","The BOM contains no component entries."))
    seen_name_version={}; seen_purl={}; refs=set(); seen_refs=set(); purls_by_component={}; names_by_component={}
    for i,c in enumerate(comps,1):
        if not isinstance(c,dict): add(Finding("BOM-006","ERROR","Malformed component entry",f"Entry #{i} is not an object.")); continue
        name=_safe_str(c.get("name")); version=_safe_str(c.get("version")); label=name or f"component#{i}"
        cref=_component_ref(c,fmt,i); refs.add(cref); purl=_purl(c,fmt); purls_by_component[cref]=purl; names_by_component[cref]=name
        raw_ref=_safe_str(c.get("bom-ref")) if fmt=="cyclonedx" else _safe_str(c.get("bom_ref"))
        if raw_ref:
            if raw_ref in seen_refs: add(Finding("BOM-010","ERROR","Duplicate component reference","Component reference identifier is not unique.",label,raw_ref,"Make component references unique."))
            seen_refs.add(raw_ref)
        if not name: add(Finding("COMP-001","ERROR","Component name missing","Component has no name.",label,"", "Add a stable component name."))
        if not version or version.lower() in {"unknown","unspecified","latest","*"}: add(Finding("COMP-002","WARNING","Version missing or non-specific","Version should be pinned or explicitly justified.",label,version or "(missing)","Provide a specific version or document why it cannot be pinned."))
        k=(name.casefold(),version.casefold()); seen_name_version[k]=seen_name_version.get(k,0)+1
        if seen_name_version[k]>1: add(Finding("COMP-003","WARNING","Duplicate name/version","Same name and version occurs more than once.",label,version,"Review whether the duplicate represents a separate artifact."))
        if purl:
            if not PURL_RE.match(purl): add(Finding("COMP-007","WARNING","Package URL appears malformed","Package URL does not match a basic purl shape.",label,purl,"Correct purl using the package-url specification."))
            pk=purl.casefold(); seen_purl[pk]=seen_purl.get(pk,0)+1
            if seen_purl[pk]>1: add(Finding("COMP-008","WARNING","Duplicate package URL","The same purl appears multiple times.",label,purl,"Deduplicate or explain multiple BOM references."))
        else: add(Finding("COMP-004","INFO","Package URL absent","A purl helps uniquely identify the component.",label,"","Add a valid purl when available."))
        license_text=_license_text(c,fmt)
        if not license_text or license_text.strip().lower() in {"noassertion","none","unknown"}: add(Finding("COMP-005","WARNING","License not declared","License field is missing, unknown, or NOASSERTION.",label,license_text or "(missing)","Populate license evidence or explicitly document unknown status."))
        elif license_text.upper() in {"NOASSERTION","NONE"}: add(Finding("COMP-009","INFO","License needs interpretation","A license expression is not asserted.",label,license_text,"Review the source/license files; this tool does not make legal conclusions."))
        if not c.get("supplier"): add(Finding("COMP-006","INFO","Supplier absent","Supplier metadata can support provenance review.",label,"","Record supplier/author if known."))
        component_hashes=_hashes(c)
        if not component_hashes: add(Finding("COMP-013","INFO","Artifact checksum absent","No checksum metadata is attached to this component record.",label,"","Consider recording a checksum for a concrete distributable artifact when available."))
        for h in component_hashes:
            if not isinstance(h,dict): add(Finding("COMP-010","WARNING","Malformed checksum","Checksum entry is not an object.",label,_safe_str(h))); continue
            alg=_safe_str(h.get("alg") or h.get("algorithm")).upper().replace("-","")
            value=_safe_str(h.get("content") or h.get("value"))
            expected={"MD5":32,"SHA1":40,"SHA256":64,"SHA384":96,"SHA512":128}.get(alg)
            if not alg or not value: add(Finding("COMP-010","WARNING","Incomplete checksum","Checksum algorithm or content is missing.",label,_safe_str(h)))
            elif expected and (len(value)!=expected or not re.fullmatch(r"[0-9a-fA-F]+",value)): add(Finding("COMP-011","WARNING","Checksum format invalid","Checksum length/hex encoding does not match known algorithm.",label,f"{alg}:{value[:20]}","Regenerate checksum from trusted artifact."))
            if alg in {"MD5","SHA1"}: add(Finding("COMP-012","WARNING","Legacy checksum algorithm","MD5/SHA-1 are not recommended for integrity protection.",label,alg,"Prefer SHA-256 or stronger for artifact integrity."))
        evidence=" ".join([name,version,_safe_str(c.get("description")),purl,_safe_str(c.get("cryptoProperties")),_safe_str(c.get("properties"))])
        if CRYPTO_TERMS.search(evidence): add(Finding("CRYPTO-001","INFO","Crypto-related component indicator","Metadata suggests cryptographic functionality; inspect algorithm and configuration.",label,evidence[:200],"Treat as inventory clue, not proof of algorithm use."))
        if WEAK_CRYPTO_TERMS.search(evidence): add(Finding("CRYPTO-002","WARNING","Weak crypto keyword indicator","Metadata contains a legacy algorithm keyword; this is heuristic only.",label,evidence[:200],"Verify source/configuration and determine whether the algorithm is actually used."))
    # Cross-document checks
    if fmt=="cyclonedx":
        for d in dependencies:
            if not isinstance(d,dict): add(Finding("BOM-008","ERROR","Malformed dependency entry","Dependency entry is not an object.")); continue
            ref=_safe_str(d.get("ref"))
            if ref and ref not in refs: add(Finding("BOM-009","WARNING","Dangling dependency reference","Dependency ref is not present in component inventory.",ref,ref,"Ensure referenced component exists in BOM."))
            for dep in d.get("dependsOn",[]) if isinstance(d.get("dependsOn",[]),list) else []:
                if dep not in refs: add(Finding("BOM-009","WARNING","Dangling dependency target","dependsOn target is not present in component inventory.",ref,_safe_str(dep),"Add target component or remove stale edge."))
    else:
        for rel in relationships:
            if not isinstance(rel,dict): add(Finding("BOM-008","ERROR","Malformed relationship","Relationship entry is not an object.")); continue
            for side in ("spdxElementId","relatedSpdxElement"):
                ident=_safe_str(rel.get(side))
                if ident and ident not in refs and ident!=doc.get("SPDXID"):
                    add(Finding("BOM-009","WARNING","Dangling SPDX relationship","Relationship references an ID absent from document/package IDs.",ident,ident,"Check SPDX identifiers and package inventory."))
    # Optional local advisory matching is deliberately exact and user-controlled.
    if advisories:
        entries=advisories.get("advisories",[]) if isinstance(advisories,dict) else []
        for adv in entries:
            if not isinstance(adv,dict): continue
            target_purl=_safe_str(adv.get("purl")); target_name=_safe_str(adv.get("name")); target_version=_safe_str(adv.get("version"))
            for c in comps:
                if not isinstance(c,dict): continue
                p=_purl(c,fmt); n=_safe_str(c.get("name")); v=_safe_str(c.get("version"))
                if (target_purl and p.casefold()==target_purl.casefold() or not target_purl and target_name.casefold()==n.casefold()) and target_version==v:
                    add(Finding("VULN-001","WARNING","Local advisory exact match","Component matches an advisory supplied in local advisory file. No online verification was performed.",n,_safe_str(adv.get("id"))+" | "+target_version,"Verify advisory applicability and source before treating as confirmed."))
    findings.sort(key=lambda f:(SEVERITY.get(f["severity"],3),f["rule_id"],f.get("component",""),f.get("evidence","")))
    return findings

def summarize(findings):
    return {"total":len(findings),**{s:sum(f["severity"]==s for f in findings) for s in SEVERITY}}

def scan_file(path, max_bytes=10_000_000, advisories=None):
    try:
        if path.stat().st_size>max_bytes: raise ValueError(f"Input exceeds size limit ({max_bytes} bytes)")
        doc=json.loads(path.read_text(encoding="utf-8")); fmt=detect_format(doc); findings=scan_document(doc,fmt,advisories)
        count=len(_normalize(doc,fmt))
        return {"tool":"IoTBOM Sentinel","version":VERSION,"file":str(path),"format":fmt,"component_count":count,"findings":findings,"summary":summarize(findings)}
    except (OSError,UnicodeError,json.JSONDecodeError,ValueError,TypeError) as e:
        f=Finding("INPUT-001","ERROR","Input could not be analyzed",str(e),evidence=str(path),recommendation="Check file format, size, encoding, and JSON structure.")
        return {"tool":"IoTBOM Sentinel","version":VERSION,"file":str(path),"format":"unknown","component_count":0,"findings":[f],"summary":summarize([f])}

def text_report(result):
    s=result["summary"]; lines=[f"IoTBOM Sentinel {VERSION} | {result['format']} | {result['file']}",f"Components: {result['component_count']} | Findings: {s['total']} (ERROR {s['ERROR']}, WARNING {s['WARNING']}, INFO {s['INFO']})"]
    for f in result["findings"]:
        lines.append(f"[{f['severity']}] {f['rule_id']} {f['title']}"+(f" — {f['component']}" if f['component'] else ""))
        lines.append("  "+f["message"])
        if f.get("evidence"): lines.append("  Evidence: "+f["evidence"])
        if f.get("recommendation"): lines.append("  Recommendation: "+f["recommendation"])
    return "\n".join(lines)

def sarif_report(result):
    rules={}
    run_results=[]
    for f in result["findings"]:
        rid=f["rule_id"]
        rules.setdefault(rid,{"id":rid,"name":f["title"],"shortDescription":{"text":f["title"]},"fullDescription":{"text":f["message"]},"help":{"text":f.get("recommendation") or f["message"]}})
        level={"ERROR":"error","WARNING":"warning","INFO":"note"}.get(f["severity"],"note")
        props={"severity":f["severity"],"component":f.get("component"),"evidence":f.get("evidence"),"recommendation":f.get("recommendation")}
        run_results.append({"ruleId":rid,"level":level,"message":{"text":f["message"]},"properties":props})
    return {"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"IoTBOM Sentinel","version":VERSION,"rules":list(rules.values())}},"results":run_results,"properties":{"inputFormat":result["format"],"componentCount":result["component_count"],"summary":result["summary"]}}]}

def main(argv=None):
    ap=argparse.ArgumentParser(description="Offline heuristic SBOM/CBOM evidence auditor (stdlib only)")
    ap.add_argument("bom",help="CycloneDX JSON or SPDX JSON input")
    ap.add_argument("--format",choices=["text","json","sarif"],default="text")
    ap.add_argument("--output",help="write report to path")
    ap.add_argument("--fail-on",choices=["none","info","warning","error"],default="error")
    ap.add_argument("--advisory-db",help="optional local JSON advisory file (exact name/purl+version matching only)")
    ap.add_argument("--max-bytes",type=int,default=10_000_000,help="maximum input size; default 10 MB")
    args=ap.parse_args(argv)
    adv=None
    if args.advisory_db:
        try: adv=json.loads(Path(args.advisory_db).read_text(encoding="utf-8"))
        except (OSError,json.JSONDecodeError) as e: print(f"Advisory DB error: {e}",file=sys.stderr); return 2
    result=scan_file(Path(args.bom),args.max_bytes,adv)
    output=json.dumps(result,indent=2,ensure_ascii=False) if args.format=="json" else (json.dumps(sarif_report(result),indent=2,ensure_ascii=False) if args.format=="sarif" else text_report(result))
    if args.output:
        try: Path(args.output).write_text(output+"\n",encoding="utf-8")
        except OSError as e: print(f"Error writing report: {e}",file=sys.stderr); return 2
    else: print(output)
    threshold={"none":99,"info":2,"warning":1,"error":0}[args.fail_on]
    maxsev=min((SEVERITY[f["severity"]] for f in result["findings"]),default=99)
    return 1 if threshold!=99 and maxsev<=threshold else (2 if result["format"]=="unknown" else 0)
if __name__=="__main__": sys.exit(main())
