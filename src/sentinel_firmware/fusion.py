from __future__ import annotations
import hashlib, json, re
from pathlib import Path
from typing import Any

SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")

def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

def load_bom(path: str | Path) -> dict[str, Any]:
    obj = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(obj, dict):
        raise ValueError(f"BOM must be a JSON object: {path}")
    return obj

def components(doc: dict[str, Any]) -> list[dict[str, Any]]:
    value = doc.get('components', [])
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []

def identity(c: dict[str, Any]) -> str:
    for field in ('purl', 'cpe'):
        value = c.get(field)
        if isinstance(value, str) and value.strip():
            return field + ':' + value.strip().lower()
    name = str(c.get('name', '')).strip().lower()
    version = str(c.get('version', '')).strip().lower()
    return f'name:{name}@{version}' if name else ''

def compare_boms(declared: dict[str, Any], observed: dict[str, Any]) -> list[dict[str, Any]]:
    """Compare supplier declarations with a separately generated firmware BOM.

    A non-match is a discrepancy for review, never proof of absence.
    """
    obs: dict[str, list[dict[str, Any]]] = {}
    for c in components(observed):
        key = identity(c)
        if key:
            obs.setdefault(key, []).append(c)
    declared_ids: set[str] = set()
    findings: list[dict[str, Any]] = []
    for c in components(declared):
        key = identity(c)
        if not key:
            findings.append({'id':'FUSION-001','severity':'medium','status':'unmatchable',
                'component':c.get('name'), 'message':'Declared component has no PURL, CPE, or usable name.'})
            continue
        declared_ids.add(key)
        matches = obs.get(key, [])
        if not matches:
            findings.append({'id':'FUSION-002','severity':'high','status':'not_observed',
                'component':c.get('name'), 'identity':key,
                'message':'Supplier-declared component was not found in the firmware-generated BOM; this is not proof of absence.'})
            continue
        dv = str(c.get('version') or '').strip()
        ov = {str(x.get('version') or '').strip() for x in matches}
        if dv and any(ov) and dv not in ov:
            findings.append({'id':'FUSION-003','severity':'high','status':'version_mismatch',
                'component':c.get('name'),'declared':dv,'observed':sorted(ov),
                'message':'Declared and firmware-observed versions differ.'})
        dh = {str(x.get('content','')).lower() for x in c.get('hashes', []) if isinstance(x,dict) and str(x.get('alg','')).upper()=='SHA-256'}
        oh = {str(h.get('content','')).lower() for x in matches for h in x.get('hashes',[]) if isinstance(h,dict) and str(h.get('alg','')).upper()=='SHA-256'}
        if dh and oh and dh.isdisjoint(oh):
            findings.append({'id':'FUSION-004','severity':'critical','status':'hash_mismatch',
                'component':c.get('name'),'message':'Declared and observed SHA-256 digests do not match.'})
    for key, matches in obs.items():
        if key not in declared_ids:
            c = matches[0]
            findings.append({'id':'FUSION-005','severity':'medium','status':'undeclared_observed',
                'component':c.get('name'),'identity':key,
                'message':'Firmware-observed component is absent from supplier declaration.'})
    return findings

def make_report(declared_path: str | None, observed_path: str, sentinel_reports: dict[str, Any],
                firmware_path: str | None = None, bomlens_run: dict[str, Any] | None = None) -> dict[str, Any]:
    observed = load_bom(observed_path)
    declared = load_bom(declared_path) if declared_path else None
    cross = compare_boms(declared, observed) if declared else []
    all_findings = list(cross)
    for label, rep in sentinel_reports.items():
        if isinstance(rep, dict):
            for f in rep.get('findings', []):
                if isinstance(f, dict):
                    all_findings.append({'source':label, **f})
    weights = {'critical':25,'high':12,'medium':5,'low':1,'info':0,'ERROR':12,'WARNING':5,'INFO':0}
    penalty = sum(weights.get(str(f.get('severity','info')), 0) for f in all_findings)
    score = max(0, 100-min(100, penalty))
    return {
      'tool':'IoTBOM Sentinel + TRIDENT Fusion + BomLens adapter', 'version':'0.4.0',
      'inputs':{
        'firmware':({'path':str(Path(firmware_path).resolve()),'sha256':sha256_file(firmware_path)} if firmware_path else None),
        'declared_bom':({'path':str(Path(declared_path).resolve()),'sha256':sha256_file(declared_path)} if declared_path else None),
        'firmware_observed_bom':{'path':str(Path(observed_path).resolve()),'sha256':sha256_file(observed_path)}},
      'bom_summary':{'declared_components':len(components(declared)) if declared else None,
                     'observed_components':len(components(observed))},
      'cross_bom_findings':cross, 'sentinel_reports':sentinel_reports,
      'summary':{'total_findings':len(all_findings),'cross_bom_findings':len(cross),
                 'risk_priority_score':score,
                 'score_note':'Deterministic triage score only; not a probability, certification, or exploitability rating.'},
      'bomlens':bomlens_run or {},
      'limitations':[
        'BomLens firmware unpacking and binary identification are delegated to the separately installed BomLens firmware container.',
        'Firmware scan non-observation is not proof that a component is absent; encrypted, unsupported, statically linked, or dynamically loaded content may be missed.',
        'Identity reconciliation prefers PURL, then CPE, then name/version and may require human review.',
        'Sentinel selected-field checks are not full CycloneDX/SPDX schema validation.',
        'A matching checksum confirms equality to the declared digest, not trustworthiness of the declaration.'
      ]}
