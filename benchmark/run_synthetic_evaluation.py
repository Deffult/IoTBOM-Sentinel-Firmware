#!/usr/bin/env python3
"""Reproducible controlled-rule smoke evaluation; NOT a real-world benchmark."""
import json, sys, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from iotbom_sentinel import scan_document, VERSION

# Each case has a labeled target finding. Positive and negative cases are synthetic,
# constructed to check rule behavior; they are not representative of production BOMs.
CASES=[
 ("missing-version-positive","COMP-002",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":""}]} ,True),
 ("pinned-version-negative","COMP-002",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1.2.3"}]} ,False),
 ("missing-license-positive","COMP-005",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1.2.3","licenses":[]}]} ,True),
 ("declared-license-negative","COMP-005",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1.2.3","licenses":[{"license":{"id":"MIT"}}]}]} ,False),
 ("malformed-purl-positive","COMP-007",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1.2.3","purl":"invalid"}]} ,True),
 ("valid-purl-negative","COMP-007",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1.2.3","purl":"pkg:pypi/toy@1.2.3"}]} ,False),
 ("bad-sha256-positive","COMP-011",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1.2.3","hashes":[{"alg":"SHA-256","content":"bad"}]}]} ,True),
 ("good-sha256-negative","COMP-011",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1.2.3","hashes":[{"alg":"SHA-256","content":"a"*64}]}]} ,False),
 ("weak-crypto-keyword-positive","CRYPTO-002",{"bomFormat":"CycloneDX","components":[{"name":"toy-md5","version":"1"}]} ,True),
 ("ordinary-name-negative","CRYPTO-002",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1"}]} ,False),
 ("dangling-dependency-positive","BOM-009",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1","bom-ref":"toy"}],"dependencies":[{"ref":"toy","dependsOn":["absent"]}]} ,True),
 ("valid-dependency-negative","BOM-009",{"bomFormat":"CycloneDX","components":[{"name":"toy","version":"1","bom-ref":"toy"},{"name":"dep","version":"1","bom-ref":"dep"}],"dependencies":[{"ref":"toy","dependsOn":["dep"]}]} ,False),
 ("duplicate-ref-positive","BOM-010",{"bomFormat":"CycloneDX","components":[{"name":"one","version":"1","bom-ref":"same"},{"name":"two","version":"1","bom-ref":"same"}]} ,True),
 ("unique-ref-negative","BOM-010",{"bomFormat":"CycloneDX","components":[{"name":"one","version":"1","bom-ref":"one"},{"name":"two","version":"1","bom-ref":"two"}]} ,False),
]

def main():
 results=[]; rule_stats={}
 for case_id,rule,doc,positive in CASES:
  start=time.perf_counter(); ids={f['rule_id'] for f in scan_document(doc)}; elapsed=(time.perf_counter()-start)*1000
  detected=rule in ids
  tp=int(positive and detected); fp=int(not positive and detected); fn=int(positive and not detected); tn=int(not positive and not detected)
  s=rule_stats.setdefault(rule,{"TP":0,"FP":0,"FN":0,"TN":0})
  for k,v in (('TP',tp),('FP',fp),('FN',fn),('TN',tn)): s[k]+=v
  results.append({"case":case_id,"rule":rule,"label_positive":positive,"detected":detected,"outcome":"PASS" if positive==detected else "FAIL","elapsed_ms":round(elapsed,4)})
 for rule,s in rule_stats.items():
  precision=s['TP']/(s['TP']+s['FP']) if s['TP']+s['FP'] else None
  recall=s['TP']/(s['TP']+s['FN']) if s['TP']+s['FN'] else None
  f1=2*precision*recall/(precision+recall) if precision is not None and recall is not None and precision+recall else None
  s.update({"precision":precision,"recall":recall,"f1":f1})
 output={"tool_version":VERSION,"evaluation_type":"synthetic rule-level test cases; not a real-world benchmark","case_count":len(results),"pass_count":sum(r['outcome']=='PASS' for r in results),"fail_count":sum(r['outcome']=='FAIL' for r in results),"cases":results,"rule_metrics":rule_stats}
 dest=Path(__file__).with_name("synthetic-results.json"); dest.write_text(json.dumps(output,indent=2)+"\n",encoding="utf-8")
 print(json.dumps(output,indent=2)); return 1 if output['fail_count'] else 0
if __name__=="__main__": sys.exit(main())
