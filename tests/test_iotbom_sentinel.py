import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from iotbom_sentinel import scan_document, scan_file, summarize, main

class SentinelTests(unittest.TestCase):
 def test_clean_fixture_has_no_findings(self):
  fixture=Path(__file__).resolve().parents[1]/"fixtures/sample-clean-cyclonedx.json"
  self.assertEqual([],scan_file(fixture)["findings"])
 def test_risky_fixture_exercises_multiple_rules(self):
  fixture=Path(__file__).resolve().parents[1]/"fixtures/sample-risky-cyclonedx.json"
  ids={f['rule_id'] for f in scan_file(fixture)["findings"]}
  for rule in ("BOM-010","BOM-009","COMP-002","COMP-007","CRYPTO-002"): self.assertIn(rule,ids)
 def test_cyclonedx_good_component(self):
  d={"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:test","metadata":{"timestamp":"2026-01-01T00:00:00Z"},"components":[{"name":"demo","version":"1.0","purl":"pkg:pypi/demo@1.0","licenses":[{"license":{"id":"MIT"}}],"supplier":"Example","bom-ref":"demo"}]}
  ids=[f['rule_id'] for f in scan_document(d)]
  self.assertNotIn("COMP-002",ids); self.assertNotIn("COMP-005",ids); self.assertNotIn("COMP-007",ids)
 def test_missing_metadata_flags(self):
  ids=[f['rule_id'] for f in scan_document({"bomFormat":"CycloneDX","components":[{"name":"x"}]})]
  for rule in ("BOM-002","BOM-003","BOM-007","COMP-002","COMP-004","COMP-005","COMP-006"): self.assertIn(rule,ids)
 def test_duplicate_name_version(self):
  self.assertIn("COMP-003",[f['rule_id'] for f in scan_document({"bomFormat":"CycloneDX","components":[{"name":"lib","version":"1"},{"name":"lib","version":"1"}]})])
 def test_duplicate_purl(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"a","version":"1","purl":"pkg:pypi/a@1"},{"name":"b","version":"1","purl":"pkg:pypi/a@1"}]}
  self.assertIn("COMP-008",[f['rule_id'] for f in scan_document(d)])
 def test_invalid_purl(self):
  self.assertIn("COMP-007",[f['rule_id'] for f in scan_document({"bomFormat":"CycloneDX","components":[{"name":"x","version":"1","purl":"not-a-purl"}]})])
 def test_bad_checksum(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"x","version":"1","hashes":[{"alg":"SHA-256","content":"1234"}]}]}
  self.assertIn("COMP-011",[f['rule_id'] for f in scan_document(d)])
 def test_missing_checksum_info(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"x","version":"1"}]}
  self.assertIn("COMP-013",[f['rule_id'] for f in scan_document(d)])
 def test_crypto_properties_keyword(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"crypto-unit","version":"1","cryptoProperties":{"algorithmProperties":{"algorithmName":"MD5"}}}]}
  ids=[f['rule_id'] for f in scan_document(d)]
  self.assertIn("CRYPTO-001",ids); self.assertIn("CRYPTO-002",ids)
 def test_legacy_hash(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"x","version":"1","hashes":[{"alg":"MD5","content":"a"*32}]}]}
  self.assertIn("COMP-012",[f['rule_id'] for f in scan_document(d)])
 def test_crypto_heuristics(self):
  ids=[f['rule_id'] for f in scan_document({"bomFormat":"CycloneDX","components":[{"name":"mbedTLS-md5","version":"2"}]})]
  self.assertIn("CRYPTO-001",ids); self.assertIn("CRYPTO-002",ids)
 def test_empty_inventory(self): self.assertIn("BOM-005",[f['rule_id'] for f in scan_document({"bomFormat":"CycloneDX","components":[]})])
 def test_malformed_component(self): self.assertIn("BOM-006",[f['rule_id'] for f in scan_document({"bomFormat":"CycloneDX","components":["oops"]})])
 def test_duplicate_bom_ref(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"a","version":"1","bom-ref":"same"},{"name":"b","version":"2","bom-ref":"same"}]}
  self.assertIn("BOM-010",[f['rule_id'] for f in scan_document(d)])
 def test_dangling_cdx_dependency(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"a","version":"1","bom-ref":"a"}],"dependencies":[{"ref":"a","dependsOn":["missing"]}]}
  self.assertIn("BOM-009",[f['rule_id'] for f in scan_document(d)])
 def test_spdx_purl_normalization(self):
  d={"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-a","name":"a","versionInfo":"1","licenseConcluded":"MIT","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/a@1"}]}],"relationships":[]}
  ids=[f['rule_id'] for f in scan_document(d)]
  self.assertNotIn("COMP-004",ids); self.assertNotIn("COMP-005",ids)
 def test_dangling_spdx_relationship(self):
  d={"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-a","name":"a"}],"relationships":[{"spdxElementId":"SPDXRef-a","relatedSpdxElement":"SPDXRef-missing","relationshipType":"DEPENDS_ON"}]}
  self.assertIn("BOM-009",[f['rule_id'] for f in scan_document(d)])
 def test_local_advisory_exact_match(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"demo","version":"1.0","purl":"pkg:pypi/demo@1.0"}]}
  adv={"advisories":[{"id":"TEST-1","purl":"pkg:pypi/demo@1.0","version":"1.0"}]}
  findings=scan_document(d,advisories=adv)
  self.assertIn("VULN-001",[f['rule_id'] for f in findings])
 def test_local_advisory_not_match_other_version(self):
  d={"bomFormat":"CycloneDX","components":[{"name":"demo","version":"2.0","purl":"pkg:pypi/demo@2.0"}]}
  adv={"advisories":[{"id":"TEST-1","purl":"pkg:pypi/demo@1.0","version":"1.0"}]}
  self.assertNotIn("VULN-001",[f['rule_id'] for f in scan_document(d,advisories=adv)])
 def test_malformed_json_file(self):
  with tempfile.NamedTemporaryFile(mode="w",suffix=".json",delete=False) as f: f.write("{bad")
  p=Path(f.name)
  try: self.assertEqual("INPUT-001",scan_file(p)["findings"][0]["rule_id"])
  finally: p.unlink(missing_ok=True)
 def test_size_limit(self):
  with tempfile.NamedTemporaryFile(mode="w",suffix=".json",delete=False) as f: f.write('{"bomFormat":"CycloneDX"}')
  p=Path(f.name)
  try: self.assertIn("INPUT-001",[x['rule_id'] for x in scan_file(p,max_bytes=2)['findings']])
  finally: p.unlink(missing_ok=True)
 def test_summary_counts(self): self.assertEqual({"total":2,"ERROR":1,"WARNING":1,"INFO":0},summarize([{"severity":"ERROR"},{"severity":"WARNING"}]))
if __name__=="__main__": unittest.main()
