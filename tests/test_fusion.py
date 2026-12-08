import json, tempfile, unittest
from pathlib import Path
from sentinel_firmware.fusion import compare_boms, make_report

class FusionTests(unittest.TestCase):
 def test_declared_observed_matching(self):
  d={'components':[{'name':'openssl','version':'3.0','purl':'pkg:generic/openssl@3.0'}]}
  o={'components':[{'name':'openssl','version':'3.0','purl':'pkg:generic/openssl@3.0'}]}
  self.assertEqual(compare_boms(d,o),[])
 def test_missing_component_is_discrepancy(self):
  d={'components':[{'name':'busybox','version':'1.0','purl':'pkg:generic/busybox@1.0'}]}
  o={'components':[]}
  r=compare_boms(d,o)
  self.assertEqual(r[0]['id'],'FUSION-002')
  self.assertIn('not proof of absence',r[0]['message'])
 def test_version_mismatch(self):
  d={'components':[{'name':'openssl','version':'3.0','purl':'pkg:generic/openssl'}]}
  o={'components':[{'name':'openssl','version':'3.1','purl':'pkg:generic/openssl'}]}
  self.assertIn('FUSION-003',[x['id'] for x in compare_boms(d,o)])
 def test_hash_mismatch(self):
  d={'components':[{'name':'x','purl':'pkg:generic/x','hashes':[{'alg':'SHA-256','content':'a'*64}]}]}
  o={'components':[{'name':'x','purl':'pkg:generic/x','hashes':[{'alg':'SHA-256','content':'b'*64}]}]}
  self.assertIn('FUSION-004',[x['id'] for x in compare_boms(d,o)])
 def test_observed_undeclared(self):
  self.assertIn('FUSION-005',[x['id'] for x in compare_boms({'components':[]},{'components':[{'name':'z','version':'1','purl':'pkg:generic/z'}]})])

if __name__=='__main__': unittest.main()
