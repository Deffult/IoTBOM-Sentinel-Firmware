import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

class RunnerSmokeTest(unittest.TestCase):
 def test_full_pipeline_with_mock_bomlens_cli(self):
  with tempfile.TemporaryDirectory() as td:
   t=Path(td); firmware=t/'router.bin'; firmware.write_bytes(b'firmware-test-payload')
   declared=t/'supplier.json'; declared.write_text(json.dumps({'bomFormat':'CycloneDX','specVersion':'1.6','version':1,'metadata':{'component':{'type':'device','name':'router'}},'components':[{'type':'library','name':'libalpha','version':'1.0','purl':'pkg:generic/libalpha@1.0'}]}))
   script=t/'scan-sbom.sh'
   script.write_text('''#!/usr/bin/env bash\nset -e\nproject= version= target=\nwhile [[ $# -gt 0 ]]; do\n case "$1" in\n --project) project="$2"; shift 2;;\n --version) version="$2"; shift 2;;\n --target) target="$2"; shift 2;;\n *) shift;;\n esac\ndone\nmkdir -p "${project}_${version}"\ncat > "${project}_${version}/${project}_${version}_bom.json" <<'JSON'\n{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"device","name":"router"}},"components":[{"type":"library","name":"libalpha","version":"1.1","purl":"pkg:generic/libalpha@1.0"},{"type":"library","name":"libbeta","version":"2.0","purl":"pkg:generic/libbeta@2.0"}]}\nJSON\n''')
   script.chmod(0o755)
   out=t/'out'
   cmd=[sys.executable,'-m','sentinel_firmware.runner','--firmware',str(firmware),'--bomlens-script',str(script),'--declared-bom',str(declared),'--project','Router','--version','1.0','--output',str(out)]
   env=os.environ.copy(); env['PYTHONPATH']=str(ROOT/'src')
   p=subprocess.run(cmd,cwd=ROOT,env=env,text=True,capture_output=True)
   self.assertEqual(p.returncode,0,p.stderr+'\n'+p.stdout)
   report=json.loads((out/'sentinel-firmware-report.json').read_text())
   ids={x['id'] for x in report['cross_bom_findings']}
   self.assertIn('FUSION-003',ids)
   self.assertIn('FUSION-005',ids)
   self.assertTrue((out/'sentinel-firmware-report.md').exists())

if __name__=='__main__': unittest.main()
