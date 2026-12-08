from __future__ import annotations
import argparse, glob, json, os, subprocess, sys
from pathlib import Path
from .fusion import load_bom, make_report

ROOT = Path(__file__).resolve().parents[2]

def run(cmd: list[str], cwd: Path) -> dict:
    try:
        p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=7200)
        return {'argv':cmd,'returncode':p.returncode,'stdout':p.stdout[-12000:],'stderr':p.stderr[-12000:]}
    except FileNotFoundError as e:
        return {'argv':cmd,'returncode':127,'stdout':'','stderr':str(e)}
    except subprocess.TimeoutExpired:
        return {'argv':cmd,'returncode':124,'stdout':'','stderr':'Command timed out after 7200 seconds'}

def find_bom(work: Path, project: str, version: str) -> Path:
    patterns = [f'{project}_{version}/**/*_bom.json', f'{project}_{version}/**/bom.json', '**/*_bom.json']
    found=[]
    for pattern in patterns:
        found.extend(Path(x) for x in glob.glob(str(work / pattern), recursive=True))
    found = [p for p in found if p.is_file() and p.name not in {'trident-fusion-report.json'}]
    if not found:
        raise FileNotFoundError(f'BomLens completed but no CycloneDX BOM found below {work}')
    return max(found, key=lambda p:p.stat().st_mtime)

def sentinel_report(bom: Path, out: Path, profile: str) -> dict:
    dest = out / f'sentinel-{bom.stem}.json'
    cmd=[sys.executable,'-m','iotbom_sentinel',str(bom),'--format','json','--output',str(dest),'--profile',profile,'--fail-on','none']
    result=run(cmd, out)
    if result['returncode'] not in (0,1):
        raise RuntimeError(f'Sentinel failed for {bom}: {result["stderr"]}')
    if not dest.exists():
        raise RuntimeError(f'Sentinel report was not created: {dest}')
    return json.loads(dest.read_text(encoding='utf-8'))

def main(argv=None) -> int:
    ap=argparse.ArgumentParser(prog='sentinel-firmware',description='Firmware SBOM audit: BomLens discovery + Sentinel verification + TRIDENT reconciliation')
    ap.add_argument('--firmware', required=True, help='Firmware image (.bin/.img/.trx/.ubi/.squashfs/...)')
    ap.add_argument('--bomlens-script', help='Path to BomLens scripts/scan-sbom.sh')
    ap.add_argument('--observed-bom', help='Use a previously generated BomLens CycloneDX BOM (skip BomLens execution)')
    ap.add_argument('--declared-bom', help='Supplier-declared CycloneDX BOM for cross-BOM reconciliation')
    ap.add_argument('--project', default='IoTDevice'); ap.add_argument('--version', default='1.0.0')
    ap.add_argument('--output', default='sentinel-firmware-results'); ap.add_argument('--profile',choices=['default','ntia'],default='ntia')
    a=ap.parse_args()
    fw=Path(a.firmware).resolve()
    if not fw.is_file(): ap.error(f'Firmware file not found: {fw}')
    out=Path(a.output).resolve(); out.mkdir(parents=True,exist_ok=True)
    bomlens_run={}
    try:
        if a.observed_bom:
            observed=Path(a.observed_bom).resolve()
            if not observed.is_file(): raise FileNotFoundError(observed)
            bomlens_run={'mode':'existing BomLens BOM','status':'not-run'}
        else:
            if not a.bomlens_script: ap.error('provide --bomlens-script or --observed-bom')
            script=Path(a.bomlens_script).resolve()
            if not script.is_file(): raise FileNotFoundError(f'BomLens script not found: {script}')
            work=out/'bomlens-work'; work.mkdir(exist_ok=True)
            cmd=['bash',str(script),'--project',a.project,'--version',a.version,'--target',str(fw),'--firmware','--generate-only','--all']
            bomlens_run=run(cmd,work)
            if bomlens_run['returncode'] != 0:
                raise RuntimeError('BomLens firmware scan failed. Check Docker, firmware image pull, and BomLens logs. '+bomlens_run['stderr'][-2000:])
            observed=find_bom(work,a.project,a.version)
            bomlens_run['status']='completed'; bomlens_run['bom_path']=str(observed)
        load_bom(observed)
        reports={'firmware_observed':sentinel_report(observed,out,a.profile)}
        if a.declared_bom:
            declared=Path(a.declared_bom).resolve(); load_bom(declared)
            reports['supplier_declared']=sentinel_report(declared,out,a.profile)
        else: declared=None
        report=make_report(str(declared) if declared else None,str(observed),reports,str(fw),bomlens_run)
        report_path=out/'sentinel-firmware-report.json'
        report_path.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
        md=['# IoTBOM Sentinel Firmware Assessment','',f'- Firmware: `{fw.name}`',f'- SHA-256: `{report["inputs"]["firmware"]["sha256"]}`',f'- Observed components: {report["bom_summary"]["observed_components"]}',f'- Cross-BOM findings: {report["summary"]["cross_bom_findings"]}',f'- Priority score: {report["summary"]["risk_priority_score"]}/100','', '## Cross-BOM findings']
        if report['cross_bom_findings']:
            for f in report['cross_bom_findings']: md.append(f"- **{f['severity'].upper()} {f['id']}** — {f['message']}")
        else: md.append('- No cross-BOM discrepancies were generated (supplier BOM may not have been provided).')
        md += ['', '## Limitations']+[f'- {x}' for x in report['limitations']]
        (out/'sentinel-firmware-report.md').write_text('\n'.join(md)+'\n',encoding='utf-8')
        print(json.dumps({'report':str(report_path),'markdown':str(out/'sentinel-firmware-report.md'),'summary':report['summary'],'bom_summary':report['bom_summary']},indent=2))
        return 0
    except Exception as e:
        print(f'sentinel-firmware: {e}',file=sys.stderr); return 2

if __name__=='__main__': raise SystemExit(main())
