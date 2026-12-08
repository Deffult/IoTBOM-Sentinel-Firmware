#!/usr/bin/env bash
# Re-run all checks and write docs/validation-results.txt
cd "$(dirname "$0")/.."
{
echo "IoTBOM Sentinel $(cat VERSION) validation log"; echo "Date: $(date -u +%F)  Python: $(python3 --version)"; echo
echo "== unit tests"; python3 -m unittest discover -s tests 2>&1 | tail -4
echo; echo "== evaluation (synthetic)"; python3 benchmark/run_evaluation.py > /dev/null; echo "exit=$?"
python3 - <<'PY'
import json; d=json.load(open("benchmark/evaluation-results.json")); m=d["mutation"]
print("mutants", m["total_mutants"], "detected", m["detected"], "collateral", sum(v["collateral_mutants"] for v in m["operators"].values()))
print("metamorphic", {k:(v["invariant"],v["cases"]) for k,v in d["metamorphic"].items()}); print("scalability", d["scalability"])
PY
echo; echo "== demos"
python3 src/iotbom_sentinel.py fixtures/sample-clean-cyclonedx.json --verify-dir fixtures/artifacts --profile ntia | sed -n 1,4p; echo "exit=${PIPESTATUS[0]} (expected 0)"
python3 src/iotbom_sentinel.py fixtures/sample-clean-cyclonedx.json --verify-dir fixtures/artifacts-tampered | sed -n 1,4p; echo "exit=${PIPESTATUS[0]} (expected 1)"
echo; echo "Note: author-constructed synthetic evaluation; not real-world accuracy. No baseline comparison or real corpus yet."
} > docs/validation-results.txt 2>&1
cat docs/validation-results.txt
