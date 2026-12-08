.PHONY: test eval demo demo-tampered cbom sarif lint-rules paper clean
PY ?= python3

test:            ## unit + robustness tests
	$(PY) -m unittest discover -s tests -v

eval:            ## synthetic mutation / metamorphic / scalability evaluation
	$(PY) benchmark/run_evaluation.py

demo:            ## verified artifacts: expect 0 findings
	$(PY) src/iotbom_sentinel.py fixtures/sample-clean-cyclonedx.json --verify-dir fixtures/artifacts --profile ntia

demo-tampered:   ## tampered artifacts: expect VER-001/002/003 (exit code 1)
	-$(PY) src/iotbom_sentinel.py fixtures/sample-clean-cyclonedx.json --verify-dir fixtures/artifacts-tampered

cbom:            ## CBOM + AI-BOM + VEX findings
	-$(PY) src/iotbom_sentinel.py fixtures/sample-cbom-aibom-cyclonedx.json --as-of 2026-12-01

sarif:
	-$(PY) src/iotbom_sentinel.py fixtures/sample-cbom-aibom-cyclonedx.json --format sarif --output demo.sarif

lint-rules:
	$(PY) src/iotbom_sentinel.py --list-rules

paper:           ## rebuild ACM-style PDF from template + latest evaluation numbers
	$(PY) paper/build_paper.py

fixtures:
	$(PY) tools/make_fixtures.py
