.PHONY: test scan-demo scan-risky sarif synthetic

test:
	python3 -m unittest discover -s tests -v

scan-demo:
	python3 src/iotbom_sentinel.py fixtures/sample-clean-cyclonedx.json

scan-risky:
	python3 src/iotbom_sentinel.py fixtures/sample-risky-cyclonedx.json

sarif:
	python3 src/iotbom_sentinel.py fixtures/sample-cyclonedx.json --format sarif --output demo.sarif

synthetic:
	python3 benchmark/run_synthetic_evaluation.py
