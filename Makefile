.PHONY: test lint build smoke

test:
	PYTHONPATH=src python3 -m unittest discover -s tests

lint:
	python3 -m py_compile src/agent_review_finding_check/*.py tests/*.py

build:
	python3 -m compileall -q src tests

smoke:
	PYTHONPATH=src python3 -m agent_review_finding_check examples/review-findings.md --diff examples/sample.diff --proof-packet examples/proof-packet.json --min-score 90 --fail-on medium
