# Thin wrapper. The real entry point is demo.py, which also runs where make is not installed.
PYTHON ?= python

.PHONY: demo test tools gate control readme-check

demo:
	$(PYTHON) demo.py

test:
	$(PYTHON) -m pytest -q

tools:
	$(PYTHON) scripts/install_scanners.py

gate:
	$(PYTHON) -m gate run

control:
	$(PYTHON) -m gate control

readme-check:
	$(PYTHON) scripts/readme_tables.py --check
