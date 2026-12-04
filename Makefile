.PHONY: verify compile validate test manifest rfc3161 tpm-probe

PYTHON ?= python3

verify: compile validate manifest rfc3161 test tpm-probe

compile:
	$(PYTHON) -m compileall -q .

validate:
	$(PYTHON) aims_iso_validator.py --strict

manifest:
	$(PYTHON) seal_aims_manifest.py --verify

rfc3161:
	$(PYTHON) rfc3161_anchor.py verify

test:
	$(PYTHON) -m unittest discover -s . -p "test_*.py" -v

tpm-probe:
	$(PYTHON) tpm_silicon_anchor.py probe
