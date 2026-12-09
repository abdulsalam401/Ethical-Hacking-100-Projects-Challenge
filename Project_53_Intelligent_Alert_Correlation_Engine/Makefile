.PHONY: install test lint format ingest-all correlate duplicates evidence demo clean

VENV ?= .venv
PYTHON ?= $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python)
CORRENGINE ?= $(if $(wildcard $(VENV)/bin/correngine),$(VENV)/bin/correngine,correngine)

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest --cov=correngine --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check src tests

format:
	$(PYTHON) -m ruff format src tests
	$(PYTHON) -m ruff check --fix src tests

ingest-all:
	@mkdir -p data/normalized
	@for f in data/samples/*.jsonl; do \
		echo "== $$f"; \
		$(CORRENGINE) ingest "$$f" --out "data/normalized/$$(basename $$f)" || test $$? -eq 2; \
	done

correlate:
	@mkdir -p data/reports
	$(CORRENGINE) correlate \
		data/samples/01_failed_then_success.jsonl \
		data/samples/02_repeated_hostile_ip.jsonl \
		data/samples/03_malware_then_beacon.jsonl \
		data/samples/04_privilege_chain.jsonl \
		data/samples/05_persistent_activity.jsonl \
		data/samples/06_benign_noise.jsonl \
		data/samples/08_siem_export.jsonl \
		--json-out data/reports/incidents.json \
		--html-out data/reports/incident_dashboard.html

duplicates:
	@mkdir -p data/reports
	$(CORRENGINE) correlate data/samples/09_duplicate_alerts.jsonl \
		--json-out data/reports/duplicates.json \
		--html-out data/reports/duplicate_dashboard.html

evidence: correlate duplicates

demo:
	$(CORRENGINE) ingest data/samples/01_failed_then_success.jsonl
	$(CORRENGINE) ingest data/samples/07_malformed.jsonl; echo "exit=$$?"
	$(CORRENGINE) ingest data/samples/02_repeated_hostile_ip.jsonl \
		data/samples/03_malware_then_beacon.jsonl --out data/normalized/combined.jsonl

clean:
	rm -rf data/normalized data/quarantine/*.jsonl data/reports/*.json \
		data/reports/*.html .pytest_cache .coverage htmlcov .ruff_cache
