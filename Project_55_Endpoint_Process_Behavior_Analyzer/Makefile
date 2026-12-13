.PHONY: install test lint format demo clean

VENV ?= .venv
PYTHON ?= $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python3)
PROCGUARD ?= $(if $(wildcard $(VENV)/bin/procguard),$(VENV)/bin/procguard,procguard)

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest --cov=procguard --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check src tests

format:
	$(PYTHON) -m ruff format src tests
	$(PYTHON) -m ruff check --fix src tests

demo:
	rm -f procguard.db data/alerts/*.md data/alerts/*.json data/alerts/*.html
	$(PYTHON) scripts/make_datasets.py
	$(PROCGUARD) ingest data/samples/baseline.jsonl
	$(PROCGUARD) baseline
	$(PROCGUARD) ingest data/samples/attack.jsonl data/samples/benign.jsonl
	$(PROCGUARD) analyze

clean:
	rm -rf procguard.db data/alerts/*.md data/alerts/*.json data/alerts/*.html \
		.pytest_cache .coverage htmlcov .ruff_cache
