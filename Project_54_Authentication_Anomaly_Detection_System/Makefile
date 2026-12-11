.PHONY: install test lint format demo clean

VENV ?= .venv
PYTHON ?= $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python3)
AUTHGUARD ?= $(if $(wildcard $(VENV)/bin/authguard),$(VENV)/bin/authguard,authguard)

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest --cov=authguard --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check src tests

format:
	$(PYTHON) -m ruff format src tests
	$(PYTHON) -m ruff check --fix src tests

demo:
	rm -f authguard.db
	$(PYTHON) scripts/make_datasets.py
	$(AUTHGUARD) ingest data/samples/baseline.jsonl
	$(AUTHGUARD) baseline
	$(AUTHGUARD) ingest data/samples/attack.jsonl data/samples/benign.jsonl
	$(AUTHGUARD) detect

clean:
	rm -rf authguard.db data/alerts/*.md data/alerts/*.json data/alerts/*.html \
		.pytest_cache .coverage htmlcov .ruff_cache
