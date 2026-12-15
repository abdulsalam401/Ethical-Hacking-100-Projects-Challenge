.PHONY: install test lint format demo clean

VENV ?= .venv
PYTHON ?= $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python3)
EXFILGUARD ?= $(if $(wildcard $(VENV)/bin/exfilguard),$(VENV)/bin/exfilguard,exfilguard)

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest --cov=exfilguard --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check src tests

format:
	$(PYTHON) -m ruff format src tests
	$(PYTHON) -m ruff check --fix src tests

demo:
	rm -f exfilguard.db data/alerts/*.md data/alerts/*.json data/alerts/*.html
	$(PYTHON) scripts/make_datasets.py
	$(EXFILGUARD) ingest data/samples/baseline.jsonl
	$(EXFILGUARD) baseline
	$(EXFILGUARD) ingest data/samples/attack.jsonl data/samples/benign.jsonl
	$(EXFILGUARD) analyze

clean:
	rm -rf exfilguard.db data/alerts/*.md data/alerts/*.json data/alerts/*.html \
		.pytest_cache .coverage htmlcov .ruff_cache
