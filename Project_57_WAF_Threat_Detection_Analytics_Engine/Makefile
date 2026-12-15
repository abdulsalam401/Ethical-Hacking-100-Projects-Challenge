.PHONY: install test lint format demo clean

VENV ?= .venv
PYTHON ?= $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python3)
WAFSENTINEL ?= $(if $(wildcard $(VENV)/bin/wafsentinel),$(VENV)/bin/wafsentinel,wafsentinel)

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest --cov=wafsentinel --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check src tests

format:
	$(PYTHON) -m ruff format src tests
	$(PYTHON) -m ruff check --fix src tests

demo:
	rm -f wafsentinel.db data/alerts/*.md data/alerts/*.json data/alerts/*.html
	$(PYTHON) scripts/make_datasets.py
	$(WAFSENTINEL) ingest data/samples/baseline.jsonl
	$(WAFSENTINEL) baseline
	$(WAFSENTINEL) ingest data/samples/attack.jsonl data/samples/benign.jsonl
	$(WAFSENTINEL) analyze

clean:
	rm -rf wafsentinel.db data/alerts/*.md data/alerts/*.json data/alerts/*.html \
		.pytest_cache .coverage htmlcov .ruff_cache
