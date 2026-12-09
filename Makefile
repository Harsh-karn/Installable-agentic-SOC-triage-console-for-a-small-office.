.PHONY: dev test lint migrate sample run eval release clean

PYTHON ?= .venv/Scripts/python.exe
ifeq (,$(wildcard $(PYTHON)))
PYTHON := python
endif

migrate:
	$(PYTHON) -m alembic upgrade head

dev:
	$(PYTHON) -m uvicorn triage.web.app:create_app --factory --host 127.0.0.1 --port 8000 --reload

run: migrate
	$(PYTHON) -m triage.cli ingest --path sample
	$(PYTHON) -m uvicorn triage.web.app:create_app --factory --host 127.0.0.1 --port 8000

sample:
	$(PYTHON) tools/gen_sample.py --out sample

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check src tests tools

eval:
	$(PYTHON) eval/run_eval.py

release:
	$(PYTHON) tools/build_release.py

clean:
	rm -rf .pytest_cache .ruff_cache dist build *.zip *.sha256
