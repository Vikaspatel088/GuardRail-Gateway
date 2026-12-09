.PHONY: dev test lint typecheck build up down migrate clean benchmark help

PYTHON ?= python
UVICORN ?= uvicorn

help:
	@echo "GuardRail Gateway Make Commands:"
	@echo "  make dev        - Run gateway locally with live reload"
	@echo "  make test       - Run test suite with pytest and coverage"
	@echo "  make lint       - Run ruff linter and formatting checks"
	@echo "  make typecheck  - Run mypy strict type checker"
	@echo "  make migrate    - Run alembic database migrations"
	@echo "  make benchmark  - Run benchmark evaluation suite and generate scorecard"
	@echo "  make build      - Build docker container images"
	@echo "  make up         - Start docker compose stack"
	@echo "  make down       - Stop docker compose stack"
	@echo "  make clean      - Clean temporary files and caches"

dev:
	$(UVICORN) gateway.main:app --host 0.0.0.0 --port 8080 --reload

test:
	$(PYTHON) -m pytest tests -v -m "not benchmark" --cov=gateway --cov-report=term-missing
	$(PYTHON) -m pytest tests -v -m benchmark

lint:
	$(PYTHON) -m ruff check gateway tests
	$(PYTHON) -m ruff format --check gateway tests

typecheck:
	$(PYTHON) -m mypy gateway

migrate:
	$(PYTHON) -m alembic upgrade head

benchmark:
	$(PYTHON) benchmarks/run_benchmark.py

build:
	docker compose build

up:
	docker compose up -d

down:
	docker compose down

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage
