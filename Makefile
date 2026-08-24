.PHONY: install lint fmt typecheck test test-hard-block eval run mcp docker-build ci

install:
	pip install -e ".[dev]"

fmt:
	ruff format src tests evaluation

lint:
	ruff check src tests evaluation
	ruff format --check src tests evaluation

typecheck:
	mypy src

test:
	pytest tests -v --cov=release_gate --cov-report=term-missing

test-hard-block:
	pytest tests -v -m hard_block_regression

eval:
	python -m evaluation.run_eval

run:
	uvicorn release_gate.api.app:app --reload --port 8080 --app-dir src

mcp:
	python -m release_gate.mcp_server.server

docker-build:
	docker build -t devsecops-release-agent:local .

ci: lint typecheck test eval
