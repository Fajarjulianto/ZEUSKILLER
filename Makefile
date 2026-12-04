.PHONY: setup test check benchmark fixtures
setup:
	sh scripts/setup.sh
test:
	uv run --locked pytest
check:
	uv run --locked ruff check .
	uv run --locked ruff format --check .
	uv run --locked mypy src
fixtures:
	uv run --locked zeuskiller test-fixtures
benchmark:
	uv run --locked python scripts/benchmark.py
