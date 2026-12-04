#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
uv sync --locked
if [ ! -e .env ]; then
    (umask 077 && cp .env.example .env)
fi
uv run --locked zeuskiller init
uv run --locked zeuskiller doctor
uv run --locked zeuskiller test-fixtures
