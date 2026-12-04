# ZEUSKILLER

**Indonesian Illegal Website Detection Engine · Hackathon 2026**  
DISCOVER. ANALYZE. VERIFY. REPORT.

ZEUSKILLER helps an analyst decide which publicly accessible Indonesian-language pages warrant review. It records the text behind each rule match, keeps a local evidence trail and exports manually verified findings. The default workflow runs on a CPU with Python, SQLite and no API credentials.

## Run the offline demonstration

Install uv on macOS or Linux, then run these commands from the repository root. uv reads the Python version from `.python-version`. [uv installation](https://docs.astral.sh/uv/getting-started/installation/)

```sh
uv sync --locked
cp -n .env.example .env
uv run zeuskiller init
uv run zeuskiller doctor
uv run zeuskiller test-fixtures
uv run zeuskiller scan --fixtures --rules-only --plain
uv run zeuskiller findings list
```

`test-fixtures` uses a temporary database. `scan --fixtures` saves a demonstration session for reviewing, interrupting, resuming and exporting. Omit `--plain` in an interactive terminal to see the live dashboard. Development examples use reserved, fictional domains.

![Dashboard captured after an offline fixture session](docs/images/fixture-dashboard.svg)

## From a candidate to a report

1. Import a TXT, CSV, JSON or JSONL list, an authorized inventory or a permitted dataset. Each record keeps its discovery source.
2. Start a scan with explicitly permitted hosts and a request budget. Use `--dry-run` to inspect the durable queue offline. Each robots request, redirect hop and retry spends budget.
3. Inspect the relevant passages, rule contributions, baseline changes and any optional AI opinion. Record a manual decision with `findings review`.
4. Export verified findings as CSV, JSON, JSONL or optional Excel. The competition adapter prepares text for the organizer's manual form.

The competition window is **5 December 2026 at 00:00 WIB through 6 December 2026 at 00:00 WIB**. Use `scan --competition` for competition collection. The application checks the window before fetching. Judges determine validity and cross-team duplication. [Organizer rules](https://imphnen.dev/hackaton-anti-judol/info) · [Schedule](https://imphnen.dev/hackaton-anti-judol/jadwal)

## Development checks

```sh
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy src
uv run --locked zeuskiller benchmark --pages 100 --workers 3
```

The offline evaluation includes both false positives and false negatives. The benchmark uses an ephemeral loopback server. Detailed results, profile settings and reproduction steps are in the project documentation.

- [Panduan pengguna dalam bahasa Indonesia](docs/USER_GUIDE.md)
- [Architecture and data contracts](docs/ARCHITECTURE.md)
- [Security controls and limitations](docs/SECURITY.md)
- [Benchmark and evaluation results](docs/BENCHMARKS.md)
- [Hackathon write-up](docs/HACKATHON_WRITEUP.md)
- [Implementation record](docs/TASKS.md)
