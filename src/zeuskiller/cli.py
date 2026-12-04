import asyncio
import importlib.util
import json
import os
import sqlite3
import sys
from contextlib import nullcontext
from pathlib import Path
from typing import Annotated

import httpx
import typer
from pydantic import ValidationError
from rich.console import Console
from rich.live import Live
from rich.table import Table

from .benchmark import benchmark as run_benchmark
from .benchmark import test_fixtures as run_fixtures
from .config import now, settings
from .crawler import Fetcher
from .dashboard import Dashboard
from .discovery import BraveSearch, Candidate, Records, Sitemap, file_records, ingest, mock_records
from .pipeline import new_session
from .pipeline import scan as execute_scan
from .reporting import export as write_export
from .reporting import review as save_review
from .security import hostname, safe_display
from .storage import database, private_dir, setup_log

app = typer.Typer(
    no_args_is_help=True, pretty_exceptions_enable=False, help="ZEUSKILLER · Triase OSINT pasif."
)
config_app = typer.Typer()
app.add_typer(config_app, name="config")
console = Console(markup=False, highlight=False)


@app.callback()
def main():
    os.umask(0o077)


@app.command()
def init():
    """Siapkan penyimpanan lokal."""
    cfg = settings()
    private_dir(cfg.storage.evidence)
    setup_log(cfg)

    async def create():
        async with database(cfg.storage.database):
            pass

    asyncio.run(create())
    console.print("Penyimpanan siap.")


@app.command()
def doctor():
    """Periksa instalasi lokal secara luring."""
    cfg = settings()

    async def check():
        async with database(cfg.storage.database) as db:
            return (await db.rows("PRAGMA quick_check"))[0][0]

    packages = ["httpx", "bs4", "lxml", "aiosqlite", "rich", "tldextract", "protego"]
    private_dir(cfg.storage.evidence)
    setup_log(cfg)
    healthy = (
        sys.version_info >= (3, 12)
        and asyncio.run(check()) == "ok"
        and all(importlib.util.find_spec(p) for p in packages)
        and all(os.access(p, os.W_OK) for p in [cfg.storage.evidence, cfg.logging.directory])
    )
    console.print(
        f"Python {sys.version.split()[0]} · SQLite, izin, konfigurasi, dependensi: {'OK' if healthy else 'GAGAL'}"
    )
    console.print(
        f"Playwright: {bool(importlib.util.find_spec('playwright'))} · AI: {cfg.ai.provider}, aktif={cfg.ai.enabled}, konfigurasi={bool(cfg.ai.model and cfg.ai.api_key.get_secret_value() and cfg.ai.base_url) or cfg.ai.provider == 'mock'}"
    )
    if not healthy:
        raise typer.Exit(1)


@config_app.command("show")
def show_config(profile: str = "default"):
    """Tampilkan konfigurasi tanpa kredensial."""
    console.print(
        json.dumps(
            settings(profile).model_dump(mode="json", exclude={"ai": {"api_key", "base_url"}}),
            indent=2,
        )
    )


findings = typer.Typer(no_args_is_help=True)
app.add_typer(findings, name="findings")
baseline_app = typer.Typer(no_args_is_help=True)
app.add_typer(baseline_app, name="baseline")
Scope = Annotated[
    list[str] | None, typer.Option("--scope", help="Host yang diizinkan, dapat diulang.")
]
Input = Annotated[Path | None, typer.Option("--input", help="Daftar kandidat lokal.")]


def run(coro):
    try:
        return asyncio.run(coro)
    except ValidationError as exc:
        raise typer.BadParameter(
            "Konfigurasi atau data terstruktur tidak valid: "
            + ", ".join(".".join(map(str, e["loc"])) for e in exc.errors(include_input=False))
        ) from None
    except (OSError, sqlite3.Error, httpx.HTTPError, ImportError, UnicodeError) as exc:
        console.print("Gagal:", type(exc).__name__)
        raise typer.Exit(1) from None
    except ValueError as exc:
        console.print("Gagal:", safe_display(str(exc))[:300])
        raise typer.Exit(2) from None
    except (KeyboardInterrupt, asyncio.CancelledError):
        console.print("Terhenti. Pekerjaan tersimpan untuk resume.")
        raise typer.Exit(130) from None


@app.command("import")
def import_urls(
    path: Path, limit: int = typer.Option(5000, min=1, max=50000), source: str = "file"
):
    """Impor TXT, CSV, JSON, JSONL, dataset atau inventaris."""

    async def task():
        async with database(settings().storage.database) as db:
            console.print(await ingest(db, Records(file_records(path, source)), limit))

    run(task())


@app.command()
def discover(
    provider: str = "mock",
    scope: Scope = None,
    budget: int = 0,
    url: str = "",
    query: str = "",
    input: Input = None,
    limit: int = typer.Option(100, min=1, max=50000),
):
    """Temukan kandidat dari sumber berizin."""

    async def task():
        cfg = settings()
        hosts = {hostname(h) for h in scope or []}
        async with database(cfg.storage.database) as db:
            if provider == "mock":
                stats = await ingest(db, Records(mock_records()), limit, hosts or None)
            elif provider in {"dataset", "inventory", "file"} and input:
                stats = await ingest(
                    db, Records(file_records(input, provider)), limit, hosts or None
                )
            elif provider in {"brave", "sitemap"}:
                if os.geteuid() == 0 or not hosts or not 1 <= budget <= 1000:
                    raise ValueError(
                        "Sumber daring memerlukan pengguna biasa, --scope dan --budget 1..1000"
                    )
                used = 0

                async def reserve():
                    nonlocal used
                    if used >= budget:
                        raise ValueError("Anggaran sumber habis")
                    used += 1
                    await db.write(
                        "INSERT INTO application_events(stamp,kind,detail) VALUES(?,?,?)",
                        now(),
                        "discovery_request",
                        provider,
                    )

                if provider == "sitemap":
                    async with Fetcher(cfg.crawler, hosts, reserve) as fetcher:
                        stats = await ingest(db, Sitemap(fetcher, url), limit, hosts)
                else:
                    if not query or not (key := os.getenv("ZEUS_SEARCH_API_KEY")):
                        raise ValueError("Brave memerlukan --query dan ZEUS_SEARCH_API_KEY")
                    async with httpx.AsyncClient(timeout=15, trust_env=False) as client:
                        await reserve()
                        stats = await ingest(db, BraveSearch(key, query, client), limit, hosts)
            else:
                raise ValueError("Pilih mock, dataset, inventory, file, sitemap atau brave")
            console.print(stats)

    run(task())


async def drive(db, cfg, sid, plain, extra=0, extra_seconds=0):
    interactive = console.is_terminal and not plain
    with Live(console=console, auto_refresh=False) if interactive else nullcontext() as live:
        dash = Dashboard(cfg.storage.database, live) if live else None
        console.print(f"Sesi {sid}")
        state = await execute_scan(
            db,
            cfg,
            sid,
            monitor=dash.update if dash else None,
            extra_budget=extra,
            extra_seconds=extra_seconds,
        )
        if dash:
            await dash.update(db, sid)
    console.print(f"{sid} {state}")


@app.command("scan")
def scan_command(
    url: str = "",
    input: Input = None,
    scope: Scope = None,
    budget: int = 0,
    profile: str = "default",
    rules_only: bool = False,
    enable_ai: bool = False,
    dry_run: bool = False,
    session: str = "",
    fixtures: bool = False,
    competition: bool = False,
    plain: bool = False,
):
    """Pindai halaman dalam cakupan. Gunakan --fixtures untuk demonstrasi luring."""

    async def task():
        cfg = settings(profile)
        setup_log(cfg)
        async with database(cfg.storage.database) as db:
            if session:
                if (
                    url
                    or input
                    or scope
                    or budget
                    or competition
                    or fixtures
                    or enable_ai
                    or rules_only
                    or dry_run
                ):
                    raise ValueError("Saat melanjutkan sesi, gunakan kebijakan sesi tersimpan")
                row = await db.rows("SELECT profile FROM scan_sessions WHERE id=?", session)
                if not row:
                    raise ValueError("Sesi tidak ditemukan")
                await drive(db, settings(row[0][0]), session, plain)
                return
            if competition and fixtures:
                raise ValueError("Pilih satu mode sesi")
            if sum(bool(x) for x in (url, input, fixtures)) > 1 or (enable_ai and rules_only):
                raise ValueError("Opsi sumber atau mode AI bertentangan")
            sources = None
            if fixtures:
                sources = Records(mock_records())
            elif input:
                sources = Records(file_records(input))
            elif url:
                sources = Records([Candidate(url, "manual", "cli")])
            hosts = ["demo.example"] if fixtures else (scope or [])
            sid = await new_session(
                db,
                cfg,
                sources,
                hosts,
                (budget or 50) if fixtures else budget,
                profile,
                "fixture" if fixtures else "competition" if competition else "live",
                (enable_ai or cfg.ai.enabled) and not rules_only,
            )
            if dry_run:
                console.print(f"{sid} · antrean tersimpan, tanpa permintaan jaringan")
            else:
                await drive(db, cfg, sid, plain)

    run(task())


@app.command()
def resume(session_id: str, extra_budget: int = 0, extra_seconds: int = 0, plain: bool = False):
    """Lanjutkan antrean tersimpan, opsional tambah anggaran eksplisit."""

    async def task():
        async with database(settings().storage.database) as db:
            row = await db.rows("SELECT profile FROM scan_sessions WHERE id=?", session_id)
            if not row:
                raise ValueError("Sesi tidak ditemukan")
            cfg = settings(row[0][0])
            setup_log(cfg)
            await drive(db, cfg, session_id, plain, extra_budget, extra_seconds)

    run(task())


def tabulate(rows):
    if not rows:
        console.print("Belum ada data.")
        return
    from .config import jakarta

    table = Table(*rows[0].keys())
    for row in rows:
        values = []
        for k in list(row.keys()):
            v = row[k]
            if k in {"created", "stamp"} and v:
                v = jakarta(v)
            if k in {"host", "domain"}:
                v = safe_display(str(v))
            values.append(str(v if v is not None else "—"))
        table.add_row(*values)
    console.print(table)


@app.command()
def status():
    """Sesi terbaru dan anggaran tersisa."""

    async def task():
        async with database(settings().storage.database) as db:
            tabulate(
                await db.rows(
                    "SELECT id,created,mode,state,requests,budget FROM scan_sessions ORDER BY created DESC LIMIT 30"
                )
            )

    run(task())


@app.command()
def stats():
    """Statistik tersimpan per kategori dan status tinjauan."""

    async def task():
        async with database(settings().storage.database) as db:
            tabulate(
                await db.rows(
                    "SELECT category,coalesce(f.review,'—') review,count(*) jumlah FROM classifications c LEFT JOIN findings f ON c.job=f.id GROUP BY category,review"
                )
            )

    run(task())


@findings.command("list")
def list_findings(limit: int = typer.Option(50, min=1, max=1000), after: int = 0):
    """Lihat temuan dan domain tersamarkan."""

    async def task():
        async with database(settings().storage.database) as db:
            tabulate(
                await db.rows(
                    "SELECT f.id,u.host,c.category,c.score,f.review FROM findings f JOIN scan_jobs j ON j.id=f.id JOIN urls u ON u.id=j.url JOIN classifications c ON c.job=f.id WHERE f.id>? ORDER BY f.id LIMIT ?",
                    after,
                    limit,
                )
            )

    run(task())


async def details(db, job):
    rows = await db.rows(
        """SELECT f.review,c.assessment,c.ai,r.stamp,e.document FROM findings f
        JOIN scan_results r ON r.job=f.id JOIN classifications c ON c.job=f.id LEFT JOIN evidence e ON e.job=f.id WHERE f.id=?""",
        job,
    )
    if not rows:
        raise ValueError("Temuan tidak ditemukan")
    row = rows[0]
    from .config import jakarta

    item = json.loads(row["document"] or "{}")
    console.print(f"Temuan {job} · {row['review']} · {jakarta(row['stamp'])}")
    for field in ("original", "final", "title", "text"):
        console.print(field, safe_display(item.get(field, ""))[:1800])
    console.print(safe_display(json.dumps(json.loads(row["assessment"]), ensure_ascii=False)))
    if row["ai"]:
        console.print("AI", safe_display(row["ai"]))
    for note in await db.rows(
        "SELECT stamp,decision,note FROM analyst_reviews WHERE finding=? ORDER BY id", job
    ):
        console.print(jakarta(note[0]), note[1], safe_display(note[2]))


@findings.command("show")
def show_finding(finding_id: int):
    """Tampilkan bukti dan riwayat peninjauan."""

    async def task():
        async with database(settings().storage.database) as db:
            await details(db, finding_id)

    run(task())


@findings.command("review")
def review_command(finding_id: int, decision: str = "", note: str = ""):
    """Tinjau bukti dan simpan keputusan manusia."""

    async def task():
        cfg = settings()
        async with database(cfg.storage.database) as db:
            await details(db, finding_id)
            action = decision or typer.prompt(
                "Keputusan [confirm/false/insufficient/note/rescan/skip]"
            )
            choices = {
                "confirm": "VERIFIED_SUSPICIOUS",
                "false": "FALSE_POSITIVE",
                "insufficient": "INSUFFICIENT_EVIDENCE",
                "note": "NOTE",
                "archive": "ARCHIVED",
                "reported": "REPORTED",
            }
            if action == "skip":
                return
            if action == "rescan":
                row = (
                    await db.rows(
                        "SELECT u.normalized,s.* FROM scan_jobs j JOIN urls u ON u.id=j.url JOIN scan_sessions s ON s.id=j.session WHERE j.id=?",
                        finding_id,
                    )
                )[0]
                sid = await new_session(
                    db,
                    settings(row["profile"]),
                    Records([Candidate(row["normalized"], "review", "analyst")]),
                    json.loads(row["scope"]),
                    row["budget"],
                    row["profile"],
                    row["mode"],
                    bool(row["ai_enabled"]),
                )
                console.print("Pemindaian ulang diantrekan:", sid)
                return
            await save_review(
                db,
                finding_id,
                choices.get(action, action),
                note or (typer.prompt("Catatan", default="") if not decision else ""),
            )
            console.print("Tinjauan tersimpan.")

    run(task())


@baseline_app.command("approve")
def approve_baseline(job_id: int):
    """Setujui snapshot halaman berizin sebagai baseline."""

    async def task():
        from .detection import snapshot
        from .extraction import Page

        async with database(settings().storage.database) as db:
            rows = await db.rows(
                "SELECT e.document,u.normalized FROM evidence e JOIN scan_jobs j ON j.id=e.job JOIN urls u ON j.url=u.id WHERE j.id=?",
                job_id,
            )
            if not rows:
                raise ValueError("Bukti tidak ditemukan")
            page = Page(**json.loads(rows[0][0]))
            await db.write(
                "INSERT OR REPLACE INTO baselines VALUES(?,?,?)",
                rows[0][1],
                json.dumps(snapshot(page)),
                now(),
            )
            console.print("Baseline disetujui untuk", safe_display(rows[0][1]))

    run(task())


@app.command("export")
def export_command(
    format: str = "csv", output: Path | None = None, raw: bool = False, dedup: str = "none"
):
    """Ekspor temuan terverifikasi atau kandidat mentah."""

    async def task():
        if dedup not in {"none", "url", "content", "competition"} or (raw and dedup == "content"):
            raise ValueError("Kunci deduplikasi tidak tersedia")
        dest = output or Path("output") / (
            ("kandidat" if raw else "temuan")
            + "-"
            + now().replace(":", "-")
            + (".txt" if format == "competition" else "." + format)
        )
        async with database(settings().storage.database) as db:
            count = await write_export(db, format, dest, raw, dedup)
            console.print(f"{count} baris · {dest}")

    run(task())


@app.command("purge-evidence")
def purge_evidence():
    """Hapus cuplikan dan penilaian lama sesuai masa retensi."""

    async def task():
        from datetime import UTC, datetime, timedelta

        cfg = settings()
        cutoff = (datetime.now(UTC) - timedelta(days=cfg.storage.retention_days)).isoformat(
            timespec="milliseconds"
        )
        async with database(cfg.storage.database) as db, db.transaction() as c:
            eligible = "SELECT r.job FROM scan_results r JOIN scan_jobs j ON j.id=r.job WHERE r.stamp<? AND j.state!='AI_PENDING'"
            await c.execute(f"DELETE FROM matched_rules WHERE job IN ({eligible})", (cutoff,))
            await c.execute(
                f"""UPDATE classifications SET ai=NULL,assessment='{{"explanation":"Retensi berakhir"}}' WHERE job IN ({eligible})""",
                (cutoff,),
            )
            cur = await c.execute(f"DELETE FROM evidence WHERE job IN ({eligible})", (cutoff,))
            await c.execute("DELETE FROM ai_cache WHERE stamp<?", (cutoff,))
            console.print(f"{cur.rowcount} bukti kedaluwarsa.")

    run(task())


@app.command("test-fixtures")
def fixtures_command():
    """Uji pipeline dan evaluasi label sintetis secara luring."""
    console.print(json.dumps(run(run_fixtures(settings())), indent=2))


@app.command()
def benchmark(pages: int = 100, workers: int = 3):
    """Ukur pipeline memakai server HTTP sintetis pada loopback."""
    console.print(json.dumps(run(run_benchmark(settings(), pages, workers)), indent=2))
