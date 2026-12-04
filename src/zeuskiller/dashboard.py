from __future__ import annotations

import json
import time
from pathlib import Path

import psutil
from rich.console import Group
from rich.live import Live
from rich.progress import BarColumn, Progress, TextColumn
from rich.table import Table
from rich.text import Text

from .security import safe_display
from .storage import Database


class Dashboard:
    def __init__(self, path: Path, live: Live):
        self.path, self.live, self.started = path, live, time.monotonic()
        self.process = psutil.Process()
        self.process.cpu_percent()

    async def update(self, db: Database, sid: str):
        s = (await db.rows("SELECT * FROM scan_sessions WHERE id=?", sid))[0]
        counts = {
            r[0]: r[1]
            for r in await db.rows(
                "SELECT state,count(*) FROM scan_jobs WHERE session=? GROUP BY state", sid
            )
        }
        totals = sum(counts.values())
        ends = sum(counts.get(k, 0) for k in ("COMPLETED", "FAILED", "PENDING_REVIEW", "SKIPPED"))
        metrics = (
            await db.rows(
                """SELECT count(*) n,avg(duration) latency,
            coalesce(sum(c.category='BENIGN'),0) benign,coalesce(sum(c.category='UNKNOWN'),0) unknown_count,
            coalesce(sum(length(e.document)),0) evidence FROM scan_results r JOIN scan_jobs j ON j.id=r.job
            JOIN classifications c ON c.job=j.id LEFT JOIN evidence e ON e.job=j.id WHERE j.session=?""",
                sid,
            )
        )[0]
        calls = (await db.rows("SELECT count(*) FROM ai_calls WHERE session=?", sid))[0][0]
        disc = await db.rows(
            "SELECT detail FROM application_events WHERE session=? AND kind='discovery' LIMIT 1",
            sid,
        )
        recent = await db.rows(
            "SELECT f.id,u.host,c.category,c.score,f.review FROM findings f JOIN scan_jobs j ON j.id=f.id JOIN urls u ON u.id=j.url JOIN classifications c ON c.job=f.id WHERE j.session=? ORDER BY f.id DESC LIMIT 4",
            sid,
        )
        table = Table(show_header=False)
        table.add_row(
            "Sesi", f"{sid} · {s['profile']} · {s['mode']} · {time.monotonic() - self.started:.1f}s"
        )
        table.add_row("Kandidat", str(json.loads(disc[0][0])) if disc else "0")
        table.add_row(
            "Antrean / mengambil / gagal",
            f"{counts.get('QUEUED', 0)} / {counts.get('FETCHING', 0)} / {counts.get('FAILED', 0)}",
        )
        table.add_row("Permintaan / anggaran", f"{s['requests']} / {s['budget']}")
        table.add_row(
            "Latensi rata-rata",
            f"{metrics['latency']:.3f}s" if metrics["latency"] is not None else "—",
        )
        table.add_row(
            "Benign / unknown / perlu ditinjau",
            f"{metrics['benign']} / {metrics['unknown_count']} / {counts.get('PENDING_REVIEW', 0)}",
        )
        table.add_row(
            "AI (aktif / menunggu / panggilan)",
            f"{bool(s['ai_enabled'])} / {counts.get('AI_PENDING', 0)} / {calls}",
        )
        table.add_row(
            "CPU / RSS / SQLite / bukti teks",
            f"{self.process.cpu_percent():.1f}% / {self.process.memory_info().rss // 1024**2} MiB / {self.path.stat().st_size // 1024} KiB / {metrics['evidence'] // 1024} KiB",
        )
        progress = Progress(
            TextColumn("Diproses"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            auto_refresh=False,
        )
        progress.add_task("", total=totals, completed=ends)
        findings = Table("ID", "Domain", "Kategori", "Skor", "Tinjauan")
        for row in recent:
            findings.add_row(
                str(row[0]),
                safe_display(row[1]),
                row[2],
                str(row[3]),
                row[4],
                style="red" if row[3] >= 80 else "orange3",
            )
        self.live.update(
            Group(
                Text("/⚡/ ZEUSKILLER", style="bold yellow"),
                Text("DISCOVER. ANALYZE. VERIFY. REPORT."),
                table,
                progress,
                findings,
            ),
            refresh=True,
        )
