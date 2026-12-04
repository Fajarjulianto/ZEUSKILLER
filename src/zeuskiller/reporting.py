from __future__ import annotations

import csv
import json
import os
import tempfile
from pathlib import Path

from .config import jakarta, now
from .security import clean, competition_key, redact
from .storage import Database, private_dir

REVIEW_STATES = {
    "VERIFIED_SUSPICIOUS",
    "FALSE_POSITIVE",
    "INSUFFICIENT_EVIDENCE",
    "REPORTED",
    "ARCHIVED",
}
FIELDS = [
    "finding_id",
    "url",
    "final_url",
    "domain",
    "category",
    "risk_score",
    "evidence_summary",
    "source",
    "detected_at",
    "review_status",
    "analyst_notes",
    "evidence_hash",
    "session_mode",
]

REPORT = """SELECT f.id finding_id,u.original url,r.final final_url,
    coalesce(json_extract(e.document,'$.domain'),u.host) domain,
    CASE WHEN c.category='UNKNOWN' AND c.ai IS NOT NULL
         THEN json_extract(c.ai,'$.opinion.category') ELSE c.category END category,
    c.score risk_score,coalesce((SELECT group_concat(json_extract(m.match,'$.evidence'),' | ') FROM matched_rules m WHERE m.job=j.id),json_extract(e.document,'$.text'),'') evidence_summary,
    (SELECT group_concat(s.name || '/' || s.reference,', ') FROM discovery_jobs d JOIN discovery_sources s ON s.id=d.source WHERE d.url=u.id) source,
    r.stamp detected_at,f.review review_status,
    (SELECT group_concat(note,' | ') FROM analyst_reviews a WHERE a.finding=f.id AND note<>'') analyst_notes,
    r.hash evidence_hash,ss.mode session_mode
    FROM findings f JOIN scan_jobs j ON j.id=f.id JOIN urls u ON u.id=j.url
    JOIN scan_sessions ss ON ss.id=j.session JOIN scan_results r ON r.job=j.id JOIN classifications c ON c.job=j.id
    LEFT JOIN evidence e ON e.job=j.id"""

RAW = """SELECT u.id candidate_id,u.original url,u.normalized normalized_url,u.host domain,
    u.created detected_at,(SELECT group_concat(s.name || '/' || s.reference,', ') FROM discovery_jobs d
    JOIN discovery_sources s ON s.id=d.source WHERE d.url=u.id) source,
    coalesce((SELECT state FROM scan_jobs j WHERE j.url=u.id ORDER BY j.id DESC LIMIT 1),'DISCOVERED') state FROM urls u"""


async def review(db: Database, job: int, decision: str, note: str) -> None:
    if decision not in REVIEW_STATES | {"NOTE"}:
        raise ValueError("Keputusan tidak dikenal")
    async with db.transaction() as c:
        if not await c.execute_fetchall("SELECT id FROM findings WHERE id=?", (job,)):
            raise ValueError("Temuan tidak ditemukan")
        if decision != "NOTE":
            if decision == "REPORTED":
                old = (await c.execute_fetchall("SELECT review FROM findings WHERE id=?", (job,)))[
                    0
                ][0]
                if old != "VERIFIED_SUSPICIOUS":
                    raise ValueError("Verifikasi manual diperlukan")
            await c.execute("UPDATE findings SET review=? WHERE id=?", (decision, job))
            await c.execute("UPDATE scan_jobs SET state='COMPLETED' WHERE id=?", (job,))
        await c.execute(
            "INSERT INTO analyst_reviews(finding,stamp,decision,note) VALUES(?,?,?,?)",
            (job, now(), decision, redact(clean(note))[:2000]),
        )


def spreadsheet(value):
    if isinstance(value, str):
        # Check before whitespace normalization as Excel interprets leading controls.
        if clean(value).lstrip().startswith(("=", "+", "-", "@")) or value.startswith(
            ("\r", "\n", "\t")
        ):
            return "'" + clean(value)
        return clean(value)
    return value


async def export(db: Database, fmt: str, path: Path, raw: bool, dedup: str = "none") -> int:
    if fmt not in {"json", "jsonl", "csv", "xlsx", "competition"} or (raw and fmt == "competition"):
        raise ValueError("Format ekspor tidak valid")
    if path.exists() or path.is_symlink():
        raise ValueError("Tujuan sudah ada, gunakan nama berkas baru")
    private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".zeus-export-")
    os.close(fd)
    count = 0
    fields = (
        ["candidate_id", "url", "normalized_url", "domain", "detected_at", "source", "state"]
        if raw
        else FIELDS
    )
    try:
        book = sheet = None
        if fmt == "xlsx":
            from openpyxl import Workbook

            book = Workbook(write_only=True)
            sheet = book.create_sheet("Kandidat" if raw else "Temuan")
            sheet.append(fields)
        async with db.transaction() as c:
            await c.execute("CREATE TEMP TABLE IF NOT EXISTS export_keys(key TEXT PRIMARY KEY)")
            await c.execute("DELETE FROM export_keys")
            query = RAW if raw else REPORT + " WHERE f.review IN ('VERIFIED_SUSPICIOUS','REPORTED')"
            if fmt == "competition":
                query += " AND ss.mode='competition'"
                dedup = "competition"
            with Path(tmp).open("w", encoding="utf8", newline="") as out:  # noqa: ASYNC230 - standalone export
                cursor = await c.execute(query + " ORDER BY 1")
                writer = csv.DictWriter(out, fieldnames=fields)
                if fmt == "csv":
                    writer.writeheader()
                if fmt == "json":
                    out.write("[")
                async for row in cursor:
                    record = dict(row)
                    record["detected_at"] = jakarta(record["detected_at"])
                    if dedup != "none":
                        if dedup == "competition":
                            try:
                                key = competition_key(record["url"])
                            except ValueError:
                                continue
                        elif dedup == "content":
                            key = record.get("evidence_hash") or record["url"]
                        else:
                            key = (
                                record.get("normalized_url")
                                or record.get("final_url")
                                or record["url"]
                            )
                        if not (
                            await c.execute("INSERT OR IGNORE INTO export_keys VALUES(?)", (key,))
                        ).rowcount:
                            continue
                    if fmt == "csv":
                        writer.writerow({k: spreadsheet(v) for k, v in record.items()})
                    elif fmt == "xlsx" and sheet is not None:
                        sheet.append([spreadsheet(record[k]) for k in fields])
                    elif fmt == "competition":
                        if count and count % 20 == 0:
                            out.write("\n")
                        out.write(record["url"] + "\n")
                    else:
                        if count and fmt == "json":
                            out.write(",\n")
                        out.write(
                            json.dumps(record, ensure_ascii=False)
                            + ("\n" if fmt == "jsonl" else "")
                        )
                    count += 1
                if fmt == "json":
                    out.write("]\n")
                await cursor.close()
        if book:
            book.save(tmp)
        # Atomic publication without overwriting an existing report.
        os.link(tmp, path)
    finally:
        os.unlink(tmp)
    return count
