from __future__ import annotations

import csv
import io
import json
from collections.abc import AsyncIterator, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

import httpx
import ijson
from lxml import etree

from .config import DATA, now
from .crawler import Fetcher
from .security import clean, normalize, redact
from .storage import Database


@dataclass
class Candidate:
    url: str
    source: str
    reference: str
    context: str = ""
    category: str = ""
    stamp: str = field(default_factory=now)


class DiscoveryProvider(Protocol):
    def candidates(self) -> AsyncIterator[Candidate]: ...


class Records:
    def __init__(self, records: Iterable[Candidate]):
        self.records = records

    async def candidates(self) -> AsyncIterator[Candidate]:
        for record in self.records:
            yield record


def file_records(path: Path, source: str = "file") -> Iterator[Candidate]:
    if not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("Berkas harus berukuran maksimal 32 MiB")
    ext = path.suffix.lower()
    with path.open("rb") as stream:
        rows: Iterable
        if ext == ".json":
            if stream.read(4096).lstrip()[:1] != b"[":
                raise ValueError("JSON harus berupa array")
            stream.seek(0)
            rows = ijson.items(stream, "item")
        else:
            text = io.TextIOWrapper(stream, encoding="utf-8-sig", newline="")
            if ext == ".txt":
                rows = (
                    line.strip()
                    for line in text
                    if line.strip() and not line.lstrip().startswith("#")
                )
            elif ext == ".csv":
                reader = csv.DictReader(text)
                if "url" not in (reader.fieldnames or []):
                    raise ValueError("CSV memerlukan kolom url")
                rows = reader
            elif ext == ".jsonl":
                rows = (json.loads(line) for line in text if line.strip())
            else:
                raise ValueError("Gunakan TXT, CSV, JSON atau JSONL")
        for row in rows:
            if isinstance(row, str):
                yield Candidate(row, source, path.name)
            elif isinstance(row, dict) and isinstance(row.get("url"), str):
                yield Candidate(
                    row["url"],
                    source,
                    path.name,
                    str(row.get("context", "")),
                    str(row.get("category", "")),
                )
            else:
                yield Candidate("", source, path.name)


def mock_records() -> Iterator[Candidate]:
    for path in sorted((DATA / "fixtures").glob("*.html")):
        yield Candidate("https://demo.example/" + path.stem, "mock", "fixtures-v1")


class Sitemap:
    def __init__(self, fetcher: Fetcher, url: str):
        self.fetcher, self.url = fetcher, url

    async def candidates(self) -> AsyncIterator[Candidate]:
        result = await self.fetcher.fetch(self.url, {"application/xml", "text/xml"})
        parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
        root = etree.fromstring(result.body, parser=parser)
        if etree.QName(root).localname != "urlset":
            raise ValueError("Gunakan sitemap urlset tunggal")
        for loc in root.iterfind("{*}url/{*}loc"):
            if loc.text:
                yield Candidate(loc.text.strip(), "sitemap", self.url)


class BraveSearch:
    def __init__(self, key: str, query: str, client: httpx.AsyncClient):
        self.key, self.query, self.client = key, query, client

    async def candidates(self) -> AsyncIterator[Candidate]:
        # Exactly one paid request per explicit discovery invocation.
        response = await self.client.get(
            "https://api.search.brave.com/res/v1/web/search",
            params={"q": self.query, "count": 20},
            headers={"X-Subscription-Token": self.key},
        )
        if response.status_code != 200:
            raise ValueError(f"API pencarian HTTP {response.status_code}")
        for item in response.json().get("web", {}).get("results", []):
            yield Candidate(item.get("url", ""), "brave", "web-search", item.get("description", ""))


async def ingest(
    db: Database,
    provider: DiscoveryProvider,
    limit: int,
    scope: set[str] | None = None,
    session: str | None = None,
    depth: int = 1,
    per_domain: int = 1000,
) -> dict[str, int]:
    counts = {"seen": 0, "accepted": 0, "duplicate": 0, "rejected": 0}
    batch: list[tuple[Candidate, str, str]] = []

    async def flush():
        async with db.transaction() as conn:
            for record, url, host in batch:
                if session:
                    exists = await conn.execute_fetchall(
                        "SELECT count(*) FROM scan_jobs WHERE session=?", (session,)
                    )
                    if exists[0][0] >= limit:
                        counts["rejected"] += 1
                        continue
                    count = await conn.execute_fetchall(
                        "SELECT count(*) FROM scan_jobs j JOIN urls u ON u.id=j.url WHERE j.session=? AND u.host=?",
                        (session, host),
                    )
                    if count[0][0] >= per_domain:
                        counts["rejected"] += 1
                        continue
                inserted = await conn.execute(
                    "INSERT OR IGNORE INTO urls(original,normalized,host,created) VALUES(?,?,?,?)",
                    (record.url, url, host, record.stamp),
                )
                uid = (
                    await conn.execute_fetchall("SELECT id FROM urls WHERE normalized=?", (url,))
                )[0][0]
                await conn.execute(
                    "INSERT OR IGNORE INTO discovery_sources(name,reference) VALUES(?,?)",
                    (record.source, record.reference),
                )
                await conn.execute(
                    "INSERT OR IGNORE INTO discovery_jobs SELECT ?,id,?,? FROM discovery_sources WHERE name=? AND reference=?",
                    (
                        uid,
                        record.stamp,
                        json.dumps(
                            {
                                "context": redact(clean(record.context))[:500],
                                "category": clean(record.category)[:80],
                            }
                        ),
                        record.source,
                        record.reference,
                    ),
                )
                if session:
                    inserted = await conn.execute(
                        "INSERT OR IGNORE INTO scan_jobs(session,url,depth) VALUES(?,?,?)",
                        (session, uid, depth),
                    )
                counts["accepted" if inserted.rowcount else "duplicate"] += 1
        batch.clear()

    async for record in provider.candidates():
        counts["seen"] += 1
        try:
            url = normalize(record.url)
            host = urlsplit(url).hostname or ""
            if scope is not None and host not in scope:
                raise ValueError
            batch.append((record, url, host))
        except ValueError:
            counts["rejected"] += 1
        if len(batch) >= 64:
            await flush()
        if counts["seen"] >= limit:
            break
    if batch:
        await flush()
    return counts
