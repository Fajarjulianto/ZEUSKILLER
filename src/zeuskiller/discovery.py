from __future__ import annotations

import asyncio
import csv
import io
import json
import random
import re
from collections.abc import AsyncIterator, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Protocol
from urllib.parse import parse_qs, urlsplit

import httpx
import ijson
from lxml import etree

from .config import DATA, load_config, now
from .crawler import Fetcher
from .security import clean, hostname, normalize, redact
from .storage import Database, StateStorage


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
    def __init__(
        self, key: str, query: str, client: httpx.AsyncClient, limit: int = 20
    ):
        del key, query, client, limit

    def candidates(self) -> AsyncIterator[Candidate]:
        raise ValueError("Brave dinonaktifkan; gunakan discovery gratis DuckDuckGo")


@dataclass(frozen=True)
class DiscoverySettings:
    serp_backend: str = "duckduckgo"
    dork_cooldown_hours: float = 12
    max_dorks_per_cycle: int = 8
    results_per_dork: int = 15
    request_delay_min: float = 2.5
    request_delay_max: float = 5.5
    ct_logs_enabled: bool = True
    ct_max_keywords_per_cycle: int = 4
    ct_keywords: tuple[str, ...] = ()
    telegram_channels: tuple[str, ...] = ()

    @classmethod
    def from_mapping(cls, data: Mapping[str, object]) -> DiscoverySettings:
        backend = str(data.get("serp_backend", cls.serp_backend)).casefold()
        if backend != "duckduckgo":
            raise ValueError("Backend discovery yang didukung hanya DuckDuckGo gratis")
        numeric = {
            "dork_cooldown_hours": (float, 0, 8760),
            "max_dorks_per_cycle": (int, 1, 100),
            "results_per_dork": (int, 1, 50),
            "request_delay_min": (float, 0, 3600),
            "request_delay_max": (float, 0, 3600),
            "ct_max_keywords_per_cycle": (int, 0, 100),
        }
        values: dict[str, int | float] = {}
        for name, (converter, minimum, maximum) in numeric.items():
            try:
                value = converter(data.get(name, getattr(cls, name)))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Nilai discovery.{name} tidak valid") from exc
            if not minimum <= value <= maximum:
                raise ValueError(f"Nilai discovery.{name} di luar batas")
            values[name] = value
        if values["request_delay_min"] > values["request_delay_max"]:
            raise ValueError("Jeda minimum discovery melebihi jeda maksimum")
        keywords = data.get("ct_keywords", ())
        channels = data.get("telegram_channels", ())
        ct_enabled = data.get("ct_logs_enabled", True)
        if not isinstance(keywords, (list, tuple)) or not isinstance(
            channels, (list, tuple)
        ):
            raise TypeError("Daftar keyword CT dan channel Telegram harus berupa list")
        if not isinstance(ct_enabled, bool):
            raise TypeError("discovery.ct_logs_enabled harus boolean")
        return cls(
            serp_backend=backend,
            dork_cooldown_hours=float(values["dork_cooldown_hours"]),
            max_dorks_per_cycle=int(values["max_dorks_per_cycle"]),
            results_per_dork=int(values["results_per_dork"]),
            request_delay_min=float(values["request_delay_min"]),
            request_delay_max=float(values["request_delay_max"]),
            ct_logs_enabled=ct_enabled,
            ct_max_keywords_per_cycle=int(values["ct_max_keywords_per_cycle"]),
            ct_keywords=tuple(str(value).strip() for value in keywords if str(value).strip()),
            telegram_channels=tuple(
                str(value).strip().lstrip("@")
                for value in channels
                if str(value).strip()
            ),
        )


class DuckDuckGoSearch:
    def __init__(self, query: str, client: httpx.AsyncClient, limit: int = 15):
        self.query, self.client = query, client
        self.limit = min(max(limit, 1), 50)

    async def candidates(self) -> AsyncIterator[Candidate]:
        response = await self.client.get(
            "https://html.duckduckgo.com/html/",
            params={"q": self.query},
            headers={"User-Agent": "ZeusKiller passive research/2.0"},
        )
        if response.status_code != 200:
            raise ValueError(f"Pencarian DuckDuckGo HTTP {response.status_code}")
        parser = etree.HTMLParser(no_network=True, recover=True)
        root = etree.fromstring(response.content, parser=parser)
        results = root.xpath("//a[contains(concat(' ',normalize-space(@class),' '),' result__a ')]")
        emitted: set[str] = set()
        for link in results:
            href = link.get("href", "")
            parsed = urlsplit(href)
            if parsed.hostname and parsed.hostname.casefold().endswith("duckduckgo.com"):
                href = parse_qs(parsed.query).get("uddg", [""])[0]
            if href and href not in emitted:
                emitted.add(href)
                yield Candidate(href, "duckduckgo", self.query[:200], (link.text or "")[:500])
                if len(emitted) >= self.limit:
                    break


class CertificateTransparency:
    def __init__(
        self, keyword: str, client: httpx.AsyncClient, limit: int = 100
    ):
        self.keyword, self.client = keyword, client
        self.limit = min(max(limit, 1), 500)

    async def candidates(self) -> AsyncIterator[Candidate]:
        response = await self.client.get(
            "https://crt.sh/",
            params={"q": f"%{self.keyword}%", "output": "json"},
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise ValueError(f"Certificate Transparency HTTP {response.status_code}")
        try:
            entries = response.json()
        except ValueError as exc:
            raise ValueError("Respons Certificate Transparency tidak valid") from exc
        if not isinstance(entries, list):
            raise TypeError("Format Certificate Transparency tidak valid")
        seen: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for name in str(entry.get("name_value", "")).splitlines():
                domain = name.strip().casefold().removeprefix("*.")
                if (
                    domain
                    and re.fullmatch(r"[a-z0-9.-]{1,253}", domain)
                    and ".." not in domain
                    and domain not in seen
                ):
                    seen.add(domain)
                    yield Candidate(
                        f"https://{domain}",
                        "crt.sh",
                        self.keyword[:200],
                        str(entry.get("issuer_name", ""))[:300],
                    )
                    if len(seen) >= self.limit:
                        return


class TelegramChannels:
    def __init__(
        self, channels: Iterable[str], client: httpx.AsyncClient, limit: int = 100
    ):
        self.channels, self.client = tuple(channels), client
        self.limit = min(max(limit, 1), 500)

    async def candidates(self) -> AsyncIterator[Candidate]:
        emitted = 0
        for channel in self.channels:
            if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", channel):
                raise ValueError("Username channel Telegram publik tidak valid")
            reference = f"https://t.me/s/{channel}"
            response = await self.client.get(reference)
            if response.status_code != 200:
                raise ValueError(f"Channel Telegram HTTP {response.status_code}")
            parser = etree.HTMLParser(no_network=True, recover=True)
            root = etree.fromstring(response.content, parser=parser)
            for href in root.xpath("//a[@href]/@href"):
                parsed = urlsplit(href)
                if parsed.scheme in {"http", "https"} and parsed.hostname:
                    yield Candidate(href, "telegram", reference, "")
                    emitted += 1
                    if emitted >= self.limit:
                        return


class DiscoveryEngine:
    def __init__(
        self,
        client: httpx.AsyncClient,
        state: StateStorage,
        scope: Iterable[str],
        *,
        config: Mapping[str, object] | None = None,
        dork_templates: Mapping[str, Iterable[str]] | None = None,
    ):
        if config is None:
            config = load_config().raw.get("discovery", {})
        self.config = DiscoverySettings.from_mapping(config)
        self.client, self.state = client, state
        self.scope = {hostname(host) for host in scope}
        if not self.scope:
            raise ValueError("Discovery daring memerlukan --scope yang eksplisit")
        if dork_templates is None:
            rules = load_config().category_rules
            dork_templates = {
                category: ruleset.dork_templates
                for category, ruleset in rules.items()
            }
        self.dork_templates = dork_templates

    def _provider(self, query: str) -> DiscoveryProvider:
        return DuckDuckGoSearch(query, self.client, self.config.results_per_dork)

    def _in_scope(self, candidate: Candidate) -> bool:
        try:
            normalized = normalize(candidate.url)
            host = (urlsplit(normalized).hostname or "").casefold()
        except ValueError:
            return False
        return any(host == allowed or host.endswith("." + allowed) for allowed in self.scope)

    async def _delay(self) -> None:
        if self.config.request_delay_max:
            await asyncio.sleep(
                random.uniform(
                    self.config.request_delay_min, self.config.request_delay_max
                )
            )

    async def candidates(self) -> AsyncIterator[Candidate]:
        queries = [
            (str(category), str(dork))
            for category, dorks in self.dork_templates.items()
            if str(category).casefold() in {"gambling", "defacement"}
            for dork in dorks
            if str(dork).strip()
        ]
        used = 0
        seen_dorks: set[str] = set()
        for category, dork in queries:
            normalized_dork = " ".join(dork.split()).casefold()
            if normalized_dork in seen_dorks:
                continue
            seen_dorks.add(normalized_dork)
            if self.state.dork_in_cooldown(
                dork, self.config.dork_cooldown_hours
            ):
                continue
            if used >= self.config.max_dorks_per_cycle:
                break
            self.state.record_dork_use(dork)
            used += 1
            async for candidate in self._provider(dork).candidates():
                if self._in_scope(candidate):
                    yield replace(
                        candidate, category=candidate.category or category.casefold()
                    )
            await self._delay()

        if self.config.ct_logs_enabled and self.config.ct_max_keywords_per_cycle:
            keywords = [
                keyword
                for category in ("gambling", "defacement")
                for keyword in self.state.get_query_keywords(1000, category=category)
            ]
            for keyword in self.config.ct_keywords:
                if keyword not in keywords:
                    keywords.append(keyword)
            checked = 0
            for keyword in keywords:
                if self.state.query_keyword_in_cooldown(
                    keyword, self.config.dork_cooldown_hours
                ):
                    continue
                if checked >= self.config.ct_max_keywords_per_cycle:
                    break
                checked += 1
                self.state.record_query_keyword(keyword, source="crt.sh")
                async for candidate in CertificateTransparency(
                    keyword, self.client
                ).candidates():
                    if self._in_scope(candidate):
                        yield candidate
                await self._delay()

        for channel in self.config.telegram_channels[:20]:
            async for candidate in TelegramChannels(
                [channel], self.client, self.config.results_per_dork
            ).candidates():
                if self._in_scope(candidate):
                    yield candidate
            await self._delay()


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
