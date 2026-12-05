from __future__ import annotations

import asyncio
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import time
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import aiosqlite
import tldextract

from .config import AllowlistPolicy, Settings, evaluate_domain_policy, now

SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS schema_versions(version INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS urls(id INTEGER PRIMARY KEY, original TEXT NOT NULL, normalized TEXT UNIQUE NOT NULL, host TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS discovery_sources(id INTEGER PRIMARY KEY, name TEXT, reference TEXT, UNIQUE(name,reference));
CREATE TABLE IF NOT EXISTS discovery_jobs(url INTEGER REFERENCES urls, source INTEGER REFERENCES discovery_sources, stamp TEXT, context TEXT, PRIMARY KEY(url,source));
CREATE TABLE IF NOT EXISTS scan_sessions(id TEXT PRIMARY KEY, created TEXT, mode TEXT, profile TEXT, scope TEXT, budget INTEGER, requests INTEGER DEFAULT 0, ai_enabled INTEGER, state TEXT DEFAULT 'QUEUED', seconds REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS scan_jobs(id INTEGER PRIMARY KEY, session TEXT REFERENCES scan_sessions, url INTEGER REFERENCES urls, depth INTEGER DEFAULT 1, state TEXT DEFAULT 'QUEUED', error TEXT, UNIQUE(session,url));
CREATE INDEX IF NOT EXISTS queue ON scan_jobs(session,state,id);
CREATE INDEX IF NOT EXISTS hosts ON urls(host,id);
CREATE TABLE IF NOT EXISTS scan_results(job INTEGER PRIMARY KEY REFERENCES scan_jobs, final TEXT, hash TEXT, status INTEGER, duration REAL, stamp TEXT, duplicate_of INTEGER REFERENCES scan_results);
CREATE INDEX IF NOT EXISTS content_hash ON scan_results(hash);
CREATE INDEX IF NOT EXISTS destinations ON scan_results(final);
CREATE TABLE IF NOT EXISTS classifications(job INTEGER PRIMARY KEY REFERENCES scan_jobs, category TEXT, score INTEGER, assessment TEXT, ai TEXT);
CREATE TABLE IF NOT EXISTS matched_rules(job INTEGER REFERENCES scan_jobs, rule TEXT, match TEXT, PRIMARY KEY(job,rule));
CREATE TABLE IF NOT EXISTS evidence(job INTEGER PRIMARY KEY REFERENCES scan_jobs, document TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY REFERENCES scan_jobs, review TEXT DEFAULT 'UNREVIEWED');
CREATE INDEX IF NOT EXISTS reviews ON findings(review,id);
CREATE TABLE IF NOT EXISTS analyst_reviews(id INTEGER PRIMARY KEY, finding INTEGER REFERENCES findings, stamp TEXT, decision TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS checkpoints(session TEXT PRIMARY KEY REFERENCES scan_sessions, stamp TEXT, finished INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS ai_cache(key TEXT PRIMARY KEY, value TEXT, stamp TEXT);
CREATE TABLE IF NOT EXISTS ai_calls(id INTEGER PRIMARY KEY, session TEXT REFERENCES scan_sessions, day TEXT, tokens INTEGER);
CREATE INDEX IF NOT EXISTS ai_days ON ai_calls(day);
CREATE TABLE IF NOT EXISTS application_events(id INTEGER PRIMARY KEY, session TEXT REFERENCES scan_sessions, stamp TEXT, kind TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS application_settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS baselines(url TEXT PRIMARY KEY, snapshot TEXT, approved TEXT);
INSERT OR IGNORE INTO schema_versions VALUES(1);
PRAGMA user_version=1;
COMMIT;
"""


DOMAIN_VISITS = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS page_visits(
    session TEXT REFERENCES scan_sessions, domain TEXT, url TEXT,
    PRIMARY KEY(session,domain,url));
INSERT OR IGNORE INTO schema_versions VALUES(2);
PRAGMA user_version=2;
COMMIT;
"""

_TRACKING_PARAMETER_NAMES = {
    "fbclid",
    "gclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "_ga",
    "_gl",
    "yclid",
}
_MARKDOWN_LINK = re.compile(r"^\[[^\]]+\]\((https?://[^)]+)\)$", re.IGNORECASE)
_ROOT_DOMAIN_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


@dataclass(frozen=True)
class NormalizedTarget:
    normalized_url: str
    root_domain: str
    url_hash: str
    domain_hash: str
    host: str


def normalize_url(raw_url: str) -> NormalizedTarget | None:
    raw_url = raw_url.strip()
    markdown_link = _MARKDOWN_LINK.fullmatch(raw_url)
    if markdown_link:
        raw_url = markdown_link.group(1)
    if not raw_url:
        return None
    if raw_url.startswith("//"):
        raw_url = "https:" + raw_url
    elif not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", raw_url):
        raw_url = "https://" + raw_url
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme.casefold() not in {"http", "https"} or not parsed.hostname:
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
        port = parsed.port
        host = parsed.hostname.casefold().rstrip(".")
    except ValueError:
        return None
    if not host:
        return None
    try:
        address = ipaddress.ip_address(host)
        host = address.compressed
        root_domain = host
    except ValueError:
        host = host.removeprefix("www.")
        try:
            host = host.encode("idna").decode("ascii").casefold()
        except UnicodeError:
            return None
        extracted = _ROOT_DOMAIN_EXTRACTOR(host)
        root_domain = (
            f"{extracted.domain}.{extracted.suffix}"
            if extracted.domain and extracted.suffix
            else host
        )
    if ":" in host:
        host_for_url = f"[{host}]"
    else:
        host_for_url = host
    netloc = host_for_url + (f":{port}" if port is not None else "")
    path = parsed.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    query = [
        (key, value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if not key.casefold().startswith("utm_") and key.casefold() not in _TRACKING_PARAMETER_NAMES
    ]
    query.sort(key=lambda item: (item[0].casefold(), item[0], item[1]))
    normalized_url = urlunsplit(
        (parsed.scheme.casefold(), netloc, path, urlencode(query, doseq=True), "")
    )
    return NormalizedTarget(
        normalized_url=normalized_url,
        root_domain=root_domain,
        url_hash=hashlib.sha256(normalized_url.encode("utf-8")).hexdigest(),
        domain_hash=hashlib.sha256(root_domain.encode("utf-8")).hexdigest(),
        host=host,
    )


def private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)


def setup_log(config: Settings) -> logging.Logger:
    private_dir(config.logging.directory)
    log = logging.getLogger("zeuskiller")
    log.setLevel(config.logging.level)
    if not log.handlers:
        handler = RotatingFileHandler(
            config.logging.directory / "events.jsonl",
            maxBytes=500000,
            backupCount=3,
            encoding="utf8",
        )
        log.addHandler(handler)
    return log


def event(kind: str, session: str = "", **fields) -> None:
    if not logging.getLogger("zeuskiller").hasHandlers():
        return
    level = (
        logging.WARNING
        if kind in {"page_error", "ai_error", "rate_limit", "render_failed"}
        else logging.INFO
    )
    logging.getLogger("zeuskiller").log(
        level, json.dumps(dict(stamp=now(), session=session, event=kind, **fields))
    )


@contextmanager
def session_lock(path: Path, session: str):
    # A process crash releases the advisory lock; there is no stale timeout race.
    from hashlib import sha256

    lock = path.parent / (sha256(session.encode()).hexdigest() + ".lock")
    with lock.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Sesi ini sedang berjalan") from None
        yield


class Database:
    def __init__(self, conn: aiosqlite.Connection):
        self.conn = conn
        self.lock = asyncio.Lock()
        self.transactions = 0
        self.write_seconds = 0.0

    @asynccontextmanager
    async def transaction(self):
        async with self.lock:
            start = time.monotonic()
            try:
                await self.conn.execute("BEGIN IMMEDIATE")
                yield self.conn
                await self.conn.commit()
                self.transactions += 1
                self.write_seconds += time.monotonic() - start
            except BaseException:
                await self.conn.rollback()
                raise

    async def rows(self, query: str, *args):
        async with self.lock:
            return await self.conn.execute_fetchall(query, args)

    async def write(self, query: str, *args):
        async with self.transaction() as conn:
            cursor = await conn.execute(query, args)
            return cursor.rowcount


@asynccontextmanager
async def database(path: Path) -> AsyncIterator[Database]:
    private_dir(path.parent)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    os.fchmod(fd, 0o600)
    os.close(fd)
    async with aiosqlite.connect(path, isolation_level=None, timeout=15) as conn:
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA foreign_keys=ON")
        await conn.execute("PRAGMA journal_mode=WAL")
        version = next(iter(await conn.execute_fetchall("PRAGMA user_version")))[0]
        if version > 2:
            raise ValueError("Versi basis data lebih baru dari aplikasi")
        if version == 0:
            await conn.executescript(SCHEMA)
        if version < 2:
            await conn.executescript(DOMAIN_VISITS)
        yield Database(conn)


STATE_SCHEMA = """
CREATE TABLE IF NOT EXISTS url_frontier (
    id INTEGER PRIMARY KEY,
    url_hash TEXT NOT NULL UNIQUE,
    domain_hash TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    root_domain TEXT NOT NULL,
    discovery_source TEXT NOT NULL,
    parent_url_id INTEGER REFERENCES url_frontier(id),
    depth INTEGER NOT NULL DEFAULT 0,
    priority_score REAL NOT NULL DEFAULT 0,
    indo_score REAL NOT NULL DEFAULT 0,
    heuristic_score REAL NOT NULL DEFAULT 0,
    matched_tags_json TEXT NOT NULL DEFAULT '[]',
    policy_mode TEXT NOT NULL DEFAULT 'crawl',
    status TEXT NOT NULL DEFAULT 'pending',
    drop_reason TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    next_crawl_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_frontier_ready
    ON url_frontier(status, next_crawl_at, priority_score DESC, id);
CREATE INDEX IF NOT EXISTS idx_frontier_domain_status
    ON url_frontier(domain_hash, status);
CREATE INDEX IF NOT EXISTS idx_frontier_parent ON url_frontier(parent_url_id);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY,
    url_id INTEGER NOT NULL UNIQUE REFERENCES url_frontier(id) ON DELETE CASCADE,
    primary_category TEXT,
    sub_category TEXT,
    is_targeting_indonesia INTEGER NOT NULL DEFAULT 0,
    confidence_score REAL NOT NULL DEFAULT 0,
    detection_method TEXT,
    ai_reasoning TEXT,
    scanned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_scan_results_category
    ON scan_results(primary_category, confidence_score);

CREATE TABLE IF NOT EXISTS forensic_artifacts (
    id INTEGER PRIMARY KEY,
    url_id INTEGER NOT NULL UNIQUE REFERENCES url_frontier(id) ON DELETE CASCADE,
    final_landed_url TEXT,
    http_status INTEGER,
    redirect_chain_json TEXT NOT NULL DEFAULT '[]',
    payment_endpoints_json TEXT NOT NULL DEFAULT '[]',
    contact_handles_json TEXT NOT NULL DEFAULT '[]',
    outbound_links_json TEXT NOT NULL DEFAULT '[]',
    content_fingerprint TEXT,
    screenshot_path TEXT,
    captured_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    raw_html_sha256 TEXT,
    captured_at_utc TEXT,
    replay_curl TEXT,
    theme_fingerprint TEXT,
    cms_or_theme_hints_json TEXT NOT NULL DEFAULT '[]',
    asset_domain_hashes_json TEXT NOT NULL DEFAULT '[]',
    tracker_ids_json TEXT NOT NULL DEFAULT '[]',
    ad_networks_json TEXT NOT NULL DEFAULT '[]',
    tls_cert_sha256 TEXT,
    tls_subject_cn TEXT,
    tls_issuer TEXT,
    tls_not_before TEXT,
    tls_not_after TEXT,
    tls_san_domains_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS domain_intelligence (
    root_domain TEXT PRIMARY KEY,
    a_records_json TEXT DEFAULT '[]',
    aaaa_records_json TEXT DEFAULT '[]',
    cname_records_json TEXT DEFAULT '[]',
    ns_records_json TEXT DEFAULT '[]',
    mx_records_json TEXT DEFAULT '[]',
    passive_subdomains_json TEXT DEFAULT '[]',
    registrar_name TEXT NULL,
    abuse_emails_json TEXT DEFAULT '[]',
    domain_created_at TEXT NULL,
    tls_cert_sha256 TEXT NULL,
    tls_issuer TEXT NULL,
    tls_san_domains_json TEXT DEFAULT '[]',
    enumerated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS takedown_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url_id INTEGER NOT NULL,
    root_domain TEXT NOT NULL,
    takedown_status TEXT NOT NULL CHECK (
        takedown_status IN ('still_active', 'nxdomain_down', 'sinkholed_blocked', 'unreachable')
    ),
    dns_a_records_json TEXT DEFAULT '[]',
    dns_cname_records_json TEXT DEFAULT '[]',
    http_status INTEGER NULL CHECK (http_status IS NULL OR http_status BETWEEN 100 AND 599),
    evidence_note TEXT NULL,
    checked_at_utc TEXT NOT NULL,
    FOREIGN KEY (url_id) REFERENCES url_frontier(id)
);
CREATE INDEX IF NOT EXISTS idx_takedown_checks_url_checked
    ON takedown_checks(url_id, checked_at_utc DESC);

CREATE TABLE IF NOT EXISTS dynamic_keywords (
    id INTEGER PRIMARY KEY,
    keyword TEXT NOT NULL UNIQUE,
    category TEXT,
    discovered_from_url_id INTEGER REFERENCES url_frontier(id),
    hit_count INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'candidate',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_dynamic_keywords_status
    ON dynamic_keywords(status, category);

CREATE TABLE IF NOT EXISTS discovery_history (
    query_hash TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    query_text TEXT NOT NULL,
    urls_found INTEGER NOT NULL DEFAULT 0,
    last_run_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS discovery_dork_history (
    dork TEXT PRIMARY KEY,
    last_used_at TEXT NOT NULL,
    use_count INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_discovery_dork_history_last_used
    ON discovery_dork_history(last_used_at);

CREATE TABLE IF NOT EXISTS discovery_query_keywords (
    keyword TEXT PRIMARY KEY,
    category TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    last_used_at TEXT NOT NULL,
    use_count INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_discovery_query_keywords_last_used
    ON discovery_query_keywords(last_used_at);

CREATE TABLE IF NOT EXISTS syndicate_clusters (
    cluster_id TEXT PRIMARY KEY,
    primary_category TEXT NOT NULL,
    cluster_label TEXT NOT NULL,
    member_count INTEGER NOT NULL DEFAULT 1,
    pivot_payments_json TEXT DEFAULT '[]',
    pivot_contacts_json TEXT DEFAULT '[]',
    pivot_trackers_json TEXT DEFAULT '[]',
    pivot_ad_networks_json TEXT DEFAULT '[]',
    pivot_infra_json TEXT DEFAULT '[]',
    abuse_emails_json TEXT DEFAULT '[]',
    confidence_score REAL NOT NULL DEFAULT 0.0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cluster_members (
    cluster_id TEXT NOT NULL,
    url_id INTEGER NOT NULL UNIQUE,
    root_domain TEXT NOT NULL,
    match_reasons_json TEXT DEFAULT '[]',
    PRIMARY KEY (cluster_id, url_id),
    FOREIGN KEY (cluster_id) REFERENCES syndicate_clusters(cluster_id),
    FOREIGN KEY (url_id) REFERENCES url_frontier(id)
);
"""


class StateStorage:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        private_dir(self.db_path.parent)
        self._reset_incompatible_frontier()
        self.init_schema()

    def init_schema(self) -> None:
        with self._connection() as conn:
            conn.executescript(STATE_SCHEMA)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(forensic_artifacts)")}
            additions = {
                "raw_html_sha256": "TEXT",
                "captured_at_utc": "TEXT",
                "replay_curl": "TEXT",
                "theme_fingerprint": "TEXT",
                "cms_or_theme_hints_json": "TEXT NOT NULL DEFAULT '[]'",
                "asset_domain_hashes_json": "TEXT NOT NULL DEFAULT '[]'",
                "tracker_ids_json": "TEXT NOT NULL DEFAULT '[]'",
                "ad_networks_json": "TEXT NOT NULL DEFAULT '[]'",
                "tls_cert_sha256": "TEXT",
                "tls_subject_cn": "TEXT",
                "tls_issuer": "TEXT",
                "tls_not_before": "TEXT",
                "tls_not_after": "TEXT",
                "tls_san_domains_json": "TEXT NOT NULL DEFAULT '[]'",
            }
            for name, definition in additions.items():
                if name not in columns:
                    conn.execute(f"ALTER TABLE forensic_artifacts ADD COLUMN {name} {definition}")

    @contextmanager
    def _connection(self):
        conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _transaction(self):
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def _reset_incompatible_frontier(self) -> None:
        if not self.db_path.exists():
            return
        with self._connection() as conn:
            table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='url_frontier'"
            ).fetchone()
            if not table:
                return
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(url_frontier)")}
        if "url_hash" in columns:
            return
        backup = self.db_path.with_name(self.db_path.name + ".bak")
        backup_index = 1
        while backup.exists():
            backup = self.db_path.with_name(f"{self.db_path.name}.bak.{backup_index}")
            backup_index += 1
        with sqlite3.connect(self.db_path) as source, sqlite3.connect(backup) as target:
            source.backup(target)
        for sidecar in ("", "-wal", "-shm"):
            candidate = Path(str(self.db_path) + sidecar)
            if candidate.exists():
                candidate.unlink()

    @staticmethod
    def _json(value: Any, default: Any) -> str:
        if value is None:
            value = default
        if isinstance(value, str):
            try:
                json.loads(value)
                return value
            except json.JSONDecodeError:
                pass
        return json.dumps(value, ensure_ascii=False)

    def enqueue_urls(
        self,
        urls: Iterable[str],
        source: str,
        policy: AllowlistPolicy,
        *,
        parent_url_id: int | None = None,
        depth: int = 0,
        priority_score: float = 0,
        indo_score: float = 0,
        heuristic_score: float = 0,
        matched_tags: Any = None,
        max_depth: int = 2,
        max_urls_per_domain: int = 15,
        next_crawl_at: str | None = None,
        matched_tags_json: Any = None,
    ) -> dict[str, int]:
        if matched_tags is not None and matched_tags_json is not None:
            raise ValueError("Gunakan matched_tags atau matched_tags_json, bukan keduanya")
        if matched_tags_json is not None:
            matched_tags = matched_tags_json
        stats = {
            "enqueued": 0,
            "duplicates": 0,
            "ignored_policy": 0,
            "budget_exceeded": 0,
            "artifacts_collected": 0,
        }
        for raw_url in urls:
            target = normalize_url(raw_url)
            if target is None:
                stats["ignored_policy"] += 1
                continue
            with self._transaction() as conn:
                duplicate = conn.execute(
                    "SELECT id FROM url_frontier WHERE url_hash=?", (target.url_hash,)
                ).fetchone()
                if duplicate:
                    stats["duplicates"] += 1
                    continue
                decision = evaluate_domain_policy(target.normalized_url, policy)
                if decision in {"ignore", "editorial_skip", "protected_root_skip"}:
                    stats["ignored_policy"] += 1
                    continue
                if decision == "artifact_only":
                    cursor = conn.execute(
                        """INSERT INTO url_frontier
                           (url_hash,domain_hash,normalized_url,root_domain,discovery_source,
                            parent_url_id,depth,priority_score,indo_score,heuristic_score,
                            matched_tags_json,policy_mode,status)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'completed')""",
                        (
                            target.url_hash,
                            target.domain_hash,
                            target.normalized_url,
                            target.root_domain,
                            source,
                            parent_url_id,
                            depth,
                            priority_score,
                            indo_score,
                            heuristic_score,
                            self._json(matched_tags, []),
                            decision,
                        ),
                    )
                    path = urlsplit(target.normalized_url).path.strip("/")
                    handle = f"{target.host}/{path}" if path else target.host
                    conn.execute(
                        """INSERT INTO forensic_artifacts (url_id,final_landed_url,contact_handles_json)
                           VALUES (?,?,?)""",
                        (
                            cursor.lastrowid,
                            target.normalized_url,
                            self._json([handle], []),
                        ),
                    )
                    stats["artifacts_collected"] += 1
                    continue
                if depth > max_depth:
                    stats["budget_exceeded"] += 1
                    continue
                count = conn.execute(
                    "SELECT COUNT(*) FROM url_frontier WHERE domain_hash=?",
                    (target.domain_hash,),
                ).fetchone()[0]
                if count >= max_urls_per_domain:
                    stats["budget_exceeded"] += 1
                    continue
                boosted_priority = priority_score + (20 if decision == "protected_path_scan" else 0)
                conn.execute(
                    """INSERT INTO url_frontier
                       (url_hash,domain_hash,normalized_url,root_domain,discovery_source,
                        parent_url_id,depth,priority_score,indo_score,heuristic_score,
                        matched_tags_json,policy_mode,next_crawl_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,COALESCE(?,CURRENT_TIMESTAMP))""",
                    (
                        target.url_hash,
                        target.domain_hash,
                        target.normalized_url,
                        target.root_domain,
                        source,
                        parent_url_id,
                        depth,
                        boosted_priority,
                        indo_score,
                        heuristic_score,
                        self._json(matched_tags, []),
                        decision,
                        next_crawl_at,
                    ),
                )
                stats["enqueued"] += 1
        return stats

    def claim_next_batch(self, batch_size: int = 20) -> list[dict[str, Any]]:
        if batch_size <= 0:
            return []
        with self._transaction() as conn:
            rows = conn.execute(
                """SELECT * FROM url_frontier
                   WHERE status='pending' AND next_crawl_at <= CURRENT_TIMESTAMP
                   ORDER BY priority_score DESC, id ASC LIMIT ?""",
                (batch_size,),
            ).fetchall()
            if not rows:
                return []
            ids = [row["id"] for row in rows]
            conn.executemany(
                "UPDATE url_frontier SET status='fetching',updated_at=CURRENT_TIMESTAMP WHERE id=?",
                [(row_id,) for row_id in ids],
            )
            claimed = [dict(row) for row in rows]
            for row in claimed:
                row["status"] = "fetching"
            return claimed

    def update_frontier_state(
        self,
        url_id: int,
        status: str,
        *,
        indo_score: float | None = None,
        heuristic_score: float | None = None,
        matched_tags: Any = None,
        matched_tags_json: Any = None,
        drop_reason: str | None = None,
    ) -> None:
        if matched_tags is not None and matched_tags_json is not None:
            raise ValueError("Gunakan matched_tags atau matched_tags_json, bukan keduanya")
        if matched_tags_json is not None:
            matched_tags = matched_tags_json
        updates: dict[str, Any] = {"status": status, "updated_at": now()}
        if indo_score is not None:
            updates["indo_score"] = indo_score
        if heuristic_score is not None:
            updates["heuristic_score"] = heuristic_score
        if matched_tags is not None:
            updates["matched_tags_json"] = self._json(matched_tags, [])
        if drop_reason is not None:
            updates["drop_reason"] = drop_reason
        assignments = ",".join(f"{key}=?" for key in updates)
        with self._transaction() as conn:
            cursor = conn.execute(
                f"UPDATE url_frontier SET {assignments} WHERE id=?",
                (*updates.values(), url_id),
            )
            if cursor.rowcount == 0:
                raise KeyError(f"Unknown frontier URL id: {url_id}")

    def save_scan_result(
        self,
        url_id: int,
        primary_category: str,
        sub_category: str | None = None,
        is_targeting_indonesia: bool = False,
        confidence_score: float = 0,
        detection_method: str = "",
        ai_reasoning: str | None = None,
    ) -> None:
        with self._transaction() as conn:
            conn.execute(
                """INSERT INTO scan_results
                   (url_id,primary_category,sub_category,is_targeting_indonesia,
                    confidence_score,detection_method,ai_reasoning,scanned_at)
                   VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)
                   ON CONFLICT(url_id) DO UPDATE SET
                    primary_category=excluded.primary_category,
                    sub_category=excluded.sub_category,
                    is_targeting_indonesia=excluded.is_targeting_indonesia,
                    confidence_score=excluded.confidence_score,
                    detection_method=excluded.detection_method,
                    ai_reasoning=excluded.ai_reasoning,
                    scanned_at=CURRENT_TIMESTAMP""",
                (
                    url_id,
                    primary_category,
                    sub_category,
                    int(is_targeting_indonesia),
                    confidence_score,
                    detection_method,
                    ai_reasoning,
                ),
            )
            conn.execute(
                "UPDATE url_frontier SET status='completed',updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (url_id,),
            )

    def save_forensic_artifact(
        self,
        url_id: int,
        final_landed_url: str | None = None,
        http_status: int | None = None,
        redirect_chain_json: Any = None,
        payment_endpoints_json: Any = None,
        contact_handles_json: Any = None,
        outbound_links_json: Any = None,
        content_fingerprint: str | None = None,
        screenshot_path: str | None = None,
        raw_html_sha256: str | None = None,
        captured_at_utc: str | None = None,
        replay_curl: str | None = None,
        technical_fingerprint: Any = None,
    ) -> None:
        def value(source: Any, key: str, default: Any = None) -> Any:
            if isinstance(source, dict):
                return source.get(key, default)
            return getattr(source, key, default) if source is not None else default

        fingerprint = technical_fingerprint
        certificate = value(fingerprint, "tls_cert")
        with self._transaction() as conn:
            conn.execute(
                """INSERT INTO forensic_artifacts
                   (url_id,final_landed_url,http_status,redirect_chain_json,
                    payment_endpoints_json,contact_handles_json,outbound_links_json,
                    content_fingerprint,screenshot_path,captured_at,raw_html_sha256,
                    captured_at_utc,replay_curl,theme_fingerprint,cms_or_theme_hints_json,
                    asset_domain_hashes_json,tracker_ids_json,ad_networks_json,
                    tls_cert_sha256,tls_subject_cn,tls_issuer,tls_not_before,tls_not_after,
                    tls_san_domains_json)
                   VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(url_id) DO UPDATE SET
                    final_landed_url=excluded.final_landed_url,
                    http_status=excluded.http_status,
                    redirect_chain_json=excluded.redirect_chain_json,
                    payment_endpoints_json=excluded.payment_endpoints_json,
                    contact_handles_json=excluded.contact_handles_json,
                    outbound_links_json=excluded.outbound_links_json,
                    content_fingerprint=excluded.content_fingerprint,
                    screenshot_path=excluded.screenshot_path,
                    captured_at=CURRENT_TIMESTAMP,
                    raw_html_sha256=excluded.raw_html_sha256,
                    captured_at_utc=excluded.captured_at_utc,
                    replay_curl=excluded.replay_curl,
                    theme_fingerprint=excluded.theme_fingerprint,
                    cms_or_theme_hints_json=excluded.cms_or_theme_hints_json,
                    asset_domain_hashes_json=excluded.asset_domain_hashes_json,
                    tracker_ids_json=excluded.tracker_ids_json,
                    ad_networks_json=excluded.ad_networks_json,
                    tls_cert_sha256=excluded.tls_cert_sha256,
                    tls_subject_cn=excluded.tls_subject_cn,
                    tls_issuer=excluded.tls_issuer,
                    tls_not_before=excluded.tls_not_before,
                    tls_not_after=excluded.tls_not_after,
                    tls_san_domains_json=excluded.tls_san_domains_json""",
                (
                    url_id,
                    final_landed_url,
                    http_status,
                    self._json(redirect_chain_json, []),
                    self._json(payment_endpoints_json, []),
                    self._json(contact_handles_json, []),
                    self._json(outbound_links_json, []),
                    content_fingerprint,
                    screenshot_path,
                    raw_html_sha256,
                    captured_at_utc,
                    replay_curl,
                    value(fingerprint, "theme_fingerprint"),
                    self._json(value(fingerprint, "cms_or_theme_hints"), []),
                    self._json(value(fingerprint, "asset_domain_hashes"), []),
                    self._json(value(fingerprint, "tracker_ids"), []),
                    self._json(value(fingerprint, "ad_networks"), []),
                    value(certificate, "cert_sha256"),
                    value(certificate, "subject_cn"),
                    value(certificate, "issuer"),
                    value(certificate, "not_before"),
                    value(certificate, "not_after"),
                    self._json(value(certificate, "san_domains"), []),
                ),
            )

    def save_domain_intelligence(
        self,
        intelligence: Any,
        *,
        tls_cert_sha256: str | None = None,
        tls_issuer: str | None = None,
        tls_san_domains: Any = None,
    ) -> None:
        def value(key: str, default: Any = None) -> Any:
            if isinstance(intelligence, dict):
                return intelligence.get(key, default)
            return getattr(intelligence, key, default)

        root_domain = value("root_domain")
        enumerated_at_utc = value("enumerated_at_utc")
        if not isinstance(root_domain, str) or not root_domain.strip():
            raise ValueError("Domain intelligence memerlukan root_domain")
        if not isinstance(enumerated_at_utc, str) or not enumerated_at_utc:
            raise ValueError("Domain intelligence memerlukan enumerated_at_utc")
        with self._transaction() as conn:
            conn.execute(
                """INSERT INTO domain_intelligence
                   (root_domain,a_records_json,aaaa_records_json,cname_records_json,
                    ns_records_json,mx_records_json,passive_subdomains_json,registrar_name,
                    abuse_emails_json,domain_created_at,tls_cert_sha256,tls_issuer,
                    tls_san_domains_json,enumerated_at_utc)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(root_domain) DO UPDATE SET
                    a_records_json=excluded.a_records_json,
                    aaaa_records_json=excluded.aaaa_records_json,
                    cname_records_json=excluded.cname_records_json,
                    ns_records_json=excluded.ns_records_json,
                    mx_records_json=excluded.mx_records_json,
                    passive_subdomains_json=excluded.passive_subdomains_json,
                    registrar_name=excluded.registrar_name,
                    abuse_emails_json=excluded.abuse_emails_json,
                    domain_created_at=excluded.domain_created_at,
                    tls_cert_sha256=excluded.tls_cert_sha256,
                    tls_issuer=excluded.tls_issuer,
                    tls_san_domains_json=excluded.tls_san_domains_json,
                    enumerated_at_utc=excluded.enumerated_at_utc""",
                (
                    root_domain,
                    self._json(value("a_records"), []),
                    self._json(value("aaaa_records"), []),
                    self._json(value("cname_records"), []),
                    self._json(value("ns_records"), []),
                    self._json(value("mx_records"), []),
                    self._json(value("passive_subdomains"), []),
                    value("registrar_name"),
                    self._json(value("abuse_emails"), []),
                    value("domain_created_at"),
                    tls_cert_sha256,
                    tls_issuer,
                    self._json(tls_san_domains, []),
                    enumerated_at_utc,
                ),
            )

    def save_takedown_check(
        self,
        url_id: int,
        takedown_status: str,
        *,
        dns_a_records: list[str] | None = None,
        dns_cname_records: list[str] | None = None,
        http_status: int | None = None,
        evidence_note: str | None = None,
        checked_at_utc: str | None = None,
    ) -> int:
        allowed_statuses = {
            "still_active",
            "nxdomain_down",
            "sinkholed_blocked",
            "unreachable",
        }
        if takedown_status not in allowed_statuses:
            raise ValueError("Invalid takedown status")
        if http_status is not None and not 100 <= http_status <= 599:
            raise ValueError("HTTP status must be between 100 and 599")
        for records in (dns_a_records, dns_cname_records):
            if records is not None and (
                len(records) > 100
                or any(
                    not isinstance(record, str) or not record or len(record) > 253
                    for record in records
                )
            ):
                raise ValueError("DNS records must be bounded, non-empty strings")
        if evidence_note is not None and len(evidence_note) > 2000:
            raise ValueError("Evidence note exceeds 2000 characters")

        stamp = checked_at_utc or now()
        try:
            parsed_stamp = datetime.fromisoformat(stamp)
        except ValueError:
            raise ValueError("Check timestamp must be ISO 8601 UTC") from None
        if parsed_stamp.utcoffset() != timedelta(0):
            raise ValueError("Check timestamp must be ISO 8601 UTC")

        with self._transaction() as conn:
            target = conn.execute(
                "SELECT root_domain FROM url_frontier WHERE id=?", (url_id,)
            ).fetchone()
            if target is None:
                raise KeyError(f"Unknown frontier URL id: {url_id}")
            cursor = conn.execute(
                """INSERT INTO takedown_checks
                   (url_id,root_domain,takedown_status,dns_a_records_json,
                    dns_cname_records_json,http_status,evidence_note,checked_at_utc)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    url_id,
                    target["root_domain"],
                    takedown_status,
                    self._json(dns_a_records, []),
                    self._json(dns_cname_records, []),
                    http_status,
                    evidence_note,
                    stamp,
                ),
            )
            return int(cursor.lastrowid)

    def upsert_dynamic_keywords(
        self,
        keywords: str | Iterable[str],
        category: str,
        discovered_from_url_id: int | None = None,
        promote_threshold: int = 3,
    ) -> int:
        if promote_threshold < 1:
            raise ValueError("promote_threshold harus minimal 1")
        if isinstance(keywords, str):
            keywords = [keywords]
        saved = 0
        with self._transaction() as conn:
            for raw_keyword in keywords:
                keyword = raw_keyword.strip().casefold()
                if not keyword:
                    continue
                conn.execute(
                    """INSERT INTO dynamic_keywords
                       (keyword,category,discovered_from_url_id,hit_count,status)
                       VALUES (?,?,?,1,?)
                       ON CONFLICT(keyword) DO UPDATE SET
                        category=excluded.category,
                        discovered_from_url_id=COALESCE(
                            excluded.discovered_from_url_id,
                            dynamic_keywords.discovered_from_url_id
                        ),
                        hit_count=dynamic_keywords.hit_count+1,
                        status=CASE
                            WHEN dynamic_keywords.status='candidate'
                             AND dynamic_keywords.hit_count+1 >= ?
                            THEN 'active_dork'
                            ELSE dynamic_keywords.status
                        END""",
                    (
                        keyword,
                        category,
                        discovered_from_url_id,
                        "active_dork" if promote_threshold == 1 else "candidate",
                        promote_threshold,
                    ),
                )
                saved += 1
        return saved

    def get_cluster_evidence(self) -> list[dict[str, Any]]:
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT
                       f.id AS url_id,
                       f.root_domain,
                       sr.primary_category,
                       sr.confidence_score AS scan_confidence,
                       fa.payment_endpoints_json,
                       fa.contact_handles_json,
                       fa.theme_fingerprint,
                       fa.asset_domain_hashes_json,
                       fa.tracker_ids_json,
                       fa.ad_networks_json,
                       fa.tls_cert_sha256 AS artifact_tls_cert_sha256,
                       fa.tls_san_domains_json AS artifact_tls_san_domains_json,
                       di.a_records_json,
                       di.aaaa_records_json,
                       di.cname_records_json,
                       di.ns_records_json,
                       di.mx_records_json,
                       di.abuse_emails_json,
                       di.tls_cert_sha256 AS domain_tls_cert_sha256,
                       di.tls_san_domains_json AS domain_tls_san_domains_json
                   FROM url_frontier AS f
                   LEFT JOIN scan_results AS sr ON sr.url_id=f.id
                   LEFT JOIN forensic_artifacts AS fa ON fa.url_id=f.id
                   LEFT JOIN domain_intelligence AS di ON di.root_domain=f.root_domain
                   WHERE fa.url_id IS NOT NULL OR di.root_domain IS NOT NULL
                   ORDER BY f.root_domain, f.id"""
            ).fetchall()
            return [dict(row) for row in rows]

    def save_syndicate_clusters(self, clusters: Iterable[Any]) -> dict[str, int]:
        def value(item: Any, key: str, default: Any = None) -> Any:
            if isinstance(item, dict):
                return item.get(key, default)
            return getattr(item, key, default)

        prepared: list[tuple[Any, list[Any]]] = []
        member_ids: set[int] = set()
        for cluster in clusters:
            members = list(value(cluster, "members", []))
            confidence = value(cluster, "confidence_score", 0.0)
            if (
                not value(cluster, "cluster_id")
                or not value(cluster, "primary_category")
                or not value(cluster, "cluster_label")
                or not members
                or isinstance(confidence, bool)
                or not isinstance(confidence, (int, float))
                or not 0 <= confidence <= 1
            ):
                raise ValueError("Rekaman klaster tidak valid")
            for member in members:
                url_id = value(member, "url_id")
                root_domain = value(member, "root_domain")
                if (
                    not isinstance(url_id, int)
                    or isinstance(url_id, bool)
                    or not isinstance(root_domain, str)
                    or not root_domain
                    or url_id in member_ids
                ):
                    raise ValueError("Anggota klaster tidak valid atau duplikat")
                member_ids.add(url_id)
            prepared.append((cluster, members))

        with self._transaction() as conn:
            conn.execute("DELETE FROM cluster_members")
            conn.execute("DELETE FROM syndicate_clusters")
            for cluster, members in prepared:
                conn.execute(
                    """INSERT INTO syndicate_clusters
                       (cluster_id,primary_category,cluster_label,member_count,
                        pivot_payments_json,pivot_contacts_json,pivot_trackers_json,
                        pivot_ad_networks_json,pivot_infra_json,abuse_emails_json,
                        confidence_score,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
                    (
                        value(cluster, "cluster_id"),
                        value(cluster, "primary_category"),
                        value(cluster, "cluster_label"),
                        len(members),
                        self._json(value(cluster, "pivot_payments"), []),
                        self._json(value(cluster, "pivot_contacts"), []),
                        self._json(value(cluster, "pivot_trackers"), []),
                        self._json(value(cluster, "pivot_ad_networks"), []),
                        self._json(value(cluster, "pivot_infra"), []),
                        self._json(value(cluster, "abuse_emails"), []),
                        float(value(cluster, "confidence_score", 0.0)),
                    ),
                )
                for member in members:
                    conn.execute(
                        """INSERT INTO cluster_members
                           (cluster_id,url_id,root_domain,match_reasons_json)
                           VALUES (?,?,?,?)""",
                        (
                            value(cluster, "cluster_id"),
                            value(member, "url_id"),
                            value(member, "root_domain"),
                            self._json(value(member, "match_reasons"), []),
                        ),
                    )
        return {"clusters_saved": len(prepared), "members_saved": len(member_ids)}

    def save_clusters(self, clusters: Iterable[Any]) -> dict[str, int]:
        return self.save_syndicate_clusters(clusters)

    @staticmethod
    def _discovery_term(value: str, label: str) -> str:
        normalized = " ".join(value.split()).casefold()
        if not normalized or len(normalized) > 500:
            raise ValueError(f"{label} harus berisi 1..500 karakter")
        return normalized

    def dork_in_cooldown(
        self,
        dork: str,
        cooldown_hours: float,
        as_of: str | None = None,
    ) -> bool:
        if cooldown_hours < 0:
            raise ValueError("cooldown_hours tidak boleh negatif")
        normalized = self._discovery_term(dork, "Dork")
        current = datetime.fromisoformat(as_of) if as_of else datetime.now(UTC)
        with self._connection() as conn:
            row = conn.execute(
                "SELECT last_used_at FROM discovery_dork_history WHERE dork=?",
                (normalized,),
            ).fetchone()
        if row is None:
            return False
        last_used = datetime.fromisoformat(row["last_used_at"])
        if last_used.tzinfo is None:
            last_used = last_used.replace(tzinfo=UTC)
        if current.tzinfo is None:
            current = current.replace(tzinfo=UTC)
        return current - last_used < timedelta(hours=cooldown_hours)

    def record_dork_use(self, dork: str, used_at: str | None = None) -> None:
        normalized = self._discovery_term(dork, "Dork")
        stamp = used_at or now()
        datetime.fromisoformat(stamp)
        with self._transaction() as conn:
            conn.execute(
                """INSERT INTO discovery_dork_history(dork,last_used_at)
                   VALUES(?,?)
                   ON CONFLICT(dork) DO UPDATE SET
                    last_used_at=excluded.last_used_at,
                    use_count=discovery_dork_history.use_count+1""",
                (normalized, stamp),
            )

    def record_query_keyword(
        self,
        keyword: str,
        category: str = "",
        source: str = "",
        used_at: str | None = None,
    ) -> None:
        normalized = self._discovery_term(keyword, "Keyword")
        stamp = used_at or now()
        datetime.fromisoformat(stamp)
        with self._transaction() as conn:
            conn.execute(
                """INSERT INTO discovery_query_keywords
                   (keyword,category,source,last_used_at)
                   VALUES(?,?,?,?)
                   ON CONFLICT(keyword) DO UPDATE SET
                    category=excluded.category,
                    source=excluded.source,
                    last_used_at=excluded.last_used_at,
                    use_count=discovery_query_keywords.use_count+1""",
                (normalized, category.strip()[:80], source.strip()[:80], stamp),
            )

    def query_keyword_in_cooldown(
        self,
        keyword: str,
        cooldown_hours: float,
        as_of: str | None = None,
    ) -> bool:
        if cooldown_hours < 0:
            raise ValueError("cooldown_hours tidak boleh negatif")
        normalized = self._discovery_term(keyword, "Keyword")
        current = datetime.fromisoformat(as_of) if as_of else datetime.now(UTC)
        with self._connection() as conn:
            row = conn.execute(
                "SELECT last_used_at FROM discovery_query_keywords WHERE keyword=?",
                (normalized,),
            ).fetchone()
        if row is None:
            return False
        last_used = datetime.fromisoformat(row["last_used_at"])
        if last_used.tzinfo is None:
            last_used = last_used.replace(tzinfo=UTC)
        if current.tzinfo is None:
            current = current.replace(tzinfo=UTC)
        return current - last_used < timedelta(hours=cooldown_hours)

    def get_query_keywords(
        self,
        limit: int = 100,
        category: str | None = None,
    ) -> list[str]:
        if not 1 <= limit <= 10000:
            raise ValueError("limit harus 1..10000")
        with self._connection() as conn:
            if category is None:
                rows = conn.execute(
                    """SELECT keyword FROM discovery_query_keywords
                       ORDER BY last_used_at DESC,keyword LIMIT ?""",
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT keyword FROM discovery_query_keywords WHERE category=?
                       ORDER BY last_used_at DESC,keyword LIMIT ?""",
                    (category.strip()[:80], limit),
                ).fetchall()
        return [str(row["keyword"]) for row in rows]

    def get_frontier_stats(self) -> dict[str, int]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT status,COUNT(*) AS count FROM url_frontier GROUP BY status"
            ).fetchall()
        return {str(row["status"]): int(row["count"]) for row in rows}
