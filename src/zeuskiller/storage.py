from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, contextmanager
from logging.handlers import RotatingFileHandler
from pathlib import Path

import aiosqlite

from .config import Settings, now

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
