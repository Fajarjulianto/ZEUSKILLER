from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import signal
import sqlite3
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from urllib.parse import urlsplit

import httpx

from .ai import AIProvider, Classifier, CompatibleProvider, MockProvider
from .competition import during_event
from .config import Crawler, Settings, now
from .crawler import Fetcher, FetchError
from .detection import Decision, Engine
from .discovery import Candidate, DiscoveryProvider, Records, ingest
from .extraction import Page, extract
from .fixtures import fixture_response
from .security import PolicyError, domain, hostname
from .storage import Database, event, session_lock


class BudgetReached(Exception):
    pass


async def new_session(
    db: Database,
    cfg: Settings,
    provider: DiscoveryProvider | None,
    hosts: list[str],
    budget: int,
    profile: str,
    mode: str,
    ai: bool,
) -> str:
    scope = {hostname(h) for h in hosts}
    if not scope or len(scope) > 500 or not 1 <= budget <= 100000:
        raise ValueError("Tentukan --scope host dan --budget 1..100000")
    sid = uuid.uuid4().hex
    await db.write(
        "INSERT INTO scan_sessions(id,created,mode,profile,scope,budget,ai_enabled,state) VALUES(?,?,?,?,?,?,?,'PREPARING')",
        sid,
        now(),
        mode,
        profile,
        json.dumps(sorted(scope)),
        budget,
        ai,
    )
    try:
        if provider:
            counts = await ingest(
                db,
                provider,
                cfg.crawler.max_candidates,
                scope,
                sid,
                per_domain=cfg.crawler.max_pages_per_domain,
            )
        else:
            markers = ",".join("?" for _ in scope)
            amount = await db.write(
                f"""INSERT INTO scan_jobs(session,url)
                SELECT ?,id FROM (SELECT id,row_number() OVER(PARTITION BY host ORDER BY id) n
                FROM urls WHERE host IN ({markers})) WHERE n<=? ORDER BY id LIMIT ?""",
                sid,
                *scope,
                cfg.crawler.max_pages_per_domain,
                cfg.crawler.max_candidates,
            )
            counts = {"seen": amount, "accepted": amount, "duplicate": 0, "rejected": 0}
        async with db.transaction() as c:
            await c.execute(
                "INSERT INTO application_events(session,stamp,kind,detail) VALUES(?,?,?,?)",
                (sid, now(), "discovery", json.dumps(counts)),
            )
            await c.execute(
                "INSERT INTO application_settings VALUES(?,?)",
                ("crawler:" + sid, cfg.crawler.model_dump_json()),
            )
            await c.execute("INSERT INTO checkpoints VALUES(?,?,0)", (sid, now()))
            await c.execute("UPDATE scan_sessions SET state='QUEUED' WHERE id=?", (sid,))
    except BaseException:
        await db.write("UPDATE scan_sessions SET state='IMPORT_FAILED' WHERE id=?", sid)
        raise
    return sid


async def save_result(db: Database, job: int, page: Page, result: Decision, ai_pending: bool):
    final = (
        "AI_PENDING"
        if ai_pending
        else "PENDING_REVIEW"
        if result.requires_human_review
        else "COMPLETED"
    )
    async with db.transaction() as c:
        dup = await c.execute_fetchall(
            "SELECT job FROM scan_results WHERE hash=? OR (final=? AND job IN (SELECT id FROM scan_jobs WHERE session=(SELECT session FROM scan_jobs WHERE id=?))) ORDER BY job LIMIT 1",
            (page.hash, page.final, job),
        )
        await c.execute(
            "INSERT INTO scan_results VALUES(?,?,?,?,?,?,?)",
            (
                job,
                page.final,
                page.hash,
                page.status,
                page.duration,
                page.stamp,
                dup[0][0] if dup else None,
            ),
        )
        await c.execute(
            "INSERT INTO classifications VALUES(?,?,?,?,NULL)",
            (job, result.category, result.score, json.dumps(result.record(), ensure_ascii=False)),
        )
        await c.executemany(
            "INSERT INTO matched_rules VALUES(?,?,?)",
            [(job, m.id, json.dumps(asdict(m), ensure_ascii=False)) for m in result.matches],
        )
        await c.execute(
            "INSERT INTO evidence VALUES(?,?)", (job, json.dumps(asdict(page), ensure_ascii=False))
        )
        if result.requires_human_review:
            await c.execute("INSERT INTO findings(id) VALUES(?)", (job,))
        await c.execute("UPDATE scan_jobs SET state=? WHERE id=?", (final, job))
        await c.execute(
            "UPDATE checkpoints SET stamp=?,finished=finished+1 WHERE session=(SELECT session FROM scan_jobs WHERE id=?)",
            (now(), job),
        )


async def scan(
    db: Database,
    cfg: Settings,
    sid: str,
    wire: httpx.AsyncBaseTransport | None = None,
    monitor: Callable[[Database, str], Awaitable[None]] | None = None,
    extra_budget: int = 0,
    extra_seconds: int = 0,
) -> str:
    with session_lock(cfg.storage.database, sid):
        sessions = await db.rows("SELECT * FROM scan_sessions WHERE id=?", sid)
        if not sessions or sessions[0]["state"] in {"PREPARING", "IMPORT_FAILED"}:
            raise ValueError("Sesi tidak ditemukan atau impor belum lengkap")
        session = sessions[0]
        if not 0 <= extra_budget <= 100000 - session["budget"]:
            raise ValueError("Tambahan anggaran di luar batas")
        scope = set(json.loads(session["scope"]))
        demo = session["mode"] == "fixture"
        if demo:
            wire = httpx.MockTransport(fixture_response)
        if wire is None and os.geteuid() == 0:
            raise ValueError("Jalankan crawler sebagai pengguna biasa")
        crawler = cfg.crawler
        if session["mode"] == "competition" and not during_event():
            raise ValueError("Di luar periode pengumpulan kompetisi")
        if session["mode"] in {"live", "competition"}:
            policy = await db.rows(
                "SELECT value FROM application_settings WHERE key=?", "crawler:" + sid
            )
            if policy:
                crawler = Crawler.model_validate_json(policy[0][0])
        if not 0 <= extra_seconds <= 86400 - crawler.max_seconds:
            raise ValueError("Tambahan durasi di luar batas")
        if crawler.max_depth > 1 and not importlib.util.find_spec("scrapy"):
            raise ValueError("Pemindaian multi-halaman memerlukan uv sync --extra crawl")
        if cfg.detection.near_duplicate_threshold and not importlib.util.find_spec("rapidfuzz"):
            raise ValueError("Kemiripan teks memerlukan uv sync --extra similarity")
        if extra_budget:
            await db.write("UPDATE scan_sessions SET budget=budget+? WHERE id=?", extra_budget, sid)
        if extra_seconds:
            crawler = crawler.model_copy(
                update={"max_seconds": crawler.max_seconds + extra_seconds}
            )
            await db.write(
                "INSERT OR REPLACE INTO application_settings VALUES(?,?)",
                "crawler:" + sid,
                crawler.model_dump_json(),
            )
        if demo:
            crawler = crawler.model_copy(update={"per_domain_delay": 0})

        async def reserve():
            if session["mode"] == "competition" and not during_event():
                raise PolicyError("periode_kompetisi_berakhir")
            if not await db.write(
                "UPDATE scan_sessions SET requests=requests+1 WHERE id=? AND requests<budget", sid
            ):
                raise BudgetReached

        async def cool(key: str, until: float):
            await db.write(
                "INSERT OR REPLACE INTO application_settings VALUES(?,?)", "cool:" + key, str(until)
            )

        async def admit(url: str):
            key = domain(url)
            async with db.transaction() as c:
                if await c.execute_fetchall(
                    "SELECT 1 FROM page_visits WHERE session=? AND domain=? AND url=?",
                    (sid, key, url),
                ):
                    return
                counted = await c.execute(
                    """INSERT INTO page_visits SELECT ?,?,? WHERE
                    (SELECT count(*) FROM page_visits WHERE session=? AND domain=?)<?""",
                    (sid, key, url, sid, key, crawler.max_pages_per_domain),
                )
                if not counted.rowcount:
                    raise PolicyError("batas_halaman_domain")

        fetcher = Fetcher(crawler, scope, reserve, wire, sid, cool, admit)
        engine = Engine(cfg.detection)
        ai_queue: asyncio.Queue[int | None] = asyncio.Queue(cfg.ai.max_concurrency * 2)
        queue: asyncio.Queue[int | None] = asyncio.Queue(crawler.workers * 2)
        budget_hit = asyncio.Event()
        async with fetcher, httpx.AsyncClient(trust_env=False, timeout=cfg.ai.timeout) as client:
            classifier = None
            if session["ai_enabled"]:
                try:
                    provider: AIProvider = (
                        MockProvider()
                        if cfg.ai.provider == "mock"
                        else CompatibleProvider(cfg.ai, client)
                    )
                    # Fixture/demo mode never transmits data externally.
                    if not demo or cfg.ai.provider == "mock":
                        classifier = Classifier(db, sid, cfg.ai, provider)
                except ValueError:
                    event("ai_unconfigured", sid, component="ai")
            for row in await db.rows(
                "SELECT key,value FROM application_settings WHERE key LIKE 'cool:%'"
            ):
                until = float(row["value"]) - time.time()
                if until > 0:
                    fetcher.next_request[row["key"][5:]] = time.monotonic() + until
            render_queue: asyncio.Queue = asyncio.Queue(2)

            async def finish(job, row, response, page):
                await db.write("UPDATE scan_jobs SET state='EXTRACTED' WHERE id=?", job)
                base = await db.rows(
                    "SELECT snapshot FROM baselines WHERE url=?", row["normalized"]
                )
                decision = engine.classify(page, json.loads(base[0][0]) if base else None)
                await db.write("UPDATE scan_jobs SET state='FILTERED' WHERE id=?", job)
                if row["depth"] < crawler.max_depth:
                    from scrapy.http import HtmlResponse
                    from scrapy.linkextractors import LinkExtractor

                    links = LinkExtractor().extract_links(
                        HtmlResponse(url=page.final, body=response.body, encoding="utf8")
                    )
                    candidates = Records(Candidate(link.url, "link", page.final) for link in links)
                    await ingest(
                        db,
                        candidates,
                        crawler.max_candidates,
                        scope,
                        sid,
                        row["depth"] + 1,
                        crawler.max_pages_per_domain,
                    )
                await db.write("UPDATE scan_jobs SET state='ANALYZED' WHERE id=?", job)
                pending = bool(
                    classifier
                    and decision.category == "UNKNOWN"
                    and decision.matches
                    and len(page.text) >= 32
                )
                if cfg.detection.near_duplicate_threshold and len(page.text) >= 80:
                    from rapidfuzz.fuzz import ratio

                    peers = await db.rows(
                        """SELECT e.job,json_extract(e.document,'$.text') text FROM
                        scan_jobs j JOIN urls u ON u.id=j.url JOIN evidence e ON e.job=j.id
                        WHERE u.host=? AND j.session=? ORDER BY j.id DESC LIMIT 32""",
                        urlsplit(page.final).hostname,
                        sid,
                    )
                    for peer in peers:
                        if ratio(
                            page.text,
                            peer["text"],
                            score_cutoff=cfg.detection.near_duplicate_threshold,
                        ):
                            page.near_duplicate_of = peer["job"]
                            break
                await save_result(db, job, page, decision, pending)
                if pending:
                    await ai_queue.put(job)

            async def page_failed(job, row, exc):
                code = (
                    str(exc) if isinstance(exc, (FetchError, PolicyError)) else type(exc).__name__
                )
                state = "SKIPPED" if isinstance(exc, PolicyError) else "FAILED"
                async with db.transaction() as c:
                    await c.execute(
                        "UPDATE scan_jobs SET state=?,error=? WHERE id=?", (state, code, job)
                    )
                    await c.execute(
                        "INSERT INTO scan_results VALUES(?,?,NULL,?,NULL,?,NULL)",
                        (job, row["normalized"], getattr(exc, "status", 0), now()),
                    )
                    await c.execute(
                        "INSERT INTO classifications VALUES(?,? ,0,?,NULL)",
                        (
                            job,
                            "UNKNOWN" if state == "SKIPPED" else "UNREACHABLE",
                            json.dumps({"explanation": code}),
                        ),
                    )
                event("page_error", sid, component="crawler", job=job, error=code)

            async def browser_worker():
                from .render import render

                while (item := await render_queue.get()) is not None:
                    job, row, response, page = item
                    try:
                        rendered = await render(response, cfg.browser.timeout)
                        if rendered:
                            enhanced = extract(row["original"], rendered)
                            enhanced.rendered_hash = enhanced.hash
                            enhanced.hash = page.hash
                            enhanced.length = page.length
                            page = enhanced
                    except (ValueError, OSError):
                        event("render_failed", sid, component="browser")
                    try:
                        await finish(job, row, response, page)
                    except sqlite3.Error:
                        raise
                    except Exception as exc:  # noqa: BLE001 - isolate a single untrusted document
                        await page_failed(job, row, exc)
                    finally:
                        render_queue.task_done()

            async def process(job: int):
                row = (
                    await db.rows(
                        "SELECT u.normalized,u.original,j.depth FROM scan_jobs j JOIN urls u ON j.url=u.id WHERE j.id=?",
                        job,
                    )
                )[0]
                await db.write("UPDATE scan_jobs SET state='FETCHING' WHERE id=?", job)
                try:
                    response = await fetcher.fetch(row["normalized"])
                    await db.write("UPDATE scan_jobs SET state='FETCHED' WHERE id=?", job)
                    page = extract(row["original"], response)
                    if (
                        cfg.browser.enabled
                        and len(page.text) < 40
                        and not demo
                        and not render_queue.full()
                    ):
                        await render_queue.put((job, row, response, page))
                    else:
                        await finish(job, row, response, page)
                except BudgetReached:
                    budget_hit.set()
                    await db.write("UPDATE scan_jobs SET state='QUEUED' WHERE id=?", job)
                except sqlite3.Error:
                    raise
                except Exception as exc:  # noqa: BLE001 - isolate a single untrusted document
                    await page_failed(job, row, exc)

            async def worker():
                while (job := await queue.get()) is not None:
                    if not budget_hit.is_set():
                        await process(job)

            async def ai_worker():
                while (job := await ai_queue.get()) is not None:
                    record = (await db.rows("SELECT document FROM evidence WHERE job=?", job))[0]
                    evidence = json.loads(record[0])
                    opinion = (
                        await classifier.classify(evidence["hash"], evidence["text"])
                        if classifier
                        else None
                    )
                    flagged = bool(
                        opinion and opinion["opinion"]["category"].startswith("SUSPECTED")
                    )
                    async with db.transaction() as c:
                        await c.execute(
                            "UPDATE classifications SET ai=? WHERE job=?",
                            (json.dumps(opinion) if opinion else None, job),
                        )
                        if flagged:
                            await c.execute("INSERT OR IGNORE INTO findings(id) VALUES(?)", (job,))
                        await c.execute(
                            "UPDATE scan_jobs SET state=? WHERE id=?",
                            ("PENDING_REVIEW" if flagged else "COMPLETED", job),
                        )

            async def run_workers():
                async with asyncio.TaskGroup() as group:
                    browser_worker_task = group.create_task(browser_worker())
                    ais = [group.create_task(ai_worker()) for _ in range(cfg.ai.max_concurrency)]
                    cursor = 0
                    while batch := await db.rows(
                        "SELECT id FROM scan_jobs WHERE session=? AND state='AI_PENDING' AND id>? ORDER BY id LIMIT 32",
                        sid,
                        cursor,
                    ):
                        for item in batch:
                            cursor = item[0]
                            await ai_queue.put(cursor)
                    # Drain each bounded page of jobs before selecting newly discovered links.
                    cursor = 0
                    while not budget_hit.is_set():
                        batch = await db.rows(
                            "SELECT id FROM scan_jobs WHERE session=? AND state='QUEUED' AND id>? ORDER BY id LIMIT ?",
                            sid,
                            cursor,
                            crawler.workers * 8,
                        )
                        if not batch:
                            break
                        workers = [group.create_task(worker()) for _ in range(crawler.workers)]
                        for item in batch:
                            cursor = item[0]
                            await queue.put(cursor)
                        for _ in workers:
                            await queue.put(None)
                        await asyncio.gather(*workers)
                        await render_queue.join()
                    await render_queue.put(None)
                    await browser_worker_task
                    for _ in ais:
                        await ai_queue.put(None)

            await db.write(
                "UPDATE scan_jobs SET state='QUEUED' WHERE session=? AND state IN ('FETCHING','FETCHED','EXTRACTED','FILTERED','ANALYZED','CANCELLED')",
                sid,
            )
            await db.write("UPDATE scan_sessions SET state='RUNNING' WHERE id=?", sid)
            started = time.monotonic()
            runner = asyncio.create_task(run_workers())
            loop = asyncio.get_running_loop()
            previous = signal.getsignal(signal.SIGTERM)
            loop.add_signal_handler(signal.SIGTERM, runner.cancel)

            async def heartbeat():
                while True:
                    if monitor:
                        await monitor(db, sid)
                    async with db.transaction() as c:
                        await c.execute(
                            "UPDATE checkpoints SET stamp=? WHERE session=?", (now(), sid)
                        )
                        await c.execute(
                            "UPDATE scan_sessions SET seconds=? WHERE id=?",
                            (session["seconds"] + time.monotonic() - started, sid),
                        )
                    await asyncio.sleep(
                        min(cfg.storage.checkpoint_interval, 2)
                        if monitor
                        else cfg.storage.checkpoint_interval
                    )

            ticker = asyncio.create_task(heartbeat())
            state = "INTERRUPTED"
            try:
                async with asyncio.timeout(max(0, crawler.max_seconds - session["seconds"])):
                    await runner
                state = "BUDGET_PAUSED" if budget_hit.is_set() else "COMPLETED"
            except TimeoutError:
                state = "TIME_PAUSED"
            finally:
                loop.remove_signal_handler(signal.SIGTERM)
                signal.signal(signal.SIGTERM, previous)
                ticker.cancel()
                await asyncio.gather(ticker, return_exceptions=True)
                async with db.transaction() as c:
                    await c.execute(
                        "UPDATE scan_sessions SET state=?,seconds=? WHERE id=?",
                        (state, session["seconds"] + time.monotonic() - started, sid),
                    )
                    await c.execute("UPDATE checkpoints SET stamp=? WHERE session=?", (now(), sid))
                event("scan_end", sid, component="pipeline", state=state)
            return state
