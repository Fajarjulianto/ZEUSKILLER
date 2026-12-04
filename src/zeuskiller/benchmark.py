"""Loopback-only benchmark; transport injection is never exposed by the scan CLI."""

from __future__ import annotations

import asyncio
import json
import math
import statistics
import tempfile
import time
from pathlib import Path

import httpx
import psutil

from .ai import MockProvider
from .config import DATA, Settings, now
from .crawler import Response
from .detection import Engine
from .discovery import Candidate, Records, mock_records
from .extraction import extract
from .pipeline import new_session, scan
from .storage import database


class LoopbackTransport(httpx.AsyncBaseTransport):
    def __init__(self, port: int):
        self.port = port
        self.inner = httpx.AsyncHTTPTransport(trust_env=False)

    async def handle_async_request(self, request: httpx.Request):
        if request.url.host != "bench.example":
            raise ValueError("Host benchmark salah")
        request.url = request.url.copy_with(host="127.0.0.1", port=self.port)
        return await self.inner.handle_async_request(request)

    async def aclose(self):
        await self.inner.aclose()


async def benchmark(cfg: Settings, pages: int, workers: int) -> dict:
    if not 1 <= pages <= 10000 or not 1 <= workers <= 32:
        raise ValueError("Halaman 1..10000, worker 1..32")
    seen: set[int] = set()
    pattern = (DATA / "fixtures/promotion.html").read_bytes()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            path = head.split(b" ", 2)[1]
            code, kind, body, extra = 200, "text/html", pattern, ""
            if path == b"/robots.txt":
                body, kind = b"User-agent: *\nAllow: /", "text/plain"
            else:
                n = int(path[1:])
                if n % 100 == 2:
                    await asyncio.sleep(0.01)
                if n % 100 == 3:
                    return
                if n % 100 == 4:
                    body = b"<html><p>Berita fiktif <b>"
                if n % 100 == 5:
                    extra = "Content-Length: 9999999\r\n"
                if n % 100 == 6 and n not in seen:
                    seen.add(n)
                    code, extra, body = 429, "Retry-After: 0\r\n", b""
                if n % 3 == 0 and code == 200:
                    body += str(n).encode()
            if "Content-Length" not in extra:
                extra += f"Content-Length: {len(body)}\r\n"
            wire = f"HTTP/1.1 {code} Synthetic\r\nConnection: close\r\nContent-Type: {kind}\r\n{extra}\r\n".encode()
            writer.write(wire + body)
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    with tempfile.TemporaryDirectory() as temp:
        local = cfg.model_copy(deep=True)
        local.storage.database = Path(temp) / "db"
        # Fixture-only timing and concurrency knobs. Live policy stays validated.
        local.crawler = local.crawler.model_copy(
            update={
                "workers": workers,
                "per_domain_workers": workers,
                "per_domain_delay": 0,
                "max_pages_per_domain": pages,
                "max_candidates": pages,
                "max_retries": 1,
                "max_depth": 1,
            }
        )
        local.browser.enabled = False
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        async with server, database(local.storage.database) as db:
            sid = await new_session(
                db,
                local,
                Records(
                    Candidate(f"http://bench.example/{n}", "benchmark", "loopback")
                    for n in range(pages)
                ),
                ["bench.example"],
                pages * 4 + 1,
                "benchmark",
                "benchmark",
                False,
            )
            proc = psutil.Process()
            peak = proc.memory_info().rss

            async def measure():
                nonlocal peak
                while True:
                    peak = max(peak, proc.memory_info().rss)
                    await asyncio.sleep(0.02)

            sampler = asyncio.create_task(measure())
            start = time.monotonic()
            proc.cpu_percent()
            try:
                state = await scan(
                    db, local, sid, LoopbackTransport(server.sockets[0].getsockname()[1])
                )
                elapsed = time.monotonic() - start
                cpu = proc.cpu_percent()
            finally:
                sampler.cancel()
                await asyncio.gather(sampler, return_exceptions=True)
            rows = await db.rows("SELECT duration,duplicate_of FROM scan_results")
            latency = sorted(r[0] for r in rows if r[0] is not None)
            failures = (await db.rows("SELECT count(*) FROM scan_jobs WHERE state='FAILED'"))[0][0]
            return {
                "pages": pages,
                "workers": workers,
                "state": state,
                "seconds": round(elapsed, 3),
                "pages_per_second": round(len(rows) / elapsed, 2),
                "peak_rss_mib": round(peak / 1024**2, 2),
                "cpu_percent": cpu,
                "mean_fetch_ms": round(1000 * statistics.mean(latency), 2) if latency else None,
                "p95_fetch_ms": round(1000 * latency[math.ceil(0.95 * len(latency)) - 1], 2)
                if latency
                else None,
                "mean_write_ms": round(1000 * db.write_seconds / max(db.transactions, 1), 3),
                "failures": failures,
                "error_rate": failures / pages,
                "duplicate_rate": sum(r[1] is not None for r in rows) / pages,
                "requests": (await db.rows("SELECT requests FROM scan_sessions WHERE id=?", sid))[
                    0
                ][0],
            }


async def evaluate(cfg: Settings) -> dict:
    engine = Engine(cfg.detection)
    data = json.loads((DATA / "evaluation/cases.json").read_text())
    results = {}
    for mode in ("rules", "context", "context_mock_ai"):
        tp = tn = fp = fn = calls = 0
        for item in data:
            html = (
                "<html lang='id'><title>" + item["title"] + "</title><p>" + item["text"] + "</p>"
            ).encode()
            url = "https://evaluasi.example/"
            page = extract(
                url, Response(url, 200, html, "text/html", httpx.Headers(), [], 0, now())
            )
            d = engine.classify(page, contextual=mode != "rules")
            flagged = d.requires_human_review
            if (
                mode == "context_mock_ai"
                and d.category == "UNKNOWN"
                and d.matches
                and len(page.text) >= 32
            ):
                opinion, _ = await MockProvider().assess(page.text)
                flagged = opinion.category.startswith("SUSPECTED")
                calls += 1
            actual = item["suspected"]
            tp += actual and flagged
            tn += not actual and not flagged
            fp += not actual and flagged
            fn += actual and not flagged
        results[mode] = {
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "precision": round(tp / max(1, tp + fp), 3),
            "recall": round(tp / max(1, tp + fn), 3),
            "f1": round(2 * tp / max(1, 2 * tp + fp + fn), 3),
            "mock_calls": calls,
        }
    return results


async def test_fixtures(cfg: Settings) -> dict:
    with tempfile.TemporaryDirectory() as temp:
        cfg = cfg.model_copy(deep=True)
        cfg.storage.database = Path(temp) / "demo.db"
        async with database(cfg.storage.database) as db:
            sid = await new_session(
                db, cfg, Records(mock_records()), ["demo.example"], 50, "default", "fixture", False
            )
            await scan(db, cfg, sid)
            rows = await db.rows(
                "SELECT u.normalized,c.category FROM classifications c JOIN scan_jobs j ON j.id=c.job JOIN urls u ON u.id=j.url"
            )
            labels = json.loads((DATA / "fixtures/labels.json").read_text())
            actual = {r[0].rsplit("/", 1)[-1]: r[1] for r in rows}
            if actual != labels:
                raise ValueError("Klasifikasi fixture tidak sesuai label")
            return {"fixture_pages": len(actual), "evaluation": await evaluate(cfg)}
