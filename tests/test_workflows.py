import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from zeuskiller.ai import AI, Classifier, CompatibleProvider
from zeuskiller.cli import app
from zeuskiller.config import settings
from zeuskiller.crawler import Fetcher
from zeuskiller.discovery import Candidate, DuckDuckGoSearch, Records, Sitemap, ingest
from zeuskiller.fixtures import FixtureBytes
from zeuskiller.pipeline import new_session, scan
from zeuskiller.reporting import spreadsheet
from zeuskiller.security import clean, normalize
from zeuskiller.storage import database, session_lock


def test_cli(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ZEUS_DATABASE", str(tmp_path / "db"))
    runner = CliRunner()

    def invoke(*args):
        result = runner.invoke(app, list(args))
        assert result.exit_code == 0, (args, result.output, result.exception)
        return result.output

    invoke("init")
    invoke("doctor")
    invoke("config", "show", "--profile", "low-resource")
    invoke("discover", "--provider", "mock")
    invoke("scan", "--fixtures", "--plain", "--rules-only")
    invoke("stats")
    invoke("status")
    invoke("findings", "list")
    import sqlite3

    with sqlite3.connect(tmp_path / "db") as conn:
        job = str(conn.execute("SELECT min(id) FROM findings").fetchone()[0])
    assert "hxxps" in invoke("findings", "show", job)
    invoke("baseline", "approve", job)
    invoke("findings", "review", job, "--decision", "confirm", "--note", "tinjauan demo")
    invoke("export", "--format", "json", "--output", "report.json")
    assert json.loads(Path("report.json").read_text())[0]["finding_id"] == int(job)
    assert (
        runner.invoke(app, ["export", "--format", "csv", "--output", "report.json"]).exit_code != 0
    )
    assert runner.invoke(app, ["scan", "--url", "https://sample.example"]).exit_code != 0
    assert list(tmp_path.glob("*.lock"))


async def test_queued_mock_ai(tmp_path):
    cfg = settings()
    cfg.storage.database = tmp_path / "db"
    cfg.ai = AI(provider="mock", max_requests=2, daily_requests=2)
    async with database(cfg.storage.database) as db:
        sid = await new_session(
            db,
            cfg,
            Records([Candidate("https://demo.example/ambiguous", "mock", "case")]),
            ["demo.example"],
            2,
            "default",
            "fixture",
            True,
        )
        assert await scan(db, cfg, sid) == "COMPLETED"
        data = json.loads((await db.rows("SELECT ai FROM classifications"))[0][0])
        assert data["provider"] == "mock"
        assert not await db.rows("SELECT * FROM findings")


async def test_search_and_sitemap(tmp_path):
    def handler(request):
        return httpx.Response(
            200,
            text=(
                '<a class="result__a" href="https://permitted.example/a">permitted</a>'
                '<a class="result__a" href="https://outside.example/a">outside</a>'
            ),
        )

    async with database(tmp_path / "db") as db:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            result = await ingest(
                db,
                DuckDuckGoSearch("synthetic", client),
                10,
                {"permitted.example"},
            )
        assert result["accepted"] == result["rejected"] == 1
        from unittest.mock import AsyncMock

        def handler(req):
            return (
                httpx.Response(404)
                if req.url.path == "/robots.txt"
                else httpx.Response(
                    200,
                    headers={"content-type": "application/xml"},
                    stream=FixtureBytes(
                        b"<urlset><url><loc>https://permitted.example/b</loc></url></urlset>"
                    ),
                )
            )

        cfg = settings().crawler.model_copy(update={"per_domain_delay": 0})
        async with Fetcher(
            cfg, {"permitted.example"}, AsyncMock(), httpx.MockTransport(handler)
        ) as f:
            assert (
                await ingest(
                    db, Sitemap(f, "https://permitted.example/map.xml"), 10, {"permitted.example"}
                )
            )["accepted"] == 1


@pytest.mark.parametrize("value", ["=123", "  +x", "\x1b[31m=2", "\ufeff@SUM", "－99", "\tfoo"])
def test_spreadsheet_safety(value):
    assert spreadsheet(value).startswith("'")
    assert "\x1b" not in clean(value)


def test_secret_url_and_lock(tmp_path):
    with pytest.raises(ValueError):
        normalize("https://secret.example/?api_key=synthetic")
    with (
        session_lock(tmp_path / "db", "../../bad"),
        pytest.raises(ValueError),
        session_lock(tmp_path / "db", "../../bad"),
    ):
        pass
    assert len(list(tmp_path.glob("*.lock"))) == 1


@pytest.mark.parametrize("bad", ["malformed", "invented", "timeout", "limit", "ok"])
async def test_provider_fallback_and_grounding(tmp_path, respx_mock, bad):
    from pydantic import SecretStr

    cfg = AI(
        provider="deepseek",
        base_url="https://ai.example",
        model="fixture-model",
        api_key=SecretStr("fake"),
        daily_requests=2,
        max_requests=1,
    )
    quote = "teks halaman"
    body = json.dumps(
        {
            "category": "SUSPECTED_GAMBLING",
            "assessment": "CONTEXTUAL_CONCERN",
            "indicators": [],
            "supporting_evidence": [quote if bad == "ok" else "never observed"],
            "negative_context": [],
            "indonesian_relevance": "UNKNOWN",
            "explanation": "Uji kontrak",
            "requires_human_review": True,
        }
    )
    route = respx_mock.post("https://ai.example/chat/completions")
    if bad == "timeout":
        route.mock(side_effect=httpx.ReadTimeout("timeout"))
    elif bad == "limit":
        route.mock(return_value=httpx.Response(429, headers={"Retry-After": "600"}))
    else:
        route.mock(
            return_value=httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "{}" if bad == "malformed" else body}}],
                    "usage": {"total_tokens": 9},
                },
            )
        )
    async with database(tmp_path / "db") as db, httpx.AsyncClient() as client:
        await db.write("INSERT INTO scan_sessions(id) VALUES(?)", "s")
        ai = Classifier(db, "s", cfg, CompatibleProvider(cfg, client))
        result = await ai.classify("hash", quote + " email admin@unit.example")
        assert bool(result) == (bad == "ok")
        assert route.call_count == 1
        assert b"admin@unit.example" not in route.calls[0].request.content
        if result:
            assert (await db.rows("SELECT tokens FROM ai_calls"))[0][0] == 9


async def test_scrapy_depth_and_scope(tmp_path):
    pytest.importorskip("scrapy")
    cfg = settings()
    cfg.storage.database = tmp_path / "db"
    cfg.crawler = cfg.crawler.model_copy(update={"max_depth": 2, "per_domain_delay": 0})
    seen = []

    def handler(req):
        seen.append(str(req.url))
        if req.url.path == "/robots.txt":
            return httpx.Response(404)
        html = (
            b'<a href="/child">lanjut</a><a href="https://outside.example/">keluar</a>'
            if req.url.path == "/"
            else b'<a href="/grandchild">akhir</a>'
        )
        return httpx.Response(200, headers={"content-type": "text/html"}, stream=FixtureBytes(html))

    async with database(cfg.storage.database) as db:
        sid = await new_session(
            db,
            cfg,
            Records([Candidate("https://unit.example", "manual", "test")]),
            ["unit.example"],
            5,
            "default",
            "test",
            False,
        )
        assert await scan(db, cfg, sid, httpx.MockTransport(handler)) == "COMPLETED"
        assert seen == [
            "https://unit.example/robots.txt",
            "https://unit.example/",
            "https://unit.example/child",
        ]


async def test_competition_window_and_form(tmp_path, monkeypatch):
    from datetime import timedelta

    from zeuskiller.competition import END, START, during_event
    from zeuskiller.reporting import export, review

    assert during_event(START) and not during_event(END)
    assert not during_event(START - timedelta(seconds=1))
    cfg = settings()
    cfg.storage.database = tmp_path / "db"
    async with database(cfg.storage.database) as db:
        urls = ["https://test.example/item?q=1", "https://test.example/item?q=2"]
        sid = await new_session(
            db,
            cfg,
            Records(Candidate(u, "manual", "test") for u in urls),
            ["test.example"],
            5,
            "default",
            "competition",
            False,
        )

        def handler(req):
            if req.url.path == "/robots.txt":
                return httpx.Response(404)
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                stream=FixtureBytes(b"<p>Judi online bonus member daftar sekarang.</p>"),
            )

        monkeypatch.setattr("zeuskiller.pipeline.during_event", lambda: False)
        with pytest.raises(ValueError, match="periode"):
            await scan(db, cfg, sid, httpx.MockTransport(handler))
        assert (await db.rows("SELECT requests FROM scan_sessions"))[0][0] == 0
        monkeypatch.setattr("zeuskiller.pipeline.during_event", lambda: True)
        assert await scan(db, cfg, sid, httpx.MockTransport(handler)) == "COMPLETED"
        for row in await db.rows("SELECT id FROM findings"):
            await review(db, row[0], "VERIFIED_SUSPICIOUS", "")
        assert await export(db, "competition", tmp_path / "form.txt", False) == 1
        assert (tmp_path / "form.txt").read_text().splitlines()[0] in urls


async def test_redirect_pages_use_domain_cap(tmp_path):
    cfg = settings()
    cfg.storage.database = tmp_path / "db"
    cfg.crawler = cfg.crawler.model_copy(update={"max_pages_per_domain": 1, "per_domain_delay": 0})
    seen = []

    def handler(req):
        seen.append(req.url.path)
        return (
            httpx.Response(404)
            if req.url.path == "/robots.txt"
            else httpx.Response(302, headers={"location": "/next"})
        )

    async with database(cfg.storage.database) as db:
        sid = await new_session(
            db,
            cfg,
            Records([Candidate("https://audit.example", "test", "test")]),
            ["audit.example"],
            3,
            "default",
            "test",
            False,
        )
        await scan(db, cfg, sid, httpx.MockTransport(handler))
        assert seen == ["/robots.txt", "/"]
        assert (await db.rows("SELECT error FROM scan_jobs"))[0][0] == "batas_halaman_domain"


async def test_quota_across_sessions_and_cache_version(tmp_path):
    from zeuskiller.ai import MockProvider

    async with database(tmp_path / "db") as db:
        for sid in ("first", "second"):
            await db.write("INSERT INTO scan_sessions(id) VALUES(?)", sid)
        cfg = AI(provider="mock", model="v1", daily_requests=1, max_requests=3)
        first = await Classifier(db, "first", cfg, MockProvider()).classify("hash", "body")
        assert first
        cfg.model = "v2"
        assert await Classifier(db, "second", cfg, MockProvider()).classify("hash", "body") is None
