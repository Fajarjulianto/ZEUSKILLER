import asyncio
import json

import pytest

from zeuskiller.config import settings
from zeuskiller.discovery import Records, mock_records
from zeuskiller.pipeline import new_session, scan
from zeuskiller.reporting import export, review
from zeuskiller.storage import database


async def test_demo_review_resume(tmp_path):
    cfg = settings()
    cfg.storage.database = tmp_path / "db"
    async with database(cfg.storage.database) as db:
        sid = await new_session(
            db, cfg, Records(mock_records()), ["demo.example"], 3, "default", "fixture", False
        )
        assert await scan(db, cfg, sid) == "BUDGET_PAUSED"
        before = await db.rows("SELECT job,stamp FROM scan_results")
        assert len(before) == 2
        assert await scan(db, cfg, sid, extra_budget=20) == "COMPLETED"
        assert len(await db.rows("SELECT * FROM scan_results")) == 12
        assert await db.rows("SELECT job,stamp FROM scan_results ORDER BY job LIMIT 2") == before
        assert (await db.rows("SELECT count(*) FROM scan_results WHERE duplicate_of IS NOT NULL"))[
            0
        ][0] == 1
        assert await export(db, "csv", tmp_path / "initial.csv", False) == 0
        finding = (await db.rows("SELECT id FROM findings LIMIT 1"))[0][0]
        await review(db, finding, "VERIFIED_SUSPICIOUS", "=formula")
        assert await export(db, "json", tmp_path / "final.json", False) == 1
        assert json.loads((tmp_path / "final.json").read_text())[0]["analyst_notes"] == "=formula"
        assert await export(db, "csv", tmp_path / "final.csv", False) == 1
        assert "'=formula" in (tmp_path / "final.csv").read_text()
        assert await export(db, "competition", tmp_path / "form.txt", False) == 0
        assert await export(db, "jsonl", tmp_path / "raw.jsonl", True) == 12
        assert await export(db, "xlsx", tmp_path / "final.xlsx", False) == 1


async def test_cancel_and_resume(tmp_path, monkeypatch):
    import zeuskiller.pipeline as pipe

    cfg = settings()
    cfg.storage.database = tmp_path / "db"
    entered = asyncio.Event()
    original = pipe.Fetcher.fetch

    async def slow(*args):
        entered.set()
        await asyncio.Event().wait()

    async with database(cfg.storage.database) as db:
        sid = await new_session(
            db, cfg, Records(mock_records()), ["demo.example"], 30, "default", "fixture", False
        )
        monkeypatch.setattr(pipe.Fetcher, "fetch", slow)
        task = asyncio.create_task(scan(db, cfg, sid))
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        monkeypatch.setattr(pipe.Fetcher, "fetch", original)
        assert await scan(db, cfg, sid) == "COMPLETED"
        assert len(await db.rows("SELECT * FROM scan_results")) == 12
