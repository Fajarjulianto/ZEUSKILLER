from zeuskiller.config import settings
from zeuskiller.storage import database


async def test_foundation(tmp_path):
    assert settings("low-resource").crawler.workers < settings().crawler.workers
    path = tmp_path / "db"
    for _ in range(2):
        async with database(path) as db:
            assert (await db.rows("PRAGMA foreign_keys"))[0][0] == 1
            assert (await db.rows("PRAGMA journal_mode"))[0][0] == "wal"
            assert (await db.rows("SELECT version FROM schema_versions"))[0][0] == 1
    assert path.stat().st_mode & 0o077 == 0
