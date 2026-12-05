import re
import sqlite3

import pytest

from zeuskiller.config import evaluate_domain_policy, load_config
from zeuskiller.storage import StateStorage, normalize_url


def test_rule_loader_policy_and_url_normalization():
    config = load_config()
    assert config.category_rules.keys() == {"gambling", "defacement"}
    flags = config.category_rules["gambling"].pattern_groups[0].regex_list[0].flags
    assert flags & (re.IGNORECASE | re.MULTILINE) == (re.IGNORECASE | re.MULTILINE)
    assert evaluate_domain_policy("https://www.google.com/search?q=test", config.allowlist) == "ignore"
    assert evaluate_domain_policy("https://wa.me/6281234567890", config.allowlist) == "artifact_only"
    assert evaluate_domain_policy("https://contoh.go.id/", config.allowlist) == "protected_root_skip"
    assert evaluate_domain_policy(
        "https://contoh.go.id/uploads/?q=slot", config.allowlist
    ) == "protected_path_scan"

    target = normalize_url(
        "https://WWW.Example.com/a/?utm_source=synthetic&z=2&fbclid=demo&a=1"
    )
    assert target is not None
    assert target.normalized_url == "https://example.com/a?a=1&z=2"
    assert target.root_domain == "example.com"
    assert len(target.url_hash) == len(target.domain_hash) == 64
    idn_target = normalize_url("https://münich.example/path")
    assert idn_target is not None
    assert "xn--" in idn_target.normalized_url


def test_frontier_state_machine_and_artifact_capture(tmp_path):
    config = load_config()
    db = StateStorage(tmp_path / "frontier.db")
    urls = [
        "[https://www.google.com/search?q=test](https://www.google.com/search?q=test)",
        "[https://contoh.go.id/](https://contoh.go.id/)",
        "[https://contoh.go.id/uploads/slot-gacor/?utm_source=ads](https://contoh.go.id/uploads/slot-gacor/?utm_source=ads)",
        "[https://lk21-nonton-subindo.xyz/film-baru/?fbclid=123](https://lk21-nonton-subindo.xyz/film-baru/?fbclid=123)",
        "[https://wa.me/6281234567890](https://wa.me/6281234567890)",
    ]
    result = db.enqueue_urls(urls, source="synthetic_test", policy=config.allowlist)
    assert result == {
        "enqueued": 2,
        "duplicates": 0,
        "ignored_policy": 2,
        "budget_exceeded": 0,
        "artifacts_collected": 1,
    }
    duplicate = db.enqueue_urls(
        ["https://lk21-nonton-subindo.xyz/film-baru/?fbclid=123"],
        source="synthetic_test",
        policy=config.allowlist,
    )
    assert duplicate["duplicates"] == 1

    batch = db.claim_next_batch(5)
    assert len(batch) == 2
    assert batch[0]["policy_mode"] == "protected_path_scan"
    assert batch[0]["priority_score"] == 20
    assert all(row["status"] == "fetching" for row in batch)
    db.save_scan_result(
        batch[0]["id"],
        primary_category="gambling",
        is_targeting_indonesia=True,
        confidence_score=95,
        detection_method="heuristic",
    )
    db.update_frontier_state(
        batch[1]["id"],
        "fetching",
        indo_score=60,
        heuristic_score=75,
        matched_tags_json=["synthetic"],
    )
    db.save_forensic_artifact(
        batch[1]["id"],
        redirect_chain_json=["https://redirect.example/"],
        contact_handles_json=["@synthetic"],
    )
    db.upsert_dynamic_keywords(["slot gacor"], "gambling")
    db.upsert_dynamic_keywords(["SLOT GACOR"], "gambling")
    db.upsert_dynamic_keywords(["slot gacor"], "gambling")
    assert db.get_frontier_stats() == {"completed": 2, "fetching": 1}

    with sqlite3.connect(tmp_path / "frontier.db") as conn:
        keyword = conn.execute(
            "SELECT keyword,status,hit_count FROM dynamic_keywords"
        ).fetchone()
        assert keyword == ("slot gacor", "active_dork", 3)
        artifact = conn.execute(
            "SELECT contact_handles_json FROM forensic_artifacts "
            "JOIN url_frontier ON url_frontier.id=forensic_artifacts.url_id "
            "WHERE url_frontier.policy_mode='artifact_only'"
        ).fetchone()
        assert artifact is not None
        assert "6281234567890" in artifact[0]
        assert tuple(
            conn.execute(
                "SELECT indo_score,heuristic_score,matched_tags_json FROM url_frontier WHERE id=?",
                (batch[1]["id"],),
            ).fetchone()
        ) == (60.0, 75.0, '["synthetic"]')


def test_incompatible_frontier_schema_is_backed_up(tmp_path):
    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE url_frontier (id INTEGER PRIMARY KEY, url TEXT)")
        conn.execute("INSERT INTO url_frontier(url) VALUES ('https://legacy.example/')")

    StateStorage(path)

    with sqlite3.connect(path.with_name("legacy.db.bak")) as backup:
        assert backup.execute("SELECT url FROM url_frontier").fetchone()[0] == (
            "https://legacy.example/"
        )
    with sqlite3.connect(path) as current:
        columns = {row[1] for row in current.execute("PRAGMA table_info(url_frontier)")}
        assert "url_hash" in columns


def test_takedown_observations_are_local_bounded_and_linked(tmp_path):
    db_path = tmp_path / "frontier.db"
    storage = StateStorage(db_path)
    queued = storage.enqueue_urls(
        ["https://synthetic.example/page"],
        "synthetic_test",
        load_config().allowlist,
    )
    assert queued["enqueued"] == 1
    url_id = storage.claim_next_batch()[0]["id"]

    check_id = storage.save_takedown_check(
        url_id,
        "still_active",
        dns_a_records=["203.0.113.8"],
        dns_cname_records=["edge.synthetic.example"],
        http_status=200,
        evidence_note="Synthetic manual observation",
        checked_at_utc="2026-01-02T03:04:05+00:00",
    )
    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            """SELECT url_id,root_domain,takedown_status,dns_a_records_json,
                      dns_cname_records_json,http_status,evidence_note,checked_at_utc
               FROM takedown_checks WHERE id=?""",
            (check_id,),
        ).fetchone()
    assert row == (
        url_id,
        "synthetic.example",
        "still_active",
        '["203.0.113.8"]',
        '["edge.synthetic.example"]',
        200,
        "Synthetic manual observation",
        "2026-01-02T03:04:05+00:00",
    )

    invalid_checks = [
        ("deleted", {}),
        ("unreachable", {"http_status": 99}),
        ("unreachable", {"dns_a_records": [""]}),
        ("unreachable", {"checked_at_utc": "2026-01-02T03:04:05"}),
    ]
    for status, kwargs in invalid_checks:
        with pytest.raises(ValueError):
            storage.save_takedown_check(url_id, status, **kwargs)

    with pytest.raises(KeyError):
        storage.save_takedown_check(999, "unreachable")
