import json

import httpx
import pytest

from zeuskiller.ai import (
    SYSTEM_PROMPT,
    AIAnalysisResult,
    DeepSeekClassifier,
    apply_self_learning,
)
from zeuskiller.clustering import SyndicateClusterEngine
from zeuskiller.config import load_config
from zeuskiller.detection import L1Verdict
from zeuskiller.storage import StateStorage


def _verdict(
    *,
    category_scores=None,
    top_category="gambling",
    top_score=60,
    negative_context=0,
):
    return L1Verdict(
        indo_score=70,
        category_scores=category_scores or {"gambling": top_score},
        top_category=top_category,
        top_score=top_score,
        negative_context=negative_context,
        has_active_cta=True,
        route_decision="ai_queued",
    )


def _result(
    *,
    confidence=0.9,
    category="gambling",
    keywords=None,
    domains=None,
):
    return {
        "is_violation": True,
        "primary_category": category,
        "sub_category": None,
        "is_targeting_indonesia": True,
        "confidence_score": confidence,
        "reasoning": "Synthetic evidence supports this classification.",
        "discovered_keywords": keywords or [],
        "discovered_domains": domains or [],
    }


def _response(data, tokens=12):
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(data)}}],
            "usage": {"total_tokens": tokens},
        },
    )


def _classifier(handler, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "synthetic-key")
    config = load_config()
    config.raw["deepseek"]["max_input_chars"] = 20
    classifier = DeepSeekClassifier(config, transport=httpx.MockTransport(handler))
    return classifier


async def test_missing_api_key_returns_l1_heuristic_fallback(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    classifier = DeepSeekClassifier(
        load_config(), transport=httpx.MockTransport(lambda _: _response({}))
    )
    try:
        result = await classifier.classify("text", _verdict())
    finally:
        await classifier.aclose()
    assert result.detection_method == "heuristic_fallback"
    assert result.is_violation
    assert result.primary_category == "gambling"
    assert result.is_targeting_indonesia


@pytest.mark.parametrize(
    "category", ["illegal_goods", "pirated_movies", "pirated_games", "phishing", "unknown"]
)
async def test_non_target_categories_are_dropped_before_ai(category, monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        return _response(_result())

    classifier = _classifier(handler, monkeypatch)
    try:
        result = await classifier.classify(
            "synthetic non-gambling evidence", _verdict(top_category=category)
        )
    finally:
        await classifier.aclose()

    assert calls == []
    assert not result.is_violation
    assert result.primary_category == "clean"
    assert result.detection_method == "heuristic_fallback"


async def test_chat_escalates_to_reasoner_and_parses_wrapped_json(monkeypatch):
    observed = []

    def handler(request):
        body = json.loads(request.content)
        observed.append(body)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": "```json\n"
                            + json.dumps(
                                _result(
                                    confidence=0.6 if body["model"] == "deepseek-chat" else 0.95
                                )
                            )
                            + "\n```"
                            if body["model"] == "deepseek-chat"
                            else "<think>internal reasoning</think>"
                            + json.dumps(_result(confidence=0.95))
                        }
                    }
                ],
                "usage": {"total_tokens": 8 if body["model"] == "deepseek-chat" else 13},
            },
        )

    classifier = _classifier(handler, monkeypatch)
    try:
        result = await classifier.classify("synthetic evidence text", _verdict())
    finally:
        await classifier.aclose()

    assert [item["model"] for item in observed] == ["deepseek-chat", "deepseek-reasoner"]
    assert all(item["messages"][0]["content"] == SYSTEM_PROMPT for item in observed)
    request_data = json.loads(observed[0]["messages"][1]["content"])
    assert request_data["untrusted_website_evidence"] == "synthetic evidence t"
    assert result.detection_method == "deepseek_reasoner"
    assert result.confidence_score == 0.95
    assert result.tokens_used == 21


async def test_policy_and_conflicting_l1_signals_trigger_reasoner(monkeypatch):
    models = []

    def handler(request):
        model = json.loads(request.content)["model"]
        models.append(model)
        return _response(_result(confidence=0.9))

    classifier = _classifier(handler, monkeypatch)
    try:
        await classifier.classify(
            "synthetic evidence",
            _verdict(),
            policy_mode="protected_path_scan",
        )
        await classifier.classify(
            "synthetic evidence",
            _verdict(category_scores={"gambling": 50}, negative_context=-30),
            policy_mode="crawl",
        )
    finally:
        await classifier.aclose()
    assert models == [
        "deepseek-chat",
        "deepseek-reasoner",
        "deepseek-chat",
        "deepseek-reasoner",
    ]


async def test_reasoner_failure_preserves_successful_chat_result(monkeypatch):
    calls = 0

    def handler(_request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return _response(_result(confidence=0.6))
        return httpx.Response(400, json={"error": "synthetic"})

    classifier = _classifier(handler, monkeypatch)
    try:
        result = await classifier.classify("text", _verdict())
    finally:
        await classifier.aclose()
    assert calls == 2
    assert result.detection_method == "deepseek_chat"
    assert result.confidence_score == 0.6


async def test_retry_after_rate_limit_uses_exponential_delay(monkeypatch):
    calls = 0
    delays = []

    async def fake_sleep(delay):
        delays.append(delay)

    monkeypatch.setattr("zeuskiller.ai.asyncio.sleep", fake_sleep)

    def handler(_request):
        nonlocal calls
        calls += 1
        return httpx.Response(429) if calls == 1 else _response(_result(confidence=0.9))

    classifier = _classifier(handler, monkeypatch)
    try:
        result = await classifier.classify("text", _verdict())
    finally:
        await classifier.aclose()
    assert calls == 2
    assert delays == [1]
    assert result.detection_method == "deepseek_chat"


@pytest.mark.parametrize("status", [502, 503, 504])
async def test_retryable_server_statuses_are_retried(status, monkeypatch):
    calls = 0
    delays = []

    async def fake_sleep(delay):
        delays.append(delay)

    monkeypatch.setattr("zeuskiller.ai.asyncio.sleep", fake_sleep)

    def handler(_request):
        nonlocal calls
        calls += 1
        return httpx.Response(status) if calls == 1 else _response(_result(confidence=0.9))

    classifier = _classifier(handler, monkeypatch)
    try:
        result = await classifier.classify("text", _verdict())
    finally:
        await classifier.aclose()
    assert calls == 2
    assert delays == [1]
    assert result.detection_method == "deepseek_chat"


async def test_timeout_retry_and_fallback(monkeypatch):
    calls = 0
    delays = []

    async def fake_sleep(delay):
        delays.append(delay)

    monkeypatch.setattr("zeuskiller.ai.asyncio.sleep", fake_sleep)

    def handler(_request):
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("synthetic timeout")

    classifier = _classifier(handler, monkeypatch)
    try:
        result = await classifier.classify("text", _verdict())
    finally:
        await classifier.aclose()
    assert calls == 4
    assert delays == [1, 2, 4]
    assert result.detection_method == "heuristic_fallback"


async def test_invalid_model_json_falls_back_to_l1(monkeypatch):
    def handler(_request):
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"not":"the schema"}'}}]},
        )

    classifier = _classifier(handler, monkeypatch)
    try:
        result = await classifier.classify("text", _verdict())
    finally:
        await classifier.aclose()
    assert result.detection_method == "heuristic_fallback"
    assert result.primary_category == "gambling"


def test_self_learning_saves_keyword_and_scoped_snowball_url(tmp_path):
    config = load_config()
    storage = StateStorage(tmp_path / "state.db")
    parent = storage.enqueue_urls(["https://parent.example.test/"], "synthetic", config.allowlist)
    parent_id = storage.claim_next_batch()[0]["id"]
    result = AIAnalysisResult(
        is_violation=True,
        primary_category="gambling",
        sub_category=None,
        is_targeting_indonesia=True,
        confidence_score=0.8,
        reasoning="Synthetic evidence.",
        discovered_keywords=["synthetic phrase", "SYNTHETIC   phrase"],
        discovered_domains=["snowball.example.test", "invalid/path"],
        detection_method="deepseek_chat",
    )

    stats = apply_self_learning(result, storage, parent_id, 0, config.allowlist)

    assert parent["enqueued"] == 1
    assert stats == {"keywords_saved": 1, "domains_enqueued": 1}
    assert storage.get_cluster_evidence() == []
    with storage._connection() as connection:
        keyword = connection.execute(
            "SELECT keyword,category,discovered_from_url_id,hit_count FROM dynamic_keywords"
        ).fetchone()
        queued = connection.execute(
            "SELECT normalized_url,discovery_source,parent_url_id,depth FROM url_frontier "
            "WHERE discovery_source='snowball'"
        ).fetchone()
    assert tuple(keyword) == ("synthetic phrase", "gambling", parent_id, 1)
    assert tuple(queued) == (
        "https://snowball.example.test/",
        "snowball",
        parent_id,
        1,
    )


def test_self_learning_requires_verified_indonesia_target(tmp_path):
    config = load_config()
    storage = StateStorage(tmp_path / "state.db")
    result = AIAnalysisResult(
        is_violation=True,
        primary_category="gambling",
        sub_category=None,
        is_targeting_indonesia=False,
        confidence_score=0.99,
        reasoning="Synthetic evidence.",
        discovered_keywords=["should not persist"],
        discovered_domains=["should-not-enqueue.example.test"],
        detection_method="deepseek_chat",
    )
    assert apply_self_learning(result, storage, 1, 0, config.allowlist) == {
        "keywords_saved": 0,
        "domains_enqueued": 0,
    }


def test_self_learning_respects_confidence_threshold(tmp_path):
    config = load_config()
    storage = StateStorage(tmp_path / "state.db")
    result = AIAnalysisResult(
        is_violation=True,
        primary_category="gambling",
        sub_category=None,
        is_targeting_indonesia=True,
        confidence_score=0.69,
        reasoning="Synthetic evidence.",
        discovered_keywords=["low confidence"],
        discovered_domains=["low-confidence.example.test"],
        detection_method="deepseek_chat",
    )
    assert apply_self_learning(result, storage, 1, 0, config.allowlist) == {
        "keywords_saved": 0,
        "domains_enqueued": 0,
    }


def test_disjoint_set_cluster_correlates_shared_payment_and_tracker(tmp_path):
    config = load_config()
    storage = StateStorage(tmp_path / "state.db")
    urls = [
        "https://alpha.example.test/",
        "https://beta.example.test/",
        "https://gamma.example.test/",
        "https://unrelated.example.test/",
    ]
    storage.enqueue_urls(urls, "synthetic", config.allowlist)
    ids_by_domain = {item["root_domain"]: item["id"] for item in storage.claim_next_batch(10)}
    fingerprints = {
        "alpha.example.test": {"tracker_ids": ["G-ALPHA"], "theme_fingerprint": "theme-a"},
        "beta.example.test": {"tracker_ids": ["G-SHARED"], "theme_fingerprint": "theme-b"},
        "gamma.example.test": {"tracker_ids": ["G-SHARED"], "theme_fingerprint": "theme-c"},
        "unrelated.example.test": {"tracker_ids": ["G-UNRELATED"]},
    }
    payments = {
        "alpha.example.test": ["BCA 123456789012"],
        "beta.example.test": ["BCA 123456789012"],
        "gamma.example.test": ["DANA 6281234567890"],
        "unrelated.example.test": ["BRI 987654321012"],
    }
    for domain, url_id in ids_by_domain.items():
        storage.save_scan_result(
            url_id,
            "gambling" if domain != "unrelated.example.test" else "clean",
            confidence_score=0.8,
            detection_method="synthetic",
        )
        storage.save_forensic_artifact(
            url_id,
            payment_endpoints_json=payments[domain],
            contact_handles_json=["https://wa.me/6281234567890"]
            if domain == "gamma.example.test"
            else [],
            technical_fingerprint=fingerprints[domain],
        )

    clusters = SyndicateClusterEngine(storage).build_clusters()

    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster.member_count == 3
    assert cluster.primary_category == "gambling"
    assert cluster.pivot_payments == ["bca 123456789012"]
    assert cluster.pivot_trackers == ["g-shared"]
    assert cluster.confidence_score > 0.8
    assert {member.root_domain for member in cluster.members} == {
        "alpha.example.test",
        "beta.example.test",
        "gamma.example.test",
    }
    assert all(member.match_reasons for member in cluster.members)
    with storage._connection() as connection:
        stored = connection.execute(
            "SELECT member_count,pivot_payments_json,pivot_trackers_json "
            "FROM syndicate_clusters WHERE cluster_id=?",
            (cluster.cluster_id,),
        ).fetchone()
        members = connection.execute(
            "SELECT COUNT(*) FROM cluster_members WHERE cluster_id=?",
            (cluster.cluster_id,),
        ).fetchone()[0]
    assert tuple(stored) == (3, '["bca 123456789012"]', '["g-shared"]')
    assert members == 3


def test_cluster_storage_replaces_obsolete_memberships_atomically(tmp_path):
    config = load_config()
    storage = StateStorage(tmp_path / "state.db")
    storage.enqueue_urls(
        ["https://one.example.test/", "https://two.example.test/"],
        "synthetic",
        config.allowlist,
    )
    ids = [row["id"] for row in storage.claim_next_batch(2)]
    for url_id in ids:
        storage.save_forensic_artifact(url_id, payment_endpoints_json=["QRIS 12345678"])

    engine = SyndicateClusterEngine(storage)
    assert len(engine.build_clusters()) == 1
    assert engine.build_clusters() == engine.build_clusters()
    assert storage.save_syndicate_clusters([]) == {
        "clusters_saved": 0,
        "members_saved": 0,
    }
    with storage._connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM syndicate_clusters").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM cluster_members").fetchone()[0] == 0
