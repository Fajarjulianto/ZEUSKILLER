from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest

from zeuskiller.config import load_config
from zeuskiller.discovery import (
    BraveSearch,
    CertificateTransparency,
    DiscoveryEngine,
    DiscoverySettings,
    TelegramChannels,
)
from zeuskiller.storage import StateStorage


async def collect(provider):
    return [candidate async for candidate in provider.candidates()]


def test_discovery_config_defaults_and_bounds():
    raw = load_config().raw["discovery"]
    config = DiscoverySettings.from_mapping(raw)
    assert config.serp_backend == "duckduckgo"
    assert config.max_dorks_per_cycle == 8
    assert config.results_per_dork == 15
    assert config.ct_max_keywords_per_cycle == 4
    with pytest.raises(ValueError, match="jeda"):
        DiscoverySettings.from_mapping(
            {"request_delay_min": 4, "request_delay_max": 2}
        )
    for backend in ("brave", "serper", "searxng"):
        with pytest.raises(ValueError, match="DuckDuckGo"):
            DiscoverySettings.from_mapping({"serp_backend": backend})


def test_discovery_history_and_query_keywords(tmp_path):
    state = StateStorage(tmp_path / "state.db")
    stamp = datetime(2026, 12, 1, tzinfo=UTC)
    state.record_dork_use(" Site:Example.test  Query ", stamp.isoformat())
    state.record_query_keyword(" TEST KEYWORD ", "ct", "crt.sh", stamp.isoformat())

    assert state.dork_in_cooldown(
        "site:example.test query", 12, (stamp + timedelta(hours=11)).isoformat()
    )
    assert not state.dork_in_cooldown(
        "site:example.test query", 12, (stamp + timedelta(hours=12)).isoformat()
    )
    assert state.query_keyword_in_cooldown(
        "test keyword", 12, (stamp + timedelta(hours=1)).isoformat()
    )
    assert state.get_query_keywords(category="ct") == ["test keyword"]
    with pytest.raises(ValueError):
        state.dork_in_cooldown("", 12)


async def test_engine_caps_dorks_and_filters_out_of_scope(tmp_path):
    requested = []

    def handler(request):
        requested.append(request)
        return httpx.Response(
            200,
            text=(
                '<a class="result__a" href="https://allowed.example/page">allowed</a>'
                '<a class="result__a" href="https://outside.example/">outside</a>'
            ),
        )

    state = StateStorage(tmp_path / "state.db")
    options = {
        "serp_backend": "duckduckgo",
        "max_dorks_per_cycle": 2,
        "results_per_dork": 10,
        "request_delay_min": 0,
        "request_delay_max": 0,
        "ct_logs_enabled": False,
    }
    templates = {
        "gambling": ["query one", "query three"],
        "defacement": ["query two"],
    }
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        engine = DiscoveryEngine(
            client, state, ["allowed.example"], config=options, dork_templates=templates
        )
        candidates = await collect(engine)
        assert [candidate.url for candidate in candidates] == [
            "https://allowed.example/page",
            "https://allowed.example/page",
        ]
        assert len(requested) == 2
        assert [candidate.url for candidate in await collect(engine)] == [
            "https://allowed.example/page"
        ]
        assert len(requested) == 3
        assert await collect(engine) == []
        assert len(requested) == 3


async def test_certificate_transparency_limits_and_wildcards():
    def handler(request):
        assert request.url.host == "crt.sh"
        assert request.url.params["q"] == "%unit%"
        return httpx.Response(
            200,
            json=[
                {"name_value": "*.allowed.example\nallowed.example"},
                {"name_value": "outside.example"},
            ],
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await collect(CertificateTransparency("unit", client, limit=1))
    assert [item.url for item in result] == ["https://allowed.example"]


async def test_brave_provider_is_disabled_without_network_requests():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ValueError, match="gratis DuckDuckGo"):
            await collect(BraveSearch("synthetic-key", "synthetic", client))

    assert requests == []


async def test_engine_drops_non_gambling_templates(tmp_path):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=[])

    state = StateStorage(tmp_path / "state.db")
    config = {
        "serp_backend": "duckduckgo",
        "request_delay_min": 0,
        "request_delay_max": 0,
        "ct_logs_enabled": False,
    }
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        engine = DiscoveryEngine(
            client,
            state,
            ["allowed.example"],
            config=config,
            dork_templates={"pirated_movies": ["synthetic piracy query"]},
        )
        assert await collect(engine) == []

    assert requests == []


async def test_engine_uses_only_gambling_and_defacement_ct_keywords(tmp_path):
    requests = []

    def handler(request):
        requests.append(request.url.params["q"])
        return httpx.Response(200, json=[])

    state = StateStorage(tmp_path / "state.db")
    stale_stamp = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    state.record_query_keyword("gambling phrase", "gambling", "synthetic", stale_stamp)
    state.record_query_keyword("defacement phrase", "defacement", "synthetic", stale_stamp)
    state.record_query_keyword("piracy phrase", "pirated_movies", "synthetic", stale_stamp)
    config = {
        "serp_backend": "duckduckgo",
        "request_delay_min": 0,
        "request_delay_max": 0,
        "ct_logs_enabled": True,
        "ct_max_keywords_per_cycle": 10,
        "ct_keywords": [],
    }
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        engine = DiscoveryEngine(
            client, state, ["allowed.example"], config=config, dork_templates={}
        )
        await collect(engine)

    assert requests == ["%gambling phrase%", "%defacement phrase%"]


async def test_public_telegram_channel_and_invalid_username():
    def handler(request):
        assert request.url.path == "/s/public_channel"
        return httpx.Response(
            200,
            text='<html><a href="https://allowed.example/item">item</a></html>',
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await collect(TelegramChannels(["public_channel"], client))
        assert result[0].url == "https://allowed.example/item"
        with pytest.raises(ValueError, match="Username"):
            await collect(TelegramChannels(["bad/name"], client))


async def test_engine_requires_explicit_scope(tmp_path):
    state = StateStorage(tmp_path / "state.db")
    async with httpx.AsyncClient() as client:
        with pytest.raises(ValueError, match="--scope"):
            DiscoveryEngine(client, state, [], config={"ct_logs_enabled": False})
