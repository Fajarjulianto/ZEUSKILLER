import os
import sys
from types import SimpleNamespace

import httpx
import pytest

from zeuskiller.config import now
from zeuskiller.crawler import Response
from zeuskiller.render import render, render_page_if_needed


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or os.getenv("ZEUS_TEST_BROWSER") != "1",
    reason="memerlukan Chromium dan isolasi OS",
)
async def test_isolated_inline_script():
    markup = b"""<body><script>document.body.textContent='Halaman sintetis berhasil dirender secara luring dan terisolasi.';</script></body>"""
    response = Response(
        "https://fixture.example/", 200, markup, "text/html", httpx.Headers(), [], 0, now()
    )
    rendered = await render(response, 15)
    assert rendered and b"berhasil dirender" in rendered.body
    assert b"<script>" not in rendered.body


async def test_unavailable_keeps_static_result(monkeypatch):
    monkeypatch.setattr("zeuskiller.render.isolated_command", lambda *args: [])
    original = Response(
        "https://fixture.example/",
        200,
        b"<p>static</p>",
        "text/html",
        httpx.Headers(),
        [],
        0,
        now(),
    )
    assert await render(original, 1) is None
    assert original.body == b"<p>static</p>"


def test_conditional_renderer_reports_disabled_browser(monkeypatch):
    monkeypatch.setattr(
        "zeuskiller.render.settings",
        lambda: SimpleNamespace(browser=SimpleNamespace(enabled=False)),
    )
    result = render_page_if_needed("https://fixture.example/")
    assert not result.success
    assert result.error == "browser_disabled"
