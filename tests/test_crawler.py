import asyncio
from unittest.mock import AsyncMock

import httpcore
import httpx
import pytest

from zeuskiller.config import settings
from zeuskiller.crawler import (
    INDONESIAN_MOBILE_HEADERS,
    AsyncAntiCloakingCrawler,
    Fetcher,
    FetchError,
)
from zeuskiller.extraction import extract_page_artifacts
from zeuskiller.security import (
    MAX_HTML_BYTES,
    PolicyError,
    PublicBackend,
    competition_key,
    domain,
    is_allowed_content_type,
    normalize,
    validate_safe_public_url,
)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1",
        "https://[::1]",
        "http://[::ffff:127.0.0.1]",
        "http://169.254.169.254",
        "file:///x",
        "http://a@b.example",
        "http://0x7f000001",
        "http://224.0.0.1",
        "http://[64:ff9b::7f00:1]",
        "https://x.example:444",
        "https://x.example\\@localhost",
    ],
)
def test_unsafe(url):
    with pytest.raises(ValueError):
        normalize(url)


def test_normalize():
    assert (
        normalize("../a?q=a%20b&utm_x=1&q=2#h", "https://Bücher.example:443/d/x")
        == "https://xn--bcher-kva.example/a?q=a%20b&q=2"
    )
    assert domain("https://www.kampus.ac.id/path") == "kampus.ac.id"
    assert competition_key("http://WWW.kampus.example/A/?q=3") == "kampus.example/A"


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data/"],
)
def test_ssrf_guard_blocks_private_hosts(url):
    allowed, reason = validate_safe_public_url(url)
    assert not allowed
    assert reason == "alamat_nonpublik"


def test_public_url_test_override_and_content_type():
    assert validate_safe_public_url("http://127.0.0.1/", allow_private_for_test=True)[0]
    assert is_allowed_content_type("text/html; charset=utf-8")
    assert is_allowed_content_type(None)
    assert not is_allowed_content_type("application/octet-stream")


async def test_anti_cloaking_tracks_redirect_and_meta_refresh():
    seen = []

    def serve(request):
        seen.append(request)
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "/meta"})
        if request.url.path == "/meta":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<meta http-equiv="refresh" content="0;url=/landing">',
            )
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<title>Halaman uji</title>"
        )

    async with AsyncAntiCloakingCrawler(
        httpx.MockTransport(serve), allow_private_for_test=True
    ) as crawler:
        result = await crawler.fetch("https://unit.example/start")
    assert result.status_code == 200
    assert result.final_landed_url == "https://unit.example/landing"
    assert result.redirect_chain == [
        "https://unit.example/start",
        "https://unit.example/meta",
        "https://unit.example/landing",
    ]
    assert seen[0].headers["user-agent"] == INDONESIAN_MOBILE_HEADERS["User-Agent"]
    assert seen[0].headers["accept-language"] == INDONESIAN_MOBILE_HEADERS["Accept-Language"]
    assert seen[0].headers["referer"] == "https://www.google.co.id/"


async def test_anti_cloaking_checks_server_redirect_destination(monkeypatch):
    def resolve(host, *_args, **_kwargs):
        address = "127.0.0.1" if host == "127.0.0.1" else "93.184.216.34"
        return [(2, 1, 6, "", (address, 443))]

    monkeypatch.setattr("zeuskiller.security.socket.getaddrinfo", resolve)
    wire = httpx.MockTransport(
        lambda request: httpx.Response(302, headers={"location": "http://127.0.0.1/admin"})
    )
    async with AsyncAntiCloakingCrawler(wire) as crawler:
        result = await crawler.fetch("https://unit.example/start")
    assert result.error == "alamat_nonpublik"
    assert result.redirect_chain == ["https://unit.example/start"]


async def test_anti_cloaking_follows_explicit_javascript_redirect():
    def serve(request):
        if request.url.path == "/start":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text="<script>window.location.href = '/landing';</script>",
            )
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<p>Tujuan</p>"
        )

    async with AsyncAntiCloakingCrawler(
        httpx.MockTransport(serve), allow_private_for_test=True
    ) as crawler:
        result = await crawler.fetch("https://unit.example/start")
    assert result.final_landed_url == "https://unit.example/landing"
    assert result.redirect_chain[-1] == "https://unit.example/landing"
    assert result.is_js_heavy_or_cloaked


async def test_anti_cloaking_bounds_streamed_html():
    body = Body(b"<html>" + b"x" * (MAX_HTML_BYTES + 100) + b"</html>")
    wire = httpx.MockTransport(
        lambda request: httpx.Response(
            200, headers={"content-type": "text/html"}, stream=body
        )
    )
    async with AsyncAntiCloakingCrawler(wire, allow_private_for_test=True) as crawler:
        result = await crawler.fetch("https://unit.example/large")
    assert len(result.html.encode()) == MAX_HTML_BYTES


def test_extracts_forensic_artifacts_and_limits_distilled_text():
    html = (
        "<html><head><title>Uji</title><meta name='description' content='Konten sintetis'>"
        "</head><body><h1>Informasi</h1><a href='/keluar'>Tautan keluar</a>"
        "<a href='https://wa.me/6281234567890'>Hubungi</a>"
        "<p>Pembayaran QRIS BCA 123456789012 dan kontak +62 812-3456-7890.</p>"
        "<script>const next = 'https://cdn.example/resource';</script>"
        + "<p>konten uji panjang</p>" * 1000
        + "</body></html>"
    )
    page = extract_page_artifacts(
        html, "https://unit.example/page", max_distilled_chars=6000
    )
    assert "https://unit.example/keluar" in page.outbound_links
    assert "https://cdn.example/resource" in page.outbound_links
    assert any("wa.me/6281234567890" in link for link in page.outbound_links)
    assert any("wa.me/6281234567890" in handle for handle in page.contact_handles)
    assert any(item.startswith("QRIS") for item in page.payment_endpoints)
    assert any(item.startswith("BCA 123456789012") for item in page.payment_endpoints)
    assert len(page.distilled_text) <= 6000


async def test_dns_pinning(monkeypatch):
    lookup = AsyncMock(return_value=[(2, 1, 6, "", ("93.184.216.34", 443))])
    dial = AsyncMock()
    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", lookup)
    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", dial)
    await PublicBackend().connect_tcp("sample.example", 443, 5)
    assert dial.await_args.args[0] == "93.184.216.34"
    lookup.return_value.append((2, 1, 6, "", ("10.0.0.2", 443)))
    with pytest.raises(PolicyError):
        await PublicBackend().connect_tcp("sample.example", 443, 5)
    assert dial.await_count == 1


class Body(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


@pytest.mark.parametrize("mode", ["redirect", "size", "robots", "compressed", "ok"])
async def test_policy(mode):
    cfg = settings().crawler.model_copy(update={"per_domain_delay": 0, "max_response_bytes": 1024})

    def serve(req):
        if req.url.path == "/robots.txt":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                stream=Body(b"User-agent: *\nDisallow: /p" if mode == "robots" else b""),
            )
        if mode == "redirect":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/"})
        headers = {"Content-Type": "text/html"}
        if mode == "compressed":
            headers["Content-Encoding"] = "gzip"
        return httpx.Response(
            200, headers=headers, stream=Body(b"a" * (2000 if mode == "size" else 32))
        )

    reserve = AsyncMock()
    async with Fetcher(cfg, {"site.example"}, reserve, httpx.MockTransport(serve)) as f:
        if mode == "ok":
            assert len((await f.fetch("https://site.example/p")).body) == 32
        else:
            with pytest.raises((PolicyError, FetchError)):
                await f.fetch("https://site.example/p")
    assert reserve.await_count == (1 if mode == "robots" else 2)
