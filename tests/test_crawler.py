import asyncio
from unittest.mock import AsyncMock

import httpcore
import httpx
import pytest

from zeuskiller.config import settings
from zeuskiller.crawler import Fetcher, FetchError
from zeuskiller.security import PolicyError, PublicBackend, competition_key, domain, normalize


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
