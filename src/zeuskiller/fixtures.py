from __future__ import annotations

import re

import httpx

from .config import DATA


class FixtureBytes(httpx.AsyncByteStream):
    def __init__(self, data: bytes):
        self.data = data

    async def __aiter__(self):
        yield self.data


def fixture_response(request: httpx.Request) -> httpx.Response:
    key = request.url.path.lstrip("/")
    if request.url.host != "demo.example":
        raise ValueError("Host fixture salah")
    if key == "robots.txt":
        body, kind = b"User-agent: *\nAllow: /\n", "text/plain"
    elif re.fullmatch("[a-z]+", key) and (path := DATA / "fixtures" / (key + ".html")).is_file():
        body, kind = path.read_bytes(), "text/html"
    else:
        return httpx.Response(404)
    return httpx.Response(200, headers={"content-type": kind}, stream=FixtureBytes(body))
