from __future__ import annotations

import asyncio
import hashlib
import re
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from html import unescape
from typing import Self
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup
from protego import Protego

from .config import Crawler, now
from .security import (
    MAX_HTML_BYTES,
    PolicyError,
    domain,
    is_allowed_content_type,
    normalize,
    transport,
    validate_safe_public_url,
)
from .storage import event

AGENT = "ZEUSKILLER"
HTML = {"text/html", "application/xhtml+xml"}
INDONESIAN_MOBILE_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
    ),
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
    "Referer": "https://www.google.co.id/",
}


@dataclass
class CrawlFetchResult:
    initial_url: str
    final_landed_url: str
    status_code: int
    html: str
    redirect_chain: list[str]
    is_js_heavy_or_cloaked: bool
    error: str | None = None


def _client_redirect(html: str) -> str | None:
    soup = BeautifulSoup(html, "html.parser")
    meta = soup.find("meta", attrs={"http-equiv": re.compile("^refresh$", re.IGNORECASE)})
    if meta:
        content = str(meta.get("content", ""))
        match = re.search(r"(?:^|;)\s*url\s*=\s*['\"]?([^;'\" ]+)", content, re.IGNORECASE)
        if match:
            return unescape(match.group(1).strip())
    patterns = (
        r"""(?:window\s*\.\s*location(?:\s*\.\s*href)?|location\s*\.\s*href)\s*=\s*(['"])(.*?)\1""",
        r"""(?:window\s*\.\s*)?location\s*\.\s*replace\s*\(\s*(['"])(.*?)\1\s*\)""",
    )
    for pattern in patterns:
        match = re.search(pattern, html, re.IGNORECASE | re.DOTALL)
        if match:
            return unescape(match.group(2).strip())
    return None


def _looks_js_heavy(html: str, has_client_redirect: bool = False) -> bool:
    scripts = re.findall(r"<script\b[^>]*>.*?</script\s*>", html, re.IGNORECASE | re.DOTALL)
    visible = re.sub(r"<[^>]+>", " ", html)
    visible = " ".join(visible.split())
    script_bytes = sum(len(script) for script in scripts)
    return has_client_redirect or bool(scripts and len(visible) < 120) or (
        script_bytes > 0 and script_bytes / max(len(html), 1) > 0.6
    )


class AsyncAntiCloakingCrawler:
    """Fetch bounded HTML while validating every server- and client-side redirect."""

    def __init__(
        self,
        wire: httpx.AsyncBaseTransport | None = None,
        *,
        allow_private_for_test: bool = False,
        timeout: float = 15,
        max_redirects: int = 6,
    ):
        self.allow_private_for_test = allow_private_for_test
        self.max_redirects = max_redirects
        self.client = httpx.AsyncClient(
            transport=wire or transport(5),
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(timeout),
            headers={**INDONESIAN_MOBILE_HEADERS, "Accept-Encoding": "identity"},
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.client.aclose()

    def _validate(self, url: str) -> tuple[bool, str]:
        return validate_safe_public_url(url, self.allow_private_for_test)

    async def fetch(self, url: str) -> CrawlFetchResult:
        initial_url = url
        valid, reason = self._validate(url)
        if not valid:
            return CrawlFetchResult(url, url, 0, "", [], False, reason)
        chain = [url]
        visited = {url}
        redirect_count = 0
        client_redirect_seen = False
        while True:
            try:
                async with self.client.stream("GET", url) as response:
                    status = response.status_code
                    if status in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not location:
                            return CrawlFetchResult(
                                initial_url, url, status, "", chain, False, "redirect_without_location"
                            )
                        target = urljoin(url, location)
                        valid, reason = self._validate(target)
                        if not valid:
                            return CrawlFetchResult(initial_url, url, status, "", chain, False, reason)
                        if target in visited or redirect_count >= self.max_redirects:
                            return CrawlFetchResult(
                                initial_url, url, status, "", chain, False, "redirect_limit_or_loop"
                            )
                        url = target
                        visited.add(url)
                        chain.append(url)
                        redirect_count += 1
                        continue

                    content_type = response.headers.get("content-type")
                    if not is_allowed_content_type(content_type):
                        return CrawlFetchResult(
                            initial_url, url, status, "", chain, False, "unsupported_content_type"
                        )
                    if response.headers.get("content-encoding", "identity").lower() not in {
                        "",
                        "identity",
                    }:
                        return CrawlFetchResult(
                            initial_url, url, status, "", chain, False, "compressed_content"
                        )
                    body = bytearray()
                    if response.is_stream_consumed:
                        body.extend(response.content[:MAX_HTML_BYTES])
                    else:
                        async for chunk in response.aiter_raw():
                            remaining = MAX_HTML_BYTES - len(body)
                            body.extend(chunk[:remaining])
                            if len(chunk) >= remaining:
                                break
                    page_html = bytes(body).decode("utf-8", errors="replace")
            except (httpx.HTTPError, OSError, TimeoutError):
                return CrawlFetchResult(initial_url, url, 0, "", chain, False, "request_failed")

            target = _client_redirect(page_html)
            if target:
                client_redirect_seen = True
                target = urljoin(url, target)
                valid, reason = self._validate(target)
                if not valid:
                    return CrawlFetchResult(initial_url, url, status, page_html, chain, True, reason)
                if target in visited or redirect_count >= self.max_redirects:
                    return CrawlFetchResult(
                        initial_url, url, status, page_html, chain, True, "redirect_limit_or_loop"
                    )
                url = target
                visited.add(url)
                chain.append(url)
                redirect_count += 1
                continue
            return CrawlFetchResult(
                initial_url,
                url,
                status,
                page_html,
                chain,
                _looks_js_heavy(page_html, client_redirect_seen),
            )


@dataclass
class Response:
    final: str
    status: int
    body: bytes
    mime: str
    headers: httpx.Headers
    history: list[str]
    duration: float
    stamp: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.body).hexdigest()


class FetchError(ValueError):
    def __init__(self, code: str, status: int = 0):
        super().__init__(code)
        self.status = status


def retry_after(value: str | None) -> float:
    if value:
        if value.strip().isdigit():
            return float(value.strip()[:12])
        try:
            return max(0, (parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            pass
    return 0


class Fetcher:
    def __init__(
        self,
        cfg: Crawler,
        scope: set[str],
        reserve: Callable[[], Awaitable[None]],
        wire: httpx.AsyncBaseTransport | None = None,
        session: str = "",
        cooldown: Callable[[str, float], Awaitable[None]] | None = None,
        admit: Callable[[str], Awaitable[None]] | None = None,
    ):
        self.admit = admit
        self.cfg, self.scope, self.reserve, self.session = cfg, scope, reserve, session
        self.cooldown = cooldown
        self.client = httpx.AsyncClient(
            transport=wire or transport(cfg.workers),
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(cfg.read_timeout, connect=cfg.connect_timeout),
        )
        self.locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.pace: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.slots: defaultdict[str, asyncio.Semaphore] = defaultdict(
            lambda: asyncio.Semaphore(cfg.per_domain_workers)
        )
        self.next_request: dict[str, float] = {}
        self.delays: dict[str, float] = {}
        self.robots: dict[str, Protego] = {}
        self.denied: set[str] = set()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self.client.aclose()

    def checked(self, url: str, base: str | None = None) -> str:
        result = normalize(url, base)
        if urlsplit(result).hostname not in self.scope:
            raise PolicyError("di_luar_cakupan")
        return result

    async def once(self, url: str, types: set[str]) -> Response:
        url = self.checked(url)
        key = domain(url)
        async with self.slots[key]:
            async with self.pace[key]:
                while (delay := self.next_request.get(key, 0) - time.monotonic()) > 0:
                    await asyncio.sleep(delay)
                await self.reserve()
                self.next_request[key] = time.monotonic() + max(
                    self.cfg.per_domain_delay, self.delays.get(key, 0)
                )
            req = httpx.Request(
                "GET",
                url,
                headers={
                    "User-Agent": AGENT + "/0.1",
                    "Accept-Encoding": "identity",
                    "Accept": ", ".join(sorted(types)),
                },
            )
            async with asyncio.timeout(self.cfg.connect_timeout + self.cfg.read_timeout):
                resp = await self.client.send(req, stream=True)
                try:
                    status = resp.status_code
                    if status == 429 or status == 503 and resp.headers.get("retry-after"):
                        wait = max(
                            2 * self.cfg.per_domain_delay,
                            retry_after(resp.headers.get("retry-after")),
                            1,
                        )
                        self.next_request[key] = max(
                            self.next_request[key], time.monotonic() + wait
                        )
                        if self.cooldown:
                            await self.cooldown(key, time.time() + wait)
                        event(
                            "rate_limit",
                            self.session,
                            component="crawler",
                            status=status,
                            seconds=wait,
                        )
                    mime = resp.headers.get("content-type", "").split(";")[0].strip().lower()
                    body = bytearray()
                    if 200 <= status < 300:
                        if mime not in types:
                            raise FetchError("tipe_konten", status)
                        if resp.headers.get("content-encoding", "identity").lower() not in {
                            "identity",
                            "",
                        }:
                            raise FetchError("konten_terkompresi", status)
                        if "attachment" in resp.headers.get("content-disposition", "").lower():
                            raise FetchError("lampiran", status)
                        if (
                            int(resp.headers.get("content-length") or 0)
                            > self.cfg.max_response_bytes
                        ):
                            raise FetchError("terlalu_besar", status)
                        async for piece in resp.aiter_raw():
                            if len(body) + len(piece) > self.cfg.max_response_bytes:
                                raise FetchError("terlalu_besar", status)
                            body.extend(piece)
                    return Response(url, status, bytes(body), mime, resp.headers, [], 0, now())
                finally:
                    await resp.aclose()
                    self.client.cookies.clear()

    async def request(self, url: str, types: set[str]) -> Response:
        for attempt in range(self.cfg.max_retries + 1):
            try:
                result = await self.once(url, types)
                if result.status not in {429, 502, 503, 504} or attempt == self.cfg.max_retries:
                    return result
            except (httpx.TransportError, OSError, TimeoutError):
                if attempt == self.cfg.max_retries:
                    raise FetchError("jaringan") from None
            event("retry", self.session, component="crawler", retry=attempt + 1)
            await asyncio.sleep(2**attempt)
        raise AssertionError

    async def allowed(self, url: str) -> None:
        origin = str(httpx.URL(url).copy_with(path="/", query=None))
        async with self.locks[origin]:
            if origin in self.denied:
                raise PolicyError("robots_tidak_tersedia")
            if origin not in self.robots:
                result = await self.request(origin + "robots.txt", {"text/plain", "text/robots"})
                if result.status in {404, 410}:
                    policy = Protego.parse("")
                elif result.status == 200:
                    policy = Protego.parse(result.body.decode("utf-8-sig", errors="replace"))
                else:
                    self.denied.add(origin)
                    raise FetchError("robots_tidak_tersedia", result.status)
                self.robots[origin] = policy
                delay = float(policy.crawl_delay(AGENT) or 0)
                rate = policy.request_rate(AGENT)
                if rate and rate.requests:
                    delay = max(delay, rate.seconds / rate.requests)
                key = domain(url)
                self.delays[key] = max(self.delays.get(key, 0), delay)
                self.next_request[key] = max(
                    self.next_request.get(key, 0), time.monotonic() + delay
                )
            if not self.robots[origin].can_fetch(url, AGENT):
                raise PolicyError("robots_melarang")

    async def fetch(self, raw: str, types: set[str] = HTML) -> Response:
        start = time.monotonic()
        url = self.checked(raw)
        history: list[str] = []
        while True:
            if self.admit:
                await self.admit(url)
            await self.allowed(url)
            result = await self.request(url, types)
            if result.status in {301, 302, 303, 307, 308}:
                if len(history) >= self.cfg.max_redirects or not result.headers.get("location"):
                    raise FetchError("batas_redirect", result.status)
                history.append(url)
                url = self.checked(result.headers["location"], url)
                if url in history:
                    raise FetchError("redirect_berulang", result.status)
                continue
            if not 200 <= result.status < 300:
                raise FetchError("status_http", result.status)
            result.history, result.duration = history, time.monotonic() - start
            return result
