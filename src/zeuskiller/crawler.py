from __future__ import annotations

import asyncio
import hashlib
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import httpx
from protego import Protego

from .config import Crawler, now
from .security import PolicyError, domain, normalize, transport
from .storage import event

AGENT = "ZEUSKILLER"
HTML = {"text/html", "application/xhtml+xml"}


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
