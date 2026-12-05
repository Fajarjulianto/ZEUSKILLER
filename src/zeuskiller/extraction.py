from __future__ import annotations

import codecs
import hashlib
import re
import shlex
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .crawler import Response
from .fingerprint import TechnicalFingerprint, extract_technical_fingerprint
from .security import PolicyError, clean, domain, normalize, redact


@dataclass
class Page:
    original: str
    final: str
    domain: str
    status: int
    title: str
    description: str
    keywords: str
    text: str
    headings: list[str]
    links: list[tuple[str, str]]
    alt: list[str]
    lang: str
    history: list[str]
    duration: float
    length: int
    hash: str
    stamp: str
    near_duplicate_of: int | None = None
    rendered_hash: str | None = None

    def fields(self) -> dict[str, str]:
        return {
            "title": self.title,
            "description": self.description,
            "body": self.text,
            "headings": " ".join(self.headings),
            "keywords": self.keywords,
            "links": " ".join(x[0] for x in self.links),
            "alt": " ".join(self.alt),
        }


@dataclass
class ExtractedPage:
    base_url: str
    title: str
    meta_desc: str
    headings: list[str]
    cta_signals: list[str]
    outbound_links: list[str]
    payment_endpoints: list[str]
    contact_handles: list[str]
    content_fingerprint: str
    distilled_text: str
    raw_html: str
    raw_html_sha256: str = ""
    captured_at_utc: str = ""
    replay_curl: str = ""
    technical_fingerprint: TechnicalFingerprint | None = None


_PAYMENT_NAME = re.compile(
    r"\b(?:BCA|BRI|BNI|Mandiri|BSI|SeaBank|Bank\s+Jago|"
    r"QRIS|DANA|OVO|GoPay|Go-Pay|LinkAja|ShopeePay)\b",
    re.IGNORECASE,
)
_ACCOUNT_NUMBER = re.compile(r"(?<!\d)\d{10,16}(?!\d)")
_PHONE_NUMBER = re.compile(
    r"(?<!\w)(?:\+?62[\s().-]*8|08[1-9])(?:[\d\s().-]{6,14}\d)(?!\w)"
)
_CONTACT_URL = re.compile(
    r"https?://(?:[\w.-]*\.)?(?:wa\.me|api\.whatsapp\.com|t\.me)/[^\s\"'<>]+",
    re.IGNORECASE,
)
_EXPLICIT_URL = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_CTA = re.compile(r"\b(?:daftar|login|deposit|order|download)\b", re.IGNORECASE)
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def build_replay_curl(url: str, headers: dict[str, str] | None = None) -> str:
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        username = parsed.username
        password = parsed.password
    except ValueError:
        raise ValueError("URL replay harus berupa URL HTTP(S) valid tanpa kredensial") from None
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or username is not None
        or password is not None
        or any(
            char.isspace() or ord(char) < 32 or ord(char) == 127 or char == "\\"
            for char in url
        )
    ):
        raise ValueError("URL replay harus berupa URL HTTP(S) valid tanpa kredensial")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Port URL replay tidak valid") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Port URL replay tidak valid")

    parts = ["curl", "-sS", "-i", "-L"]
    for name, value in (headers or {}).items():
        if (
            not _HEADER_NAME.fullmatch(name)
            or any(ord(char) < 32 and char != "\t" or ord(char) == 127 for char in value)
        ):
            raise ValueError("Header replay tidak valid")
        parts.extend(("-H", f"{name}: {value}"))
    parts.extend(("--", url))
    return " ".join(shlex.quote(part) for part in parts)


def extract_page_artifacts(
    html: str,
    base_url: str,
    max_distilled_chars: int = 6000,
    headers: dict[str, str] | None = None,
) -> ExtractedPage:
    soup = BeautifulSoup(html, "html.parser")
    title = clean(soup.title.get_text(" ", strip=True)) if soup.title else ""
    description_tag = soup.find(
        "meta", attrs={"name": re.compile("^description$", re.IGNORECASE)}
    ) or soup.find("meta", attrs={"property": re.compile("^og:description$", re.IGNORECASE)})
    meta_desc = (
        clean(str(description_tag.get("content", ""))) if description_tag else ""
    )

    links: set[str] = set()

    def add_link(raw: str) -> None:
        target = urljoin(base_url, raw.strip())
        parsed = urlsplit(target)
        if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
            links.add(target.rstrip(".,);]"))

    for tag_name, attr in (("a", "href"), ("iframe", "src"), ("form", "action")):
        for node in soup.find_all(tag_name):
            raw = node.get(attr)
            if isinstance(raw, str) and raw.strip():
                add_link(raw)
    for script in soup.find_all("script"):
        if script.string:
            for match in _EXPLICIT_URL.finditer(script.string):
                add_link(match.group(0).rstrip(".,);]"))

    for node in soup.find_all(("script", "style", "noscript", "svg")):
        node.decompose()
    for nav in soup.find_all("nav"):
        if len(clean(nav.get_text(" ", strip=True))) > 120:
            nav.decompose()
    raw_text = clean(
        soup.body.get_text(" ", strip=True) if soup.body else soup.get_text(" ", strip=True)
    )
    fingerprint = hashlib.sha256(raw_text.casefold().encode("utf-8")).hexdigest()

    payment_values: set[str] = set()
    for match in _PAYMENT_NAME.finditer(raw_text):
        label = clean(match.group(0))
        nearby = raw_text[match.end() : match.end() + 48]
        account = _ACCOUNT_NUMBER.search(nearby)
        payment_values.add(f"{label} {account.group(0)}" if account else label)

    contacts = {match.group(0).rstrip(".,);]") for match in _CONTACT_URL.finditer(html)}
    for match in _PHONE_NUMBER.finditer(raw_text):
        compact = re.sub(r"[\s().-]", "", match.group(0))
        if compact.startswith("0062"):
            compact = "+" + compact[2:]
        contacts.add(compact)
    for url in links:
        if re.search(r"(?:wa\.me|api\.whatsapp\.com|t\.me)/", url, re.IGNORECASE):
            contacts.add(url)
    headings = [
        clean(node.get_text(" ", strip=True))
        for node in soup.find_all(re.compile(r"^h[1-6]$"))
        if clean(node.get_text(" ", strip=True))
    ]
    cta_values = sorted(
        {
            clean(node.get_text(" ", strip=True))
            for node in soup.find_all(("a", "button"))
            if _CTA.search(node.get_text(" ", strip=True))
        },
        key=str.casefold,
    )
    distilled = "\n".join(
        (
            f"TITLE: {title}",
            f"META_DESC: {meta_desc}",
            f"HEADINGS: {' | '.join(headings)}",
            f"CTA_SIGNALS: {' | '.join(cta_values)}",
            f"BODY: {raw_text}",
        )
    )
    limit = max(0, max_distilled_chars)
    distilled = distilled[:limit]
    return ExtractedPage(
        base_url=base_url,
        title=title,
        meta_desc=meta_desc,
        headings=headings,
        cta_signals=cta_values,
        outbound_links=sorted(links, key=lambda value: (value.casefold(), value)),
        payment_endpoints=sorted(payment_values, key=lambda value: (value.casefold(), value)),
        contact_handles=sorted(contacts, key=lambda value: (value.casefold(), value)),
        content_fingerprint=fingerprint,
        distilled_text=distilled,
        raw_html=html,
        raw_html_sha256=hashlib.sha256(html.encode("utf-8")).hexdigest(),
        captured_at_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        replay_curl=build_replay_curl(base_url, headers),
        technical_fingerprint=extract_technical_fingerprint(html, base_url),
    )


def excerpt(value: str, limit: int) -> str:
    return redact(clean(value[: limit * 4]))[:limit]


def extract(original: str, response: Response) -> Page:
    if response.body.count(b"<") > 40000:
        raise PolicyError("html_terlalu_rumit")
    match = re.search(
        r"charset=[\"']?([\w-]+)", response.headers.get("content-type", ""), re.IGNORECASE
    )
    encoding = None
    if match:
        try:
            encoding = codecs.lookup(match[1]).name
        except LookupError:
            pass
    soup = BeautifulSoup(response.body, "lxml", from_encoding=encoding)

    def meta(name: str) -> str:
        item = soup.find("meta", attrs={"name": re.compile("^" + name + "$", re.IGNORECASE)})
        return excerpt(str(item.get("content", "")), 1000) if item else ""

    title = excerpt(soup.title.get_text(" ", strip=True), 300) if soup.title else ""
    description, keywords = meta("description"), meta("keywords")
    lang = clean(str(soup.html.get("lang", "")))[:32] if soup.html else ""
    for tag in soup.select(
        "script,style,svg,nav,noscript,template,head,iframe,[hidden],[aria-hidden=true]"
    ):
        if tag.parent:
            tag.decompose()
    headings = [
        excerpt(n.get_text(" ", strip=True), 240)
        for n in soup.find_all(re.compile("^h[1-6]$"), limit=32)
    ]
    links: list[tuple[str, str]] = []
    for anchor in soup.find_all("a", href=True, limit=100):
        try:
            link = normalize(str(anchor["href"]), response.final)
            links.append((excerpt(anchor.get_text(" ", strip=True), 160), link))
        except ValueError:
            continue
    alt = [excerpt(str(n["alt"]), 160) for n in soup.find_all("img", alt=True, limit=40)]
    text = excerpt(soup.get_text(" ", strip=True), 16000)
    return Page(
        original,
        response.final,
        domain(response.final),
        response.status,
        title,
        description,
        keywords,
        text,
        headings,
        links,
        alt,
        lang,
        response.history,
        response.duration,
        len(response.body),
        response.digest,
        response.stamp,
    )


def relevance(page: Page) -> dict:
    data = f"{page.text} {page.title} {page.description}".casefold()
    indicators = []
    if page.lang.lower().split("-")[0] == "id":
        indicators.append("metadata bahasa Indonesia")
    for label, pattern in [
        ("mata uang", r"\b(?:idr|rupiah|rp\.?\s*\d)"),
        ("geografi", r"\b(?:indonesia|jakarta|bandung|surabaya|medan|makassar)\b"),
        (
            "bahasa",
            r"\b(?:layanan|pendaftaran|sekarang|pengunjung|penelitian|masyarakat|menurut)\b",
        ),
    ]:
        if re.search(pattern, data):
            indicators.append(label)
    if (urlsplit(page.final).hostname or "").endswith(".id"):
        indicators.append("domain .id")
    likely = bool(set(indicators) - {"domain .id"})
    return {
        "classification": "LIKELY" if likely else "UNKNOWN",
        "indicators": indicators,
        "uncertain": not likely,
        "explanation": ", ".join(indicators) or "Tidak ada indikator",
    }
