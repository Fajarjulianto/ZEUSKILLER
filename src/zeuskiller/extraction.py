from __future__ import annotations

import codecs
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from .crawler import Response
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
