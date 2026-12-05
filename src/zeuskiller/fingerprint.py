from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .security import public_ip, validate_safe_public_url


@dataclass
class TlsCertFingerprint:
    cert_sha256: str | None
    subject_cn: str | None
    issuer: str | None
    not_before: str | None
    not_after: str | None
    san_domains: list[str]


@dataclass
class TechnicalFingerprint:
    theme_fingerprint: str
    cms_or_theme_hints: list[str]
    asset_domain_hashes: list[str]
    tracker_ids: list[str]
    ad_networks: list[str]
    tls_cert: TlsCertFingerprint | None


_RANDOM_CLASS = re.compile(
    r"(?:[a-f0-9]{8,}|[0-9]{3,}|[a-z0-9]{12,})", re.IGNORECASE
)
_THEME_PATH = re.compile(r"/wp-content/themes/([^/?#\s\"']+)", re.IGNORECASE)
_TRACKER_PATTERNS = {
    "GA4": re.compile(r"\bG-[A-Z0-9]{4,}\b", re.IGNORECASE),
    "UA": re.compile(r"\bUA-\d{4,}-\d+\b", re.IGNORECASE),
    "GTM": re.compile(r"\bGTM-[A-Z0-9]{4,}\b", re.IGNORECASE),
    "META_PIXEL": re.compile(
        r"""(?:fbq\s*\(\s*['"]init['"]\s*,\s*['"]|facebook\.com/tr\?id=)(\d{5,})""",
        re.IGNORECASE,
    ),
    "TIKTOK_PIXEL": re.compile(
        r"""ttq\s*\.\s*load\s*\(\s*['"]([A-Z0-9_-]{5,})['"]""", re.IGNORECASE
    ),
    "HISTATS": re.compile(
        r"\bhistats_uid\s*=\s*['\"]?(\d{4,})|Histats\.start\s*\(\s*\d+\s*,\s*['\"]?(\d{4,})",
        re.IGNORECASE,
    ),
    "YANDEX": re.compile(r"\bym\s*\(\s*(\d{4,})\s*[,)]", re.IGNORECASE),
}
_AD_NETWORKS = {
    "exoclick": re.compile(r"(?:exoclick|exo-click)", re.IGNORECASE),
    "popads": re.compile(r"popads", re.IGNORECASE),
    "propellerads": re.compile(r"propellerads|propeller\s+ads", re.IGNORECASE),
    "adsterra": re.compile(r"adsterra", re.IGNORECASE),
    "mgid": re.compile(r"\bmgid\b|mgid\.com", re.IGNORECASE),
    "galaksion": re.compile(r"galaksion", re.IGNORECASE),
    "juicyads": re.compile(r"juicyads", re.IGNORECASE),
    "adcash": re.compile(r"adcash", re.IGNORECASE),
}
_AD_HOST = re.compile(r"(?:^|[.-])(?:ads?|advert|popunder|popads)(?:[.-]|$)", re.IGNORECASE)


def _name_parts(value: Any) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    if not isinstance(value, tuple):
        return result
    for section in value:
        if not isinstance(section, tuple):
            continue
        for item in section:
            if (
                isinstance(item, tuple)
                and len(item) == 2
                and isinstance(item[0], str)
                and isinstance(item[1], str)
            ):
                result.append((item[0], item[1]))
    return result


def _cert_name(parts: list[tuple[str, str]], preferred: str) -> str | None:
    for key, value in parts:
        if key.casefold() == preferred.casefold():
            return value
    return ", ".join(f"{key}={value}" for key, value in parts) or None


def inspect_tls_certificate(
    hostname: str,
    port: int = 443,
    timeout: float = 8.0,
    allow_private_for_test: bool = False,
) -> TlsCertFingerprint | None:
    host = hostname.strip().rstrip(".")
    if not host or any(char in host for char in "/?#@\r\n"):
        return None
    try:
        ipaddress.ip_address(host)
        safe_host = f"[{host}]" if ":" in host else host
    except ValueError:
        safe_host = host
    suffix = f":{port}" if port != 443 else ""
    try:
        allowed, _ = validate_safe_public_url(
            f"https://{safe_host}{suffix}/",
            allow_private_for_test=allow_private_for_test,
        )
    except (OSError, ValueError):
        return None
    if not allowed:
        return None

    addresses: list[str] = []
    try:
        for dns_entry in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            ip_text = str(dns_entry[4][0]).split("%", 1)[0]
            if not allow_private_for_test:
                ip_text = public_ip(ip_text)
            else:
                ip_text = ipaddress.ip_address(ip_text).compressed
            addresses.append(ip_text)
        if not addresses:
            return None
    except (OSError, ValueError):
        return None

    context = ssl.create_default_context()
    for address_ip in addresses:
        raw_socket = None
        try:
            raw_socket = socket.create_connection((address_ip, port), timeout=timeout)
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                raw_socket = None
                der = tls_socket.getpeercert(binary_form=True)
                certificate = tls_socket.getpeercert()
            if not der or not isinstance(certificate, dict):
                return None
            subject = _name_parts(certificate.get("subject", ()))
            issuer = _name_parts(certificate.get("issuer", ()))
            san_values = certificate.get("subjectAltName", ())
            san: set[str] = set()
            if isinstance(san_values, tuple):
                for entry in san_values:
                    if (
                        isinstance(entry, tuple)
                        and len(entry) == 2
                        and entry[0] == "DNS"
                        and isinstance(entry[1], str)
                        and entry[1].casefold().rstrip(".")
                        != host.casefold().rstrip(".")
                    ):
                        san.add(entry[1].rstrip("."))
            not_before = certificate.get("notBefore")
            not_after = certificate.get("notAfter")
            return TlsCertFingerprint(
                cert_sha256=hashlib.sha256(der).hexdigest(),
                subject_cn=_cert_name(subject, "commonName"),
                issuer=_cert_name(issuer, "commonName"),
                not_before=not_before if isinstance(not_before, str) else None,
                not_after=not_after if isinstance(not_after, str) else None,
                san_domains=sorted(san, key=str.casefold),
            )
        except (OSError, ssl.SSLError, TimeoutError, ValueError):
            if raw_socket is not None:
                raw_socket.close()
    return None


def _normalized_class(node) -> str:
    classes = node.get("class", [])
    if not isinstance(classes, list) or not classes:
        return ""
    value = str(classes[0]).casefold()
    value = _RANDOM_CLASS.sub("#", value)
    return re.sub(r"[-_]{2,}", "-", value).strip("-_")


def _asset_urls(soup: BeautifulSoup, base_url: str) -> set[str]:
    assets: set[str] = set()
    for node in soup.find_all(True):
        name = node.name.casefold() if isinstance(node.name, str) else ""
        candidates: list[str] = []
        if name == "script":
            candidates = [str(node.get("src", ""))]
        elif name in {"img", "source"}:
            raw_srcset = node.get("srcset", "")
            srcset = (
                str(raw_srcset).split(",", 1)[0].strip().split(" ")[0]
                if raw_srcset
                else ""
            )
            candidates = [str(node.get("src", "")), srcset]
        elif name == "link":
            raw_rel = node.get("rel")
            if isinstance(raw_rel, list):
                rel = " ".join(raw_rel).casefold()
            elif isinstance(raw_rel, str):
                rel = raw_rel.casefold()
            else:
                rel = ""
            href = str(node.get("href", ""))
            if "stylesheet" in rel or any(
                href.casefold().split("?", 1)[0].endswith(ext)
                for ext in (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")
            ):
                candidates = [href]
        for raw in candidates:
            if not isinstance(raw, str) or not raw.strip():
                continue
            try:
                target = urlsplit(urljoin(base_url, raw.strip()))
            except ValueError:
                continue
            if target.scheme in {"http", "https"} and target.hostname:
                assets.add(target.hostname.casefold().rstrip("."))
    return assets


def extract_technical_fingerprint(
    html: str,
    base_url: str,
    tls_cert: TlsCertFingerprint | None = None,
) -> TechnicalFingerprint:
    soup = BeautifulSoup(html, "html.parser")
    structure = [
        f"{node.name.casefold()}.{_normalized_class(node)}"
        for node in soup.find_all(True, limit=120)
    ]
    theme_fingerprint = hashlib.sha256("\n".join(structure).encode("utf-8")).hexdigest()

    lower_html = html.casefold()
    hints = {
        f"wp-theme:{match.group(1).casefold()}"
        for match in _THEME_PATH.finditer(html)
    }
    if re.search(r"<link\b[^>]*rel=['\"][^'\"]*amphtml|amp-boilerplate|cdn\.ampproject\.org", lower_html):
        hints.add("amp-framework")
    if re.search(r"white[\s_-]?label|white-label-slot", lower_html):
        hints.add("white-label-slot")
    if re.search(r"\b(?:jwplayer|videojs|video-js|clappr|plyr)\b", lower_html):
        hints.add("custom-streaming-player")

    trackers: set[str] = set()
    for prefix, pattern in _TRACKER_PATTERNS.items():
        trackers.update(
            f"{prefix}:{next((group for group in match.groups() if group), match.group(0))}"
            for match in pattern.finditer(html)
        )

    ad_networks = {
        name for name, pattern in _AD_NETWORKS.items() if pattern.search(html)
    }
    source_hosts: set[str] = set()
    for raw_url in re.findall(
        r"""(?:src|href)\s*=\s*['"]([^'"]+)['"]""", html, re.IGNORECASE
    ):
        try:
            asset = urlsplit(urljoin(base_url, raw_url))
        except ValueError:
            continue
        if asset.hostname:
            source_hosts.add(asset.hostname.casefold().rstrip("."))
    ad_networks.update(host for host in source_hosts if _AD_HOST.search(host))
    base_host = (urlsplit(base_url).hostname or "").casefold().rstrip(".")
    asset_hashes = {
        hashlib.sha256(host.encode("utf-8")).hexdigest()
        for host in _asset_urls(soup, base_url)
        if host != base_host
    }
    return TechnicalFingerprint(
        theme_fingerprint=theme_fingerprint,
        cms_or_theme_hints=sorted(hints, key=str.casefold),
        asset_domain_hashes=sorted(asset_hashes),
        tracker_ids=sorted(trackers, key=str.casefold),
        ad_networks=sorted(ad_networks, key=str.casefold),
        tls_cert=tls_cert,
    )
