from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import unicodedata
from urllib.parse import unquote_plus, urljoin, urlsplit, urlunsplit

import httpcore
import httpx
import idna
import tldextract

MAX_HTML_BYTES = 2 * 1024 * 1024

suffixes = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)
ESC = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-_])")
TRANSITION = tuple(
    ipaddress.ip_network(v)
    for v in (
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "2001::/32",
        "::/96",
    )
)


class PolicyError(ValueError):
    """Stable reason code safe to include in local logs."""


def validate_safe_public_url(
    url: str, allow_private_for_test: bool = False
) -> tuple[bool, str]:
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return False, "skema_atau_otoritas"
        if parsed.username is not None or parsed.password is not None:
            return False, "otoritas_tidak_valid"
        port = parsed.port
        host = parsed.hostname.rstrip(".")
        if not host or "%" in host:
            return False, "host_tidak_valid"
        if allow_private_for_test:
            return True, "ok"
        addresses = socket.getaddrinfo(
            host,
            port or (443 if parsed.scheme.lower() == "https" else 80),
            type=socket.SOCK_STREAM,
        )
    except (OSError, UnicodeError, ValueError):
        return False, "dns_atau_url_tidak_valid"
    if not addresses:
        return False, "dns_kosong"

    for address in addresses:
        ip_text = address[4][0]
        if not isinstance(ip_text, str):
            return False, "alamat_ip_tidak_valid"
        try:
            ip = ipaddress.ip_address(ip_text.split("%", 1)[0])
        except (IndexError, ValueError):
            return False, "alamat_ip_tidak_valid"
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        ):
            return False, "alamat_nonpublik"
    return True, "ok"


def is_allowed_content_type(content_type: str | None) -> bool:
    if not content_type or not content_type.strip():
        return True
    mime = content_type.split(";", 1)[0].strip().lower()
    return mime in {
        "text/html",
        "application/xhtml+xml",
        "text/plain",
        "application/json",
    }


def clean(value: str) -> str:
    value = ESC.sub("", unicodedata.normalize("NFKC", value))
    return " ".join(
        "".join(
            c if c.isspace() or unicodedata.category(c)[0] != "C" else " " for c in value
        ).split()
    )


def redact(value: str) -> str:
    value = re.sub(
        r"(?i)\b(?:bearer\s+\S+|(?:token|api[_-]?key|password|sandi|secret)\s*[:=]\s*\S+|sk-[\w-]{8,})",
        "[rahasia]",
        value,
    )
    value = re.sub(r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[\w-]+", "[email]", value)
    value = re.sub(r"(?<!\w)\+?\d[\d ().-]{6,}\d(?!\w)", "[nomor]", value)
    return re.sub(r"https?://\S+", "[tautan]", value, flags=re.IGNORECASE)


def safe_display(value: str) -> str:
    return re.sub(r"(?i)https?://", "hxxps[:]//", clean(value)).replace(".", "[.]")


def public_ip(text: str) -> str:
    ip = ipaddress.ip_address(text)
    if (
        not ip.is_global
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or "%" in text
        or isinstance(ip, ipaddress.IPv6Address)
        and (ip.ipv4_mapped or any(ip in block for block in TRANSITION))
    ):
        raise PolicyError("alamat_nonpublik")
    return str(ip)


def hostname(raw: str) -> str:
    host = raw.rstrip(".").lower()
    if not host or "%" in host:
        raise PolicyError("host_tidak_valid")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            host = idna.encode(host, uts46=True, std3_rules=True).decode()
        except idna.IDNAError:
            raise PolicyError("host_tidak_valid") from None
        if (
            "." not in host
            or host.endswith((".localhost", ".local", ".internal", ".home.arpa"))
            or re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", host)
        ):
            raise PolicyError("host_nonpublik")
        return host
    return public_ip(host)


def normalize(raw: str, base: str | None = None) -> str:
    if (
        not isinstance(raw, str)
        or len(raw) > 4096
        or any(c.isspace() or unicodedata.category(c)[0] == "C" or c == "\\" for c in raw)
    ):
        raise PolicyError("url_tidak_valid")
    u = urlsplit(urljoin(base, raw) if base else raw)
    if u.scheme not in {"http", "https"} or not u.hostname or "@" in u.netloc:
        raise PolicyError("skema_atau_otoritas")
    if re.search(
        r"(?i)(?:^|[&#;])(?:access_token|refresh_token|token|api[_-]?key|password|secret|signature|x-amz-signature)=",
        unquote_plus(u.query + "&" + u.fragment),
    ):
        raise PolicyError("url_memuat_rahasia")
    host = hostname(u.hostname)
    port = u.port
    if port is not None and port != (443 if u.scheme == "https" else 80):
        raise PolicyError("port_di_luar_cakupan")
    netloc = f"[{host}]" if ":" in host else host
    try:
        path = httpx.URL(urlunsplit((u.scheme, netloc, u.path or "/", "", ""))).raw_path.decode()
        query = "&".join(
            item
            for item in u.query.split("&")
            if not (
                (name := unquote_plus(item.partition("=")[0]).lower()).startswith("utm_")
                or name in {"gclid", "fbclid"}
            )
        )
        return str(httpx.URL(urlunsplit((u.scheme, netloc, path, query, ""))))
    except httpx.InvalidURL:
        raise PolicyError("url_tidak_valid") from None


def domain(url: str) -> str:
    host = urlsplit(url).hostname or ""
    result = suffixes(host)
    return result.top_domain_under_public_suffix or host


def competition_key(raw: str) -> str:
    u = urlsplit(raw)
    if len(raw) > 300 or u.port is not None or u.username is not None:
        raise PolicyError("format_kompetisi")
    normalized = urlsplit(normalize(raw))
    host = normalized.hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host.removeprefix("www.") + normalized.path.rstrip("/")
    raise PolicyError("format_kompetisi")


class PublicBackend(httpcore.AnyIOBackend):
    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        # TLS SNI, Host, certificate checks and pool keys retain the original hostname.
        async with asyncio.timeout(timeout):
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
            )
            addresses = [public_ip(str(info[4][0])) for info in infos]
            if not addresses:
                raise PolicyError("dns_kosong")
            return await super().connect_tcp(
                addresses[0], port, timeout, local_address, socket_options
            )


def transport(workers: int) -> httpx.AsyncHTTPTransport:
    import ssl

    transport = httpx.AsyncHTTPTransport(trust_env=False)
    # HTTPX exposes transports but no public backend injection parameter.
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=ssl.create_default_context(),
        network_backend=PublicBackend(),
        max_connections=workers,
        max_keepalive_connections=workers,
    )
    return transport
