import hashlib
import json
import shlex
import sqlite3
from datetime import datetime, timedelta

import httpx
import pytest

from zeuskiller.config import load_config
from zeuskiller.enumeration import DomainIntelligence, PassiveEnumerator
from zeuskiller.extraction import build_replay_curl, extract_page_artifacts
from zeuskiller.fingerprint import (
    TlsCertFingerprint,
    extract_technical_fingerprint,
    inspect_tls_certificate,
)
from zeuskiller.storage import StateStorage


async def test_passive_enumerator_reads_doh_crtsh_and_rdap_offline():
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "dns.google":
            rtype = request.url.params["type"]
            if rtype == "AAAA":
                return httpx.Response(503)
            data = {
                "A": [{"type": 1, "data": "203.0.113.10"}],
                "CNAME": [{"type": 5, "data": "edge.example.test."}],
                "NS": [{"type": 2, "data": "ns1.example.test."}],
                "MX": [{"type": 15, "data": "10 mail.example.test."}],
            }.get(rtype, [])
            return httpx.Response(200, json={"Status": 0, "Answer": data})
        if request.url.host == "cloudflare-dns.com":
            assert request.headers["accept"] == "application/dns-json"
            return httpx.Response(
                200, json={"Status": 0, "Answer": [{"type": 28, "data": "2001:db8::1"}]}
            )
        if request.url.host == "crt.sh":
            return httpx.Response(
                200,
                json=[
                    {"name_value": "*.WWW.example.test\nmail.example.test"},
                    {"common_name": "www.example.test"},
                    {"name_value": "notexample.test\n*.example.test"},
                ],
            )
        if request.url.host == "rdap.org":
            return httpx.Response(
                200,
                json={
                    "events": [{"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"}],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": [
                                "vcard",
                                [["fn", {}, "text", "Synthetic Registrar"]],
                            ],
                            "entities": [
                                {
                                    "roles": ["abuse"],
                                    "vcardArray": [
                                        "vcard",
                                        [["email", {}, "text", "abuse@example.test"]],
                                    ],
                                }
                            ],
                        }
                    ],
                },
            )
        raise AssertionError(f"Unexpected public endpoint: {request.url}")

    enumerator = PassiveEnumerator(httpx.MockTransport(respond))
    result = await enumerator.enumerate_domain("example.test")

    assert result.root_domain == "example.test"
    assert result.a_records == ["203.0.113.10"]
    assert result.aaaa_records == ["2001:db8::1"]
    assert result.cname_records == ["edge.example.test."]
    assert result.ns_records == ["ns1.example.test."]
    assert result.mx_records == ["10 mail.example.test."]
    assert result.passive_subdomains == ["mail.example.test", "www.example.test"]
    assert result.registrar_name == "Synthetic Registrar"
    assert result.abuse_emails == ["abuse@example.test"]
    assert result.domain_created_at == "2020-01-02T00:00:00Z"
    assert datetime.fromisoformat(result.enumerated_at_utc).utcoffset() == timedelta(0)
    assert any(request.url.params.get("q") == "%.example.test" for request in seen)
    assert all(request.method == "GET" for request in seen)


async def test_enumerator_handles_failures_and_can_skip_subdomains():
    enumerator = PassiveEnumerator(
        httpx.MockTransport(lambda _request: httpx.Response(503)), timeout=0.1
    )
    result = await enumerator.enumerate_domain("example.test", include_subdomains=False)
    assert isinstance(result, DomainIntelligence)
    assert not result.a_records
    assert not result.passive_subdomains
    assert result.registrar_name is None


def test_technical_fingerprint_extracts_themes_trackers_and_assets():
    html = """
    <html><body class="layout-839201">
      <link rel="stylesheet" href="https://static.cdn.test/theme.css">
      <script src="https://ads.example.test/ad.js"></script>
      <script>
        gtag('config', 'G-ABC123'); gtag('config', 'UA-123456-1');
        gtmId = 'GTM-AB12CD'; fbq('init', '123456789012345');
        ttq.load('PIXEL_12345'); histats_uid = 12345; ym(7654321, 'init');
      </script>
      <div class="main-992018"><section><h1>Test</h1>
      <a href="/wp-content/themes/flavor/style.css">Theme</a>
      <script src="https://cdn.ampproject.org/v0.js"></script>
      <script src="https://www.popads.net/script.js"></script>
      <div class="white-label-slot"></div><div class="jwplayer"></div>
      </section></div>
    </body></html>
    """
    fingerprint = extract_technical_fingerprint(html, "https://site.example.test/")

    assert "wp-theme:flavor" in fingerprint.cms_or_theme_hints
    assert "amp-framework" in fingerprint.cms_or_theme_hints
    assert "white-label-slot" in fingerprint.cms_or_theme_hints
    assert "custom-streaming-player" in fingerprint.cms_or_theme_hints
    assert set(fingerprint.asset_domain_hashes) == {
        hashlib.sha256(host.encode()).hexdigest()
        for host in ("static.cdn.test", "ads.example.test", "cdn.ampproject.org", "www.popads.net")
    }
    assert {
        "GA4:G-ABC123",
        "UA:UA-123456-1",
        "GTM:GTM-AB12CD",
        "META_PIXEL:123456789012345",
        "TIKTOK_PIXEL:PIXEL_12345",
        "HISTATS:12345",
        "YANDEX:7654321",
    } <= set(fingerprint.tracker_ids)
    assert {"popads", "ads.example.test"} <= set(fingerprint.ad_networks)
    assert len(fingerprint.theme_fingerprint) == 64


def test_dom_fingerprint_normalizes_random_class_tokens_and_preserves_tls():
    certificate = TlsCertFingerprint(
        "a" * 64, "site.example.test", "Synthetic CA", "start", "end", ["other.test"]
    )
    first = extract_technical_fingerprint(
        "<main class='layout-123456'><p>one</p></main>",
        "https://site.example.test",
        certificate,
    )
    second = extract_technical_fingerprint(
        "<main class='layout-987654'><p>two</p></main>",
        "https://site.example.test",
    )
    assert first.theme_fingerprint == second.theme_fingerprint
    assert first.tls_cert == certificate


def test_tls_inspector_rejects_private_targets_before_opening_a_socket(monkeypatch):
    monkeypatch.setattr(
        "zeuskiller.fingerprint.validate_safe_public_url",
        lambda *_args, **_kwargs: (False, "alamat_nonpublik"),
    )
    monkeypatch.setattr(
        "zeuskiller.fingerprint.socket.create_connection",
        lambda *_args, **_kwargs: pytest.fail("socket must not be opened"),
    )
    assert inspect_tls_certificate("127.0.0.1") is None


def test_tls_inspector_extracts_certificate_fields_without_network(monkeypatch):
    class FakeTlsSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def getpeercert(self, binary_form=False):
            if binary_form:
                return b"synthetic-certificate"
            return {
                "subject": ((("commonName", "site.example.test"),),),
                "issuer": ((("commonName", "Synthetic CA"),),),
                "notBefore": "Jan 01 00:00:00 2025 GMT",
                "notAfter": "Jan 01 00:00:00 2027 GMT",
                "subjectAltName": (
                    ("DNS", "site.example.test"),
                    ("DNS", "alt.example.test"),
                    ("DNS", "*.example.test"),
                ),
            }

    class FakeContext:
        def wrap_socket(self, _sock, server_hostname):
            assert server_hostname == "site.example.test"
            return FakeTlsSocket()

    class FakeSocket:
        def close(self):
            pass

    monkeypatch.setattr(
        "zeuskiller.fingerprint.validate_safe_public_url",
        lambda *_args, **_kwargs: (True, "ok"),
    )
    monkeypatch.setattr(
        "zeuskiller.fingerprint.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (2, 1, 6, "", ("93.184.216.34", 443))
        ],
    )
    monkeypatch.setattr(
        "zeuskiller.fingerprint.socket.create_connection",
        lambda *_args, **_kwargs: FakeSocket(),
    )
    monkeypatch.setattr("zeuskiller.fingerprint.ssl.create_default_context", FakeContext)

    result = inspect_tls_certificate("site.example.test")
    assert result is not None
    assert result.cert_sha256 == hashlib.sha256(b"synthetic-certificate").hexdigest()
    assert result.subject_cn == "site.example.test"
    assert result.issuer == "Synthetic CA"
    assert result.not_before == "Jan 01 00:00:00 2025 GMT"
    assert result.not_after == "Jan 01 00:00:00 2027 GMT"
    assert result.san_domains == ["*.example.test", "alt.example.test"]


def test_extraction_adds_reproducibility_and_technical_fingerprint():
    html = "<html><head><title>Synthetic</title></head><body><main>sample</main></body></html>"
    headers = {"User-Agent": "ZEUS test; $(echo unsafe)"}
    page = extract_page_artifacts(html, "https://example.test/page", headers=headers)
    parts = shlex.split(page.replay_curl)

    assert parts[:4] == ["curl", "-sS", "-i", "-L"]
    assert parts[parts.index("-H") + 1] == "User-Agent: ZEUS test; $(echo unsafe)"
    assert parts[-2:] == ["--", "https://example.test/page"]
    assert page.raw_html_sha256 == hashlib.sha256(html.encode()).hexdigest()
    assert datetime.fromisoformat(page.captured_at_utc).utcoffset() == timedelta(0)
    assert page.technical_fingerprint is not None
    assert page.technical_fingerprint.theme_fingerprint


def test_build_replay_curl_rejects_unsafe_urls_and_header_newlines():
    with pytest.raises(ValueError):
        build_replay_curl("javascript:alert(1)")
    with pytest.raises(ValueError):
        build_replay_curl("https://example.test", {"X-Test": "safe\r\nInjected: yes"})


def test_step4_storage_is_additive_and_persists_fingerprints(tmp_path):
    path = tmp_path / "state.db"
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE forensic_artifacts(
                id INTEGER PRIMARY KEY,
                url_id INTEGER NOT NULL UNIQUE,
                final_landed_url TEXT,
                http_status INTEGER,
                redirect_chain_json TEXT NOT NULL DEFAULT '[]',
                payment_endpoints_json TEXT NOT NULL DEFAULT '[]',
                contact_handles_json TEXT NOT NULL DEFAULT '[]',
                outbound_links_json TEXT NOT NULL DEFAULT '[]',
                content_fingerprint TEXT,
                screenshot_path TEXT,
                captured_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )"""
        )
    storage = StateStorage(path)
    columns = {
        row[1] for row in sqlite3.connect(path).execute("PRAGMA table_info(forensic_artifacts)")
    }
    assert {"raw_html_sha256", "captured_at_utc", "replay_curl", "theme_fingerprint"} <= columns

    fingerprint = extract_technical_fingerprint(
        "<html><script>gtag('config','G-ABC123')</script></html>",
        "https://site.example.test",
        TlsCertFingerprint("cert-hash", "site.example.test", "CA", "from", "to", ["alt.test"]),
    )
    result = storage.enqueue_urls(
        ["https://example.test/page"],
        "test",
        load_config().allowlist,
    )
    assert result["enqueued"] == 1
    url_id = storage.claim_next_batch()[0]["id"]
    storage.save_forensic_artifact(
        url_id,
        raw_html_sha256="html-hash",
        captured_at_utc="2026-01-01T00:00:00Z",
        replay_curl="curl -sS -i -L -- https://example.test/page",
        technical_fingerprint=fingerprint,
    )
    intelligence = DomainIntelligence(
        "example.test",
        ["203.0.113.10"],
        [],
        [],
        [],
        [],
        ["www.example.test"],
        "Synthetic Registrar",
        ["abuse@example.test"],
        "2020-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z",
    )
    storage.save_domain_intelligence(
        intelligence,
        tls_cert_sha256="cert-hash",
        tls_issuer="CA",
        tls_san_domains=["alt.test"],
    )
    with sqlite3.connect(path) as connection:
        artifact = connection.execute(
            "SELECT raw_html_sha256,theme_fingerprint,tracker_ids_json,tls_cert_sha256 "
            "FROM forensic_artifacts WHERE url_id=?",
            (url_id,),
        ).fetchone()
        domain_record = connection.execute(
            "SELECT a_records_json,abuse_emails_json,tls_san_domains_json "
            "FROM domain_intelligence WHERE root_domain='example.test'"
        ).fetchone()
    assert artifact == (
        "html-hash",
        fingerprint.theme_fingerprint,
        json.dumps(fingerprint.tracker_ids, ensure_ascii=False),
        "cert-hash",
    )
    assert domain_record == ('["203.0.113.10"]', '["abuse@example.test"]', '["alt.test"]')
