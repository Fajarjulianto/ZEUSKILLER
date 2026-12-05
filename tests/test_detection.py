import httpx
import pytest

from zeuskiller.config import DATA, load_config, now, settings
from zeuskiller.crawler import Response
from zeuskiller.detection import Engine, L1HeuristicEngine, snapshot
from zeuskiller.extraction import extract, extract_page_artifacts


def sample(name):
    url = "https://unit.example/" + name
    return extract(
        url,
        Response(
            url,
            200,
            (DATA / "fixtures" / (name + ".html")).read_bytes(),
            "text/html",
            httpx.Headers(),
            [],
            0,
            now(),
        ),
    )


def test_legacy_engine_and_snapshot_api_remain_available():
    page = sample("business")
    result = Engine(settings().detection).classify(page)
    baseline = snapshot(page)
    assert 0 <= result.score <= 100
    assert baseline["url"] == page.final


def l1_result(url, body):
    page = extract_page_artifacts(body, url)
    return L1HeuristicEngine(load_config()).score(page)


def test_foreign_gambling_is_dropped_before_ai():
    result = l1_result(
        "https://casino.example/",
        "<title>Slot gacor</title><p>Casino slot gacor, GCash PHP 500.</p>",
    )
    assert result.indo_score < 25
    assert result.route_decision == "drop_non_indo"


@pytest.mark.parametrize(
    ("url", "body"),
    [
        (
            "https://slot.example/",
            (
                "<title>Slot gacor</title><p>Slot gacor daftar sekarang deposit QRIS DANA.</p>"
                "<a href='https://wa.me/6281234567890'>Hubungi</a><button>Daftar</button>"
            ),
        ),
        (
            "https://obat.example/",
            (
                "<p>Jual obat aborsi tanpa resep dokter. Pembayaran QRIS.</p>"
                "<a href='https://wa.me/6281234567890'>Order</a>"
            ),
        ),
        (
            "https://film.example/",
            (
                "<p>Nonton film terbaru sub indo gratis, LK21, QRIS dan DANA.</p>"
                "<a href='https://wa.me/6281234567890'>Order film</a>"
            ),
        ),
    ],
)
def test_only_gambling_and_defacement_categories_are_scored(url, body):
    result = l1_result(url, body)
    assert result.indo_score >= 25
    assert set(result.category_scores) == {"gambling", "defacement"}
    if "slot.example" in url:
        assert result.category_scores["gambling"] >= 30
        assert result.route_decision == "ai_queued"
    else:
        assert result.route_decision == "drop_clean"


def test_custom_non_target_category_is_not_scored():
    config = load_config()
    config.category_rules["illegal_goods"] = config.category_rules["gambling"]
    page = extract_page_artifacts(
        "<title>Slot gacor</title><p>Slot gacor daftar sekarang deposit QRIS.</p>",
        "https://slot.example/",
    )

    result = L1HeuristicEngine(config).score(page)

    assert set(result.category_scores) == {"gambling", "defacement"}
    assert result.top_category == "gambling"


def test_legacy_phishing_is_not_queued_for_ai():
    result = Engine(settings().detection).classify(sample("phishing"))
    assert result.category == "BENIGN"
    assert not result.requires_human_review


def test_news_context_penalizes_criminal_gambling_report():
    result = l1_result(
        "https://news.example/article",
        '<script type="application/ld+json">{"@type":"NewsArticle"}</script>'
        "<article><h1>Bareskrim menangkap bandar slot gacor</h1>"
        "<p>Berita penegakan hukum. QRIS digunakan untuk menyetor dana.</p></article>",
    )
    assert result.negative_context < 0
    assert result.route_decision != "ai_queued"


def test_cta_caps_negative_context_penalty_at_minus_25():
    result = l1_result(
        "https://slot.example/",
        "<p>Bareskrim menangkap bandar slot gacor. Stop Judi Online.</p>"
        "<p>Slot gacor daftar slot online deposit QRIS.</p>"
        "<a href='https://wa.me/6281234567890'>WhatsApp</a><button>Daftar</button>",
    )
    assert result.has_active_cta
    assert result.negative_context == -25
    assert result.route_decision == "ai_queued"


def test_protected_go_id_path_is_classified_as_defacement():
    result = l1_result(
        "https://portal.go.id/uploads/slot-gacor",
        "<title>Slot gacor</title><p>Slot gacor QRIS daftar sekarang.</p>",
    )
    assert result.top_category == "defacement"
    assert result.route_decision == "ai_queued"
