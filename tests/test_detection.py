import json

import httpx
import pytest

from zeuskiller.config import DATA, now, settings
from zeuskiller.crawler import Response
from zeuskiller.detection import Engine, snapshot
from zeuskiller.extraction import extract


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


@pytest.mark.parametrize(
    "name,label", json.loads((DATA / "fixtures/labels.json").read_text()).items()
)
def test_fixture(name, label):
    result = Engine(settings().detection).classify(sample(name))
    assert result.category == label
    assert result.score == min(100, max(0, sum(m.contribution for m in result.matches)))


def test_approved_baseline():
    e = Engine(settings().detection)
    baseline = snapshot(sample("business"))
    assert e.classify(sample("anomaly"), baseline).category == "SUSPECTED_GAMBLING_DEFACEMENT"
    assert e.classify(sample("education"), baseline).category == "BENIGN"
