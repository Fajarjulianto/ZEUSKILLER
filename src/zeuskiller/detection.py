from __future__ import annotations

import hashlib
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import Field

from .config import CONFIG, Detection, Strict
from .extraction import Page, relevance


class Rule(Strict):
    id: str
    category: Literal["gambling", "promotion", "transaction", "negative", "phishing"]
    description: str
    enabled: bool = True
    weight: int = Field(ge=-100, le=100)
    pattern_type: Literal["phrase", "regex"] = "phrase"
    patterns: list[str] = Field(min_length=1)
    required_context: list[str] = Field(default_factory=list)
    excluded_context: list[str] = Field(default_factory=list)
    maximum_contribution: int = Field(default=100, ge=0, le=100)


@dataclass
class Match:
    id: str
    version: str
    category: str
    field: str
    evidence: str
    contribution: int
    explanation: str


@dataclass
class Decision:
    category: str
    score: int
    level: str
    matches: list[Match]
    explanation: str
    quality: str
    relevance: dict
    requires_human_review: bool
    anomalies: list[str]

    def record(self):
        return asdict(self)


def fingerprint(text: str) -> str:
    return hashlib.sha256(" ".join(sorted(set(text.casefold().split()))).encode()).hexdigest()


def snapshot(page: Page) -> dict:
    return {
        "url": page.final,
        "title": page.title,
        "hash": page.hash,
        "text": page.text[:4000],
        "fingerprint": fingerprint(page.text),
    }


class Engine:
    def __init__(self, cfg: Detection, root: Path | None = None):
        root = root or Path(os.getenv("ZEUS_RULES_DIR", str(CONFIG)))
        self.cfg = cfg
        self.rules: list[tuple[Rule, str, re.Pattern[str]]] = []
        ids = set()
        for name in ("gambling", "phishing", "negative_context"):
            spec = yaml.safe_load((root / "rules" / f"{name}.yaml").read_text())
            for entry in spec["rules"]:
                rule = Rule.model_validate(entry)
                if rule.id in ids:
                    raise ValueError("ID aturan ganda")
                ids.add(rule.id)
                if rule.enabled:
                    patterns = (
                        [r"(?<!\w)" + re.escape(p) + r"(?!\w)" for p in rule.patterns]
                        if rule.pattern_type == "phrase"
                        else rule.patterns
                    )
                    self.rules.append(
                        (rule, spec["version"], re.compile("|".join(patterns), re.IGNORECASE))
                    )
        self.baseline = yaml.safe_load((root / "rules/defacement.yaml").read_text())
        self.allow = yaml.safe_load((root / "allowlist.yaml").read_text())

    def classify(
        self, page: Page, baseline: dict | None = None, contextual: bool = True
    ) -> Decision:
        fields = page.fields()
        full = " ".join(fields.values()).casefold()
        matches = []
        for rule, version, pattern in self.rules:
            if rule.category == "negative" and not contextual:
                continue
            if rule.required_context and not any(term in full for term in rule.required_context):
                continue
            if any(term in full for term in rule.excluded_context):
                continue
            for name, text in fields.items():
                hit = pattern.search(text)
                if hit:
                    amount = min(abs(rule.weight), rule.maximum_contribution) * (
                        1 if rule.weight >= 0 else -1
                    )
                    matches.append(
                        Match(
                            rule.id,
                            version,
                            rule.category,
                            name,
                            text[max(0, hit.start() - 35) : hit.end() + 45],
                            amount,
                            rule.description,
                        )
                    )
                    break
        negative = [m for m in matches if m.category == "negative"]
        if negative and urlsplit(page.final).hostname in self.allow["hosts"]:
            matches.append(
                Match(
                    "reviewed_context",
                    "1",
                    "negative",
                    "host",
                    page.domain,
                    int(self.allow["negative_weight"]),
                    "Konteks editorial yang ditinjau",
                )
            )
        gambling = [m for m in matches if m.category in {"gambling", "transaction", "promotion"}]
        phishing = [m for m in matches if m.category == "phishing"]
        family = max((gambling, phishing), key=lambda group: sum(m.contribution for m in group))
        contributing = [*family, *(m for m in matches if m.category == "negative")]
        raw = sum(m.contribution for m in contributing)
        groups = {m.category for m in family}
        anomalies: list[str] = []
        if baseline and baseline["hash"] != page.hash:
            if page.title != baseline["title"]:
                anomalies.append("Judul berubah")
            if domain_host(baseline["url"]) != domain_host(page.final):
                anomalies.append("Tujuan redirect berubah")
            old, new = set(baseline["text"].lower().split()), set(page.text[:4000].lower().split())
            if 1 - len(old & new) / max(1, len(old | new)) >= self.baseline["minimum_text_change"]:
                anomalies.append("Kosakata berubah")
        qualifies = len(family) >= 2 and raw >= self.cfg.low_threshold
        if qualifies and "gambling" in groups and anomalies:
            weight = int(self.baseline["weight"])
            contributing.append(
                Match(
                    "baseline_change",
                    self.baseline["version"],
                    "anomaly",
                    "baseline",
                    ", ".join(anomalies),
                    weight,
                    "Perubahan terhadap baseline yang disetujui",
                )
            )
            raw += weight
            category = "SUSPECTED_GAMBLING_DEFACEMENT"
        elif qualifies and family is phishing:
            category = "SUSPECTED_PHISHING"
        elif qualifies and "gambling" in groups:
            category = (
                "SUSPECTED_GAMBLING" if "transaction" in groups else "SUSPECTED_GAMBLING_PROMOTION"
            )
            if not baseline and page.domain.endswith((".go.id", ".ac.id")):
                anomalies.append("Konten diduga anomali, baseline belum tersedia")
        elif negative or (not family and len(page.text) >= 40):
            category = "BENIGN"
        else:
            category = "UNKNOWN"
        score = min(100, max(0, raw))
        level = (
            "CRITICAL"
            if score >= self.cfg.critical_threshold
            else "HIGH"
            if score >= self.cfg.high_threshold
            else "MEDIUM"
            if score >= self.cfg.low_threshold
            else "LOW"
        )
        explanation = (
            ", ".join(f"{m.id} {m.contribution:+}" for m in contributing)
            or "Tidak ada aturan yang cocok"
        )
        return Decision(
            category,
            score,
            level,
            contributing,
            explanation,
            "LIMITED" if len(page.text) < 40 else "TEXT",
            relevance(page),
            category.startswith("SUSPECTED"),
            anomalies,
        )


def domain_host(url: str):
    return urlsplit(url).hostname
