from __future__ import annotations

import hashlib
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from bs4 import BeautifulSoup
from pydantic import Field

from .config import (
    CONFIG,
    Detection,
    Strict,
    ZeusConfig,
    evaluate_domain_policy,
)
from .extraction import ExtractedPage, Page, relevance


class Rule(Strict):
    id: str
    category: Literal["gambling", "promotion", "transaction", "negative"]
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


@dataclass
class L1Verdict:
    indo_score: int
    category_scores: dict[str, int]
    top_category: str
    top_score: int
    negative_context: int
    has_active_cta: bool
    route_decision: str


class L1HeuristicEngine:
    def __init__(
        self,
        cfg: ZeusConfig,
        min_indo_score: int | None = None,
        min_heuristic_for_ai: int | None = None,
    ):
        self.cfg = cfg
        scoring = cfg.raw.get("scoring", {})
        if not isinstance(scoring, dict):
            scoring = {}
        self.min_indo_score = int(
            min_indo_score
            if min_indo_score is not None
            else scoring.get("min_indo_score", 25)
        )
        self.min_heuristic_for_ai = int(
            min_heuristic_for_ai
            if min_heuristic_for_ai is not None
            else scoring.get("min_heuristic_for_ai", 30)
        )

    @staticmethod
    def _group_score(group, text: str, url: str, raw_html: str) -> float:
        score = 0.0
        for patterns, source in (
            (group.regex_list, text),
            (group.url_regex_list, url),
            (group.html_regex_list, raw_html),
        ):
            for pattern in patterns:
                # Cap each individual pattern, so repeated keyword stuffing is bounded.
                count = min(2, sum(1 for _ in pattern.finditer(source)))
                score += float(group.weight) * count
        return score

    @staticmethod
    def _get_page_value(
        page: ExtractedPage | object | None, key: str, default: str = ""
    ) -> str:
        value = getattr(page, key, default) if page is not None else default
        return value if isinstance(value, str) else default

    def score(
        self,
        page: ExtractedPage | None = None,
        *,
        distilled_text: str | None = None,
        final_landed_url: str | None = None,
        raw_html: str | None = None,
        is_js_heavy_or_cloaked: bool = False,
        rendered: bool = False,
        policy_mode: str | None = None,
    ) -> L1Verdict:
        text = (
            distilled_text
            if distilled_text is not None
            else self._get_page_value(page, "distilled_text")
        ).casefold()
        url = (
            final_landed_url
            if final_landed_url is not None
            else self._get_page_value(page, "base_url")
        ).casefold()
        html = (
            raw_html if raw_html is not None else self._get_page_value(page, "raw_html")
        ).casefold()

        indo_score = sum(
            self._group_score(group, text, url, html)
            for group in self.cfg.indo_compiled_groups
        )
        indo_score = int(min(100, max(0, round(indo_score))))

        links = getattr(page, "outbound_links", []) if page else []
        handles = getattr(page, "contact_handles", []) if page else []
        cta_labels = getattr(page, "cta_signals", []) if page else []
        clickable_cta = any(
            re.search(r"\b(?:daftar|login|deposit|order|download)\b", str(label), re.IGNORECASE)
            for label in cta_labels
        )
        if not clickable_cta and html:
            soup = BeautifulSoup(html, "html.parser")
            clickable_cta = any(
                re.search(
                    r"\b(?:daftar|login|deposit|order|download)\b",
                    node.get_text(" ", strip=True),
                    re.IGNORECASE,
                )
                for node in soup.find_all(("a", "button"))
            )
        active_cta = bool(
            any(re.search(r"https?://(?:wa\.me|t\.me)/", str(link), re.IGNORECASE) for link in links)
            or any(re.search(r"(?:wa\.me|t\.me)/", str(handle), re.IGNORECASE) for handle in handles)
            or clickable_cta
            or re.search(r"https?://(?:wa\.me|t\.me)/", html, re.IGNORECASE)
        )
        negative_raw = sum(
            self._group_score(group, text, url, html)
            for group in self.cfg.negative_compiled_groups
        )
        max_penalty = float(
            self.cfg.negative_context.get("scoring", {}).get("max_penalty", -90)
        )
        negative_penalty = max(max_penalty, min(0.0, negative_raw))
        if active_cta:
            cap = float(
                self.cfg.negative_context.get("scoring", {}).get(
                    "cap_penalty_if_cta_present", -25
                )
            )
            negative_penalty = max(cap, negative_penalty)

        scores: dict[str, int] = {}
        for name, rules in self.cfg.category_rules.items():
            if name not in {"gambling", "defacement"}:
                continue
            raw_score = sum(
                self._group_score(group, text, url, html)
                for group in rules.pattern_groups
            )
            score = min(float(rules.max_score), max(0.0, raw_score + negative_penalty))
            scores[name] = round(score)

        top_category = max(scores, key=lambda category: scores[category], default="unknown")
        top_score = scores.get(top_category, 0)
        if policy_mode is None and url:
            policy_mode = evaluate_domain_policy(url, self.cfg.allowlist)
        if policy_mode == "protected_path_scan":
            eligible = [
                (name, value)
                for name, value in scores.items()
                if value
                >= self.cfg.category_rules[name].threshold_suspicious
                and name != "defacement"
            ]
            if eligible:
                top_category = self.cfg.allowlist.protected_default_class
                top_score = max(value for _, value in eligible)

        if indo_score < self.min_indo_score:
            route = "drop_non_indo"
        elif not rendered and (
            is_js_heavy_or_cloaked or 20 <= top_score < self.min_heuristic_for_ai
        ):
            route = "needs_render"
        elif top_score >= self.min_heuristic_for_ai:
            route = "ai_queued"
        else:
            route = "drop_clean"

        return L1Verdict(
            indo_score=indo_score,
            category_scores=scores,
            top_category=top_category,
            top_score=top_score,
            negative_context=round(negative_penalty),
            has_active_cta=active_cta,
            route_decision=route,
        )

    def classify(self, page: ExtractedPage, **kwargs) -> L1Verdict:
        return self.score(page, **kwargs)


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
        for name in ("gambling", "negative_context"):
            spec = yaml.safe_load((root / "rules" / f"{name}.yaml").read_text())
            entries = spec.get("rules", [])
            if not entries:
                entries = []
                source_groups = spec.get("patterns", {})
                if isinstance(source_groups, dict):
                    for group_name, group in source_groups.items():
                        if not isinstance(group, dict):
                            continue
                        patterns = group.get("regex", [])
                        if not patterns:
                            continue
                        category = (
                            "negative"
                            if name == "negative_context"
                            else "gambling"
                        )
                        entries.append(
                            {
                                "id": f"{name}_{group_name}",
                                "category": category,
                                "description": str(group_name),
                                "weight": int(group.get("weight", 0)),
                                "pattern_type": "regex",
                                "patterns": patterns,
                            }
                        )
                if name == "gambling":
                    entries.extend(
                        (
                            {
                                "id": "legacy_judi_online",
                                "category": "gambling",
                                "description": "Sinyal kompatibilitas pada klasifikasi v1",
                                "weight": 20,
                                "pattern_type": "regex",
                                "patterns": [r"\bjudi online\b"],
                            },
                            {
                                "id": "legacy_promotion",
                                "category": "promotion",
                                "description": "Sinyal kompatibilitas promosi v1",
                                "weight": 20,
                                "pattern_type": "regex",
                                "patterns": [r"\b(?:bonus|daftar sekarang)\b"],
                            },
                            {
                                "id": "legacy_transaction",
                                "category": "transaction",
                                "description": "Sinyal kompatibilitas transaksi v1",
                                "weight": 20,
                                "pattern_type": "regex",
                                "patterns": [r"\bminimal\s+deposit\b|\brp\.?\s*\d+"],
                            },
                            {
                                "id": "legacy_ambiguous",
                                "category": "gambling",
                                "description": "Sinyal kompatibilitas ambigu v1",
                                "weight": 15,
                                "pattern_type": "regex",
                                "patterns": [r"\bjudi daring\b"],
                            },
                        )
                    )
                elif name == "negative_context":
                    entries.append(
                        {
                            "id": "legacy_research_context",
                            "category": "negative",
                            "description": "Penanda konteks penelitian dari aturan v1",
                            "weight": -30,
                            "pattern_type": "regex",
                            "patterns": [r"\bhasil penelitian\b"],
                        }
                    )
            for entry in entries:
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
        family = gambling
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
