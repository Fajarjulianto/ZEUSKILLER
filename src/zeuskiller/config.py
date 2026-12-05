from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

PACKAGE = Path(__file__).resolve().parent
RESOURCES = PACKAGE / "resources"
if not (RESOURCES / "config").exists():
    RESOURCES = PACKAGE.parents[1]
CONFIG = RESOURCES / "config"
DATA = RESOURCES if (RESOURCES / "fixtures").exists() else RESOURCES / "data"
PROJECT_ROOT = next(
    (parent for parent in PACKAGE.parents if (parent / "pyproject.toml").is_file()),
    Path.cwd(),
)
ENV_FILE = PROJECT_ROOT / ".env"


def load_project_env() -> None:
    load_dotenv(ENV_FILE, override=False)


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def jakarta(stamp: str) -> str:
    return datetime.fromisoformat(stamp).astimezone(ZoneInfo("Asia/Jakarta")).isoformat()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class App(Strict):
    name: Literal["zeuskiller"]
    version: str
    environment: str
    timezone: Literal["Asia/Jakarta"]
    language: Literal["id"]


class Crawler(Strict):
    workers: Annotated[int, Field(ge=1, le=32)]
    per_domain_workers: Annotated[int, Field(ge=1, le=4)]
    per_domain_delay: Annotated[float, Field(ge=1, le=3600)]
    connect_timeout: Annotated[float, Field(gt=0, le=60)]
    read_timeout: Annotated[float, Field(gt=0, le=120)]
    max_response_bytes: Annotated[int, Field(ge=1024, le=2097152)]
    max_redirects: Annotated[int, Field(ge=0, le=5)]
    max_retries: Annotated[int, Field(ge=0, le=2)]
    max_depth: Annotated[int, Field(ge=1, le=3)]
    max_pages_per_domain: Annotated[int, Field(ge=1, le=1000)]
    max_candidates: Annotated[int, Field(ge=1, le=50000)]
    max_seconds: Annotated[int, Field(ge=1, le=86400)]
    respect_robots_txt: Literal[True]


class Browser(Strict):
    enabled: bool
    max_workers: Literal[1]
    timeout: Annotated[int, Field(ge=1, le=30)]


class AI(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    enabled: bool = False
    provider: Literal["deepseek", "openai-compatible", "mock"] = "deepseek"
    base_url: str = ""
    api_key: SecretStr = SecretStr("")
    model: str = ""
    max_concurrency: Annotated[int, Field(ge=1, le=4)] = 2
    max_input_chars: Annotated[int, Field(ge=100, le=6000)] = 6000
    max_requests: Annotated[int, Field(ge=0, le=10000)] = 0
    daily_requests: Annotated[int, Field(ge=0, le=10000)] = 0
    timeout: Annotated[int, Field(ge=1, le=60)] = 30
    cache_enabled: bool = True


class Detection(Strict):
    human_review_required: Literal[True]
    near_duplicate_threshold: Annotated[int, Field(ge=70, le=100)] | None = None
    low_threshold: int
    high_threshold: int
    critical_threshold: int

    @model_validator(mode="after")
    def ordered(self):
        if not 0 < self.low_threshold < self.high_threshold < self.critical_threshold <= 100:
            raise ValueError("Ambang risiko harus berurutan")
        return self


class Storage(Strict):
    database: Path
    evidence: Path
    db_path: Path
    events_log_path: Path
    screenshots_dir: Path
    checkpoint_interval: Annotated[int, Field(ge=1, le=300)]
    retention_days: Annotated[int, Field(ge=1, le=3650)]


class Logging(Strict):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
    directory: Path


class Safety(Strict):
    public_network_only: Literal[True]
    validate_redirects: Literal[True]
    block_private_addresses: Literal[True]
    enforce_request_budget: Literal[True]


class Settings(Strict):
    app: App
    crawler: Crawler
    ai: AI
    browser: Browser
    storage: Storage
    logging: Logging
    detection: Detection
    safety: Safety


@dataclass
class CompiledPatternGroup:
    name: str
    weight: int | float
    regex_list: list[re.Pattern[str]] = field(default_factory=list)
    url_regex_list: list[re.Pattern[str]] = field(default_factory=list)
    html_regex_list: list[re.Pattern[str]] = field(default_factory=list)


@dataclass
class CategoryRuleSet:
    category: str
    description: str
    threshold_suspicious: int | float
    threshold_high_confidence: int | float
    max_score: int | float
    sub_categories: list[str]
    pattern_groups: list[CompiledPatternGroup]
    dork_templates: dict[str, list[str]]


@dataclass
class AllowlistPolicy:
    ignore_domains: list[str]
    legal_platforms: list[str]
    verified_editorial_action: str
    verified_editorial_domains: list[str]
    artifact_only_domains: list[str]
    protected_enabled: bool
    protected_skip_root: bool
    protected_default_class: str
    protected_tlds: list[str]


@dataclass
class ZeusConfig:
    raw: dict[str, Any]
    db_path: Path
    allowlist: AllowlistPolicy
    indo_signals: dict[str, Any]
    indo_compiled_groups: list[CompiledPatternGroup]
    negative_context: dict[str, Any]
    negative_compiled_groups: list[CompiledPatternGroup]
    category_rules: dict[str, CategoryRuleSet]


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        content = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"YAML konfigurasi tidak valid: {path}") from exc
    if not isinstance(content, dict):
        raise TypeError(f"Konfigurasi harus berupa pemetaan: {path}")
    return content


def _resolve_config_path(value: str | Path, config_path: Path) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path
    if path.is_file():
        return path
    for base in (config_path.parent, config_path.parent.parent, CONFIG.parent):
        candidate = base / path
        if candidate.is_file():
            return candidate
    return path


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


def _compile_group(name: str, values: Any) -> CompiledPatternGroup:
    data = values if isinstance(values, dict) else {}
    weight_value = data.get("weight", data.get("penalty_per_match", 0))
    if not isinstance(weight_value, (int, float)):
        raise TypeError(f"Bobot pola harus numerik: {name}")
    flags = re.IGNORECASE | re.MULTILINE

    def compiled(*keys: str) -> list[re.Pattern[str]]:
        patterns: list[str] = []
        for key in keys:
            patterns.extend(_string_list(data.get(key)))
        return [re.compile(pattern, flags) for pattern in patterns]

    return CompiledPatternGroup(
        name=name,
        weight=weight_value,
        regex_list=compiled("regex"),
        url_regex_list=compiled("url_or_domain_regex", "url_regex"),
        html_regex_list=compiled(
            "html_tag_regex", "html_meta_regex", "html_regex"
        ),
    )


def _compile_groups(container: Any) -> list[CompiledPatternGroup]:
    if not isinstance(container, dict):
        return []
    return [
        _compile_group(str(name), values)
        for name, values in container.items()
        if isinstance(values, dict)
    ]


def _domain_list(value: Any) -> list[str]:
    if isinstance(value, dict):
        value = value.get("domains", [])
    return [domain.casefold().lstrip(".") for domain in _string_list(value)]


def _make_category_rules(path_value: str | Path, config_path: Path) -> CategoryRuleSet:
    path = _resolve_config_path(path_value, config_path)
    data = _read_yaml(path)
    category = str(data.get("category") or path.stem)
    scoring = data.get("scoring", {})
    if not isinstance(scoring, dict):
        scoring = {}
    groups = _compile_groups(data.get("patterns"))
    legacy_rules = data.get("rules")
    if isinstance(legacy_rules, list):
        for rule in legacy_rules:
            if isinstance(rule, dict):
                patterns = rule.get("patterns", [])
                groups.append(
                    _compile_group(
                        str(rule.get("id", "legacy_rule")),
                        {"weight": rule.get("weight", 0), "regex": patterns},
                    )
                )
    dorks = data.get("dork_templates", {})
    if not isinstance(dorks, dict):
        dorks = {}
    return CategoryRuleSet(
        category=category,
        description=str(data.get("description", "")),
        threshold_suspicious=scoring.get("threshold_suspicious", 0),
        threshold_high_confidence=scoring.get("threshold_high_confidence", 0),
        max_score=scoring.get("max_score", 100),
        sub_categories=_string_list(data.get("sub_categories")),
        pattern_groups=groups,
        dork_templates={
            str(name): _string_list(templates) for name, templates in dorks.items()
        },
    )


def load_config(default_path: str | Path = "config/default.yaml") -> ZeusConfig:
    load_project_env()
    config_path = Path(default_path)
    if not config_path.is_file() and config_path == Path("config/default.yaml"):
        config_path = CONFIG / "default.yaml"
    raw = _read_yaml(config_path)
    storage = raw.get("storage", {})
    rules = raw.get("rules", {})
    if not isinstance(storage, dict) or not isinstance(rules, dict):
        raise TypeError("Bagian storage dan rules harus berupa pemetaan")

    allowlist = _read_yaml(
        _resolve_config_path(rules.get("allowlist_path", "config/allowlist.yaml"), config_path)
    )
    editorial = allowlist.get("verified_editorial_domains", {})
    if not isinstance(editorial, dict):
        editorial = {}
    protected = allowlist.get("protected_institutions", {})
    if not isinstance(protected, dict):
        protected = {}
    policy = AllowlistPolicy(
        ignore_domains=_domain_list(allowlist.get("ignore_domains")),
        legal_platforms=_domain_list(allowlist.get("legal_platforms")),
        verified_editorial_action=str(editorial.get("action", "skip")).casefold(),
        verified_editorial_domains=_domain_list(editorial),
        artifact_only_domains=_domain_list(allowlist.get("artifact_only_domains")),
        protected_enabled=bool(protected.get("enabled", False)),
        protected_skip_root=bool(protected.get("skip_root_homepage", False)),
        protected_default_class=str(
            protected.get("default_classification_on_hit", "defacement")
        ),
        protected_tlds=[
            str(tld).casefold() if str(tld).startswith(".") else "." + str(tld).casefold()
            for tld in _string_list(protected.get("tlds"))
        ],
    )

    indo_path = _resolve_config_path(
        rules.get("indo_signals_path", "config/rules/indo_signals.yaml"), config_path
    )
    negative_path = _resolve_config_path(
        rules.get("negative_context_path", "config/rules/negative_context.yaml"),
        config_path,
    )
    indo = _read_yaml(indo_path)
    negative = _read_yaml(negative_path)
    categories = {
        ruleset.category: ruleset
        for filename in _string_list(rules.get("category_files"))
        for ruleset in [_make_category_rules(filename, config_path)]
    }
    negative_groups = _compile_groups(negative.get("patterns"))
    if isinstance(negative.get("structural_editorial_signals"), dict):
        negative_groups.append(
            _compile_group(
                "structural_editorial_signals",
                negative["structural_editorial_signals"],
            )
        )
    return ZeusConfig(
        raw=raw,
        db_path=Path(storage.get("db_path", "storage/database/zeuskiller.db")),
        allowlist=policy,
        indo_signals=indo,
        indo_compiled_groups=_compile_groups(indo.get("signals")),
        negative_context=negative,
        negative_compiled_groups=negative_groups,
        category_rules=categories,
    )


def _host_matches(host: str, domains: list[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def evaluate_domain_policy(url: str, policy: AllowlistPolicy) -> str:
    try:
        host = (urlsplit(url).hostname or "").casefold().rstrip(".")
    except ValueError:
        host = ""
    if not host:
        return "ignore"
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return "ignore"
    def normalized_domains(domains: list[str]) -> list[str]:
        try:
            return [domain.encode("idna").decode("ascii").casefold() for domain in domains]
        except UnicodeError:
            return []

    if _host_matches(host, normalized_domains(policy.artifact_only_domains)):
        return "artifact_only"
    if _host_matches(host, normalized_domains(policy.ignore_domains)):
        return "ignore"
    if (
        policy.verified_editorial_action == "skip"
        and _host_matches(host, normalized_domains(policy.verified_editorial_domains))
    ):
        return "editorial_skip"
    protected = any(
        host == tld.lstrip(".") or host.endswith(tld)
        for tld in policy.protected_tlds
    )
    if protected:
        parsed = urlsplit(url)
        has_path = parsed.path not in ("", "/")
        if has_path or parsed.query:
            return "protected_path_scan"
        if policy.protected_enabled and policy.protected_skip_root:
            return "protected_root_skip"
    return "crawl"


def settings(profile: str = "default") -> Settings:
    load_project_env()
    if profile not in {"default", "low-resource"}:
        raise ValueError("Profil tidak dikenal")
    data = yaml.safe_load((CONFIG / "default.yaml").read_text())
    paths = [CONFIG / "low_resource.yaml"] if profile == "low-resource" else []
    if os.getenv("ZEUS_CONFIG"):
        paths.append(Path(os.environ["ZEUS_CONFIG"]))
    for path in paths:
        try:
            override = yaml.safe_load(path.read_text())
        except yaml.YAMLError:
            raise ValueError("YAML konfigurasi tidak valid") from None
        if not isinstance(override, dict) or not all(
            isinstance(v, dict) for v in override.values()
        ):
            raise ValueError("Konfigurasi memerlukan pemetaan per bagian")
        for section, values in override.items():
            data.setdefault(section, {}).update(values)
    for name in AI.model_fields:
        key = "ZEUS_AI_" + name.upper()
        if name != "api_key" and key in os.environ:
            data["ai"][name] = os.environ[key]
    deepseek_key = os.getenv("DEEPSEEK_API_KEY", "").strip()
    if deepseek_key:
        deepseek = data.get("deepseek", {})
        if not isinstance(deepseek, dict):
            raise TypeError("Bagian deepseek harus berupa pemetaan")
        data["ai"].update(
            {
                "provider": "deepseek",
                "base_url": deepseek.get("base_url", "https://api.deepseek.com"),
                "api_key": deepseek_key,
                "model": deepseek.get("fast_model", "deepseek-chat"),
            }
        )
    if os.getenv("ZEUS_DATABASE"):
        data["storage"]["database"] = os.environ["ZEUS_DATABASE"]
    legacy_sections = (
        "app",
        "crawler",
        "ai",
        "browser",
        "storage",
        "logging",
        "detection",
        "safety",
    )
    return Settings.model_validate({key: data[key] for key in legacy_sections})
