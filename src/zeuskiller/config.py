from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from zoneinfo import ZoneInfo

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PACKAGE = Path(__file__).resolve().parent
RESOURCES = PACKAGE / "resources"
if not (RESOURCES / "config").exists():
    RESOURCES = PACKAGE.parents[1]
CONFIG = RESOURCES / "config"
DATA = RESOURCES if (RESOURCES / "fixtures").exists() else RESOURCES / "data"


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def jakarta(stamp: str) -> str:
    return datetime.fromisoformat(stamp).astimezone(ZoneInfo("Asia/Jakarta")).isoformat()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class App(Strict):
    name: Literal["ZEUSKILLER"]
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


class AI(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ZEUS_AI_", extra="forbid", hide_input_in_errors=True
    )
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


def settings(profile: str = "default") -> Settings:
    load_dotenv(Path.cwd() / ".env", override=False)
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
        if key in os.environ:
            data["ai"][name] = os.environ[key]
    if os.getenv("ZEUS_DATABASE"):
        data["storage"]["database"] = os.environ["ZEUS_DATABASE"]
    return Settings.model_validate(data)
