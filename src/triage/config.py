"""App settings loader.

Non-secret settings live in one YAML file (config.yaml), while passwords and
database credentials come only from environment variables or .env.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, SecretStr

from triage import PROJECT_ROOT


class AppConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"
    session_ttl_hours: int = Field(default=12, ge=1, le=720)
    cookie_secure: bool = False


class DatabaseConfig(BaseModel):
    sqlite_path: str = "data/triage.db"
    echo: bool = False


class LLMConfig(BaseModel):
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "qwen2.5:3b"
    call_timeout_seconds: int = Field(default=60, ge=5, le=600)
    run_timeout_seconds: int = Field(default=240, ge=10, le=1800)
    max_tool_calls: int = Field(default=8, ge=1, le=20)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)


class IngestConfig(BaseModel):
    sample_dir: str = "sample"
    rules_dir: str = "rules"
    ip_reputation_csv: str = "sample/ip_reputation.csv"
    default_year: int = Field(default=2026, ge=2000, le=2100)
    evidence_context_lines: int = Field(default=5, ge=1, le=50)


class AgentConfig(BaseModel):
    worker_enabled: bool = True
    worker_poll_seconds: float = Field(default=2.0, ge=0.2, le=60.0)
    max_search_results: int = Field(default=30, ge=5, le=100)
    max_tool_output_chars: int = Field(default=12000, ge=1000, le=50000)


class ReportsConfig(BaseModel):
    output_dir: str = "data/reports"


class SecretsConfig(BaseModel):
    database_url: SecretStr | None = None
    session_secret: SecretStr = Field(default=SecretStr("dev-insecure-session-secret-change-me"))
    admin_username: str = "admin"
    admin_password: SecretStr | None = None
    llm_api_key: SecretStr = Field(default=SecretStr("ollama"))


class Settings(BaseModel):
    app: AppConfig = Field(default_factory=AppConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    ingest: IngestConfig = Field(default_factory=IngestConfig)
    agent: AgentConfig = Field(default_factory=AgentConfig)
    reports: ReportsConfig = Field(default_factory=ReportsConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)

    @property
    def effective_database_url(self) -> str:
        # Use Postgres URL from .env when set; otherwise fall back to a local SQLite file.
        if self.secrets.database_url is not None:
            val = self.secrets.database_url.get_secret_value().strip()
            if val:
                return val
        sqlite_path = Path(self.database.sqlite_path)
        if not sqlite_path.is_absolute():
            sqlite_path = PROJECT_ROOT / sqlite_path
        sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{sqlite_path.as_posix()}"


def _load_dotenv_into_mapping(dotenv_path: Path) -> dict[str, str]:
    """Read KEY=VALUE lines from .env without modifying os.environ."""
    values: dict[str, str] = {}
    if not dotenv_path.exists():
        return values
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            values[key] = val
    return values


def _resolve_config_path(config_path: Path | str | None = None) -> Path | None:
    """Pick config path in order: explicit arg -> TRIAGE_CONFIG env -> config.yaml -> example."""
    if config_path is not None:
        return Path(config_path)
    env_cfg = os.getenv("TRIAGE_CONFIG")
    if env_cfg:
        return Path(env_cfg)
    default_cfg = PROJECT_ROOT / "config.yaml"
    if default_cfg.exists():
        return default_cfg
    example_cfg = PROJECT_ROOT / "config.example.yaml"
    if example_cfg.exists():
        return example_cfg
    return None


def load_config(
    config_path: Path | str | None = None,
    dotenv_path: Path | str | None = None,
) -> Settings:
    """Load config.yaml and apply secrets/runtime overrides from .env and process env."""
    raw_data: dict[str, Any] = {}
    resolved_cfg = _resolve_config_path(config_path)
    if resolved_cfg is not None and resolved_cfg.exists():
        loaded = yaml.safe_load(resolved_cfg.read_text(encoding="utf-8"))
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ValueError(f"Config file {resolved_cfg} must be a YAML mapping")
            raw_data = loaded

    env_file = Path(dotenv_path) if dotenv_path is not None else PROJECT_ROOT / ".env"
    dotenv_vars = _load_dotenv_into_mapping(env_file)

    # Real process env vars beat .env file values so container overrides work cleanly.
    def _get_env(name: str) -> str | None:
        return os.getenv(name) if name in os.environ else dotenv_vars.get(name)

    secrets_data: dict[str, Any] = {}
    if db_url := _get_env("DATABASE_URL"):
        secrets_data["database_url"] = db_url
    if sess_secret := _get_env("SESSION_SECRET"):
        secrets_data["session_secret"] = sess_secret
    if admin_user := _get_env("ADMIN_USERNAME"):
        secrets_data["admin_username"] = admin_user
    if admin_pw := _get_env("ADMIN_PASSWORD"):
        secrets_data["admin_password"] = admin_pw
    if llm_key := _get_env("LLM_API_KEY"):
        secrets_data["llm_api_key"] = llm_key

    if secrets_data:
        raw_data["secrets"] = secrets_data

    # Allow Docker / local runs to point to Ollama or switch models via env vars.
    if llm_base := _get_env("LLM_BASE_URL"):
        raw_data.setdefault("llm", {})
        if isinstance(raw_data["llm"], dict):
            raw_data["llm"]["base_url"] = llm_base
    if llm_model := _get_env("LLM_MODEL"):
        raw_data.setdefault("llm", {})
        if isinstance(raw_data["llm"], dict):
            raw_data["llm"]["model"] = llm_model

    return Settings.model_validate(raw_data)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_config()
