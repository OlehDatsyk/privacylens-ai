"""Application settings, loaded from environment variables (and an optional .env file).

Nothing here is a secret by default: every key, password and token comes from the environment.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Refused when APP_ENV=production (see _checks).
DEV_JWT_SECRET = "dev-only-insecure-secret-change-me-0123456789"  # noqa: S105

AIProviderName = Literal["auto", "none", "openai", "anthropic", "gemini"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "PrivacyLens AI"
    app_env: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    run_migrations_on_start: bool = False

    # Database
    database_url: str = "postgresql+psycopg://privacylens:privacylens@127.0.0.1:5468/privacylens"
    db_pool_size: int = 5
    db_max_overflow: int = 5
    # Optional: keep every PrivacyLens table in its own schema, to share one database with another app.
    db_schema: str | None = None

    # Auth
    jwt_secret_key: str = DEV_JWT_SECRET
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    registration_enabled: bool = True
    cookie_secure: bool | None = None

    # URLs / CORS
    frontend_url: str = "http://localhost:5173"
    backend_url: str = "http://localhost:8000"
    cors_origins: str = ""
    frontend_dist: str | None = None
    render_external_url: str | None = None

    # ---- Encryption at rest ----
    # Master key for documents, exports and finding text. Any string; keys are derived from it with HKDF.
    # Rotate with "new,old". Production refuses to start without it. Losing it makes every stored document and
    # finding unreadable (that is also how "crypto-shredding" works for deleted files).
    data_encryption_key: str | None = None

    # ---- Storage ----
    # database: encrypted blobs in PostgreSQL (persistent on Render's free plan, which has no disks).
    # filesystem: encrypted files under STORAGE_DIR (use a persistent disk / volume).
    storage_backend: Literal["database", "filesystem"] = "database"
    storage_dir: str = "./data/storage"

    # ---- Uploads ----
    max_upload_bytes: int = Field(default=20 * 1024 * 1024, ge=1024, le=512 * 1024 * 1024)
    max_pdf_pages: int = Field(default=300, ge=1, le=5000)
    max_spreadsheet_cells: int = Field(default=300_000, ge=100, le=10_000_000)
    max_text_chars: int = Field(default=5_000_000, ge=1000, le=100_000_000)
    # ZIP-based formats (DOCX, XLSX): decompression-bomb guards
    max_zip_entries: int = Field(default=2000, ge=10, le=100_000)
    max_zip_uncompressed_bytes: int = Field(default=200 * 1024 * 1024, ge=1024 * 1024)
    max_zip_ratio: int = Field(default=150, ge=10, le=10_000)

    # ---- Processing ----
    # background: scans and exports run in a small in-process worker pool and the client polls their status.
    # inline: run inside the request (tests, tiny deployments).
    processing_mode: Literal["background", "inline"] = "background"
    max_concurrent_jobs: int = Field(default=2, ge=1, le=16)
    # process: parse and rewrite untrusted documents in a separate, time- and memory-limited process.
    # inline: in the web process (faster; only for tests and trusted input).
    parser_isolation: Literal["process", "inline"] = "process"
    parser_timeout_seconds: int = Field(default=180, ge=5, le=3600)
    parser_memory_mb: int = Field(default=768, ge=128, le=16384)

    # ---- Detection ----
    ner_enabled: bool = True
    spacy_model: str = "en_core_web_sm"
    default_score_threshold: float = Field(default=0.4, ge=0.0, le=1.0)
    max_findings_per_scan: int = Field(default=20_000, ge=100, le=1_000_000)

    # ---- Malware scanning (integration point) ----
    # none: no scanner (uploads are still validated and parsed in isolation). clamd: ClamAV daemon over TCP.
    malware_scanner: Literal["none", "clamd"] = "none"
    clamd_host: str = "127.0.0.1"
    clamd_port: int = 3310
    clamd_timeout_seconds: float = 30.0
    # Reject uploads when the scanner is configured but unreachable (fail closed).
    malware_fail_closed: bool = True

    # ---- Retention ----
    default_retention_days: int = Field(default=30, ge=1, le=3650)
    export_retention_days: int = Field(default=7, ge=1, le=3650)
    retention_sweep_minutes: int = Field(default=30, ge=1, le=1440)

    # ---- Usage limits (per workspace) ----
    max_documents_per_workspace: int = Field(default=200, ge=1)
    max_storage_bytes_per_workspace: int = Field(default=500 * 1024 * 1024, ge=1024 * 1024)
    # Server-wide cap on stored documents and exports (0 = no cap). Protects a small or shared database.
    max_total_storage_bytes: int = Field(default=0, ge=0)
    uploads_per_hour_per_workspace: int = Field(default=60, ge=1)
    scans_per_day_per_workspace: int = Field(default=200, ge=1)
    exports_per_day_per_workspace: int = Field(default=200, ge=1)
    max_members_per_workspace: int = 25
    max_custom_recognizers_per_workspace: int = 50

    # ---- AI (optional; external providers are OFF unless configured here AND enabled by a workspace admin) ----
    # "auto" uses the first provider with a key; "none" disables AI entirely.
    ai_provider: AIProviderName = "auto"
    # Server-wide switch: may document text ever be sent to an external AI provider? When false, AI only sees
    # finding metadata (types, counts, confidence; no values or previews), whatever a workspace chooses.
    ai_allow_document_content: bool = False
    openai_api_key: str | None = None
    openai_model: str = "gpt-4.1-mini"
    anthropic_api_key: str | None = None
    anthropic_model: str = "claude-opus-5-5"
    # Anthropic only: if the model declines, the API retries on Anthropic's fallback model in the same call.
    anthropic_refusal_fallback: bool = True
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    ai_timeout_seconds: float = 90.0
    ai_max_retries: int = 2
    ai_max_output_tokens: int = 4000
    ai_max_input_chars: int = 12_000
    ai_requests_per_day_per_workspace: int = 30

    rate_limit_enabled: bool = True

    @field_validator("db_schema")
    @classmethod
    def _check_schema(cls, value: str | None) -> str | None:
        value = (value or "").strip()
        if not value:
            return None
        if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", value) or value.startswith("pg_"):
            raise ValueError("DB_SCHEMA must be a lowercase PostgreSQL identifier (letters, digits, _)")
        return value

    def db_connect_args(self) -> dict[str, str]:
        """psycopg connection arguments: every connection works inside DB_SCHEMA when it is set."""
        return {"options": f"-csearch_path={self.db_schema}"} if self.db_schema else {}

    @field_validator("database_url")
    @classmethod
    def _normalise_db_url(cls, value: str) -> str:
        for prefix in ("postgres://", "postgresql://"):
            if value.startswith(prefix):
                return "postgresql+psycopg://" + value[len(prefix) :]
        return value

    @model_validator(mode="after")
    def _render_defaults(self) -> Settings:
        if self.render_external_url:
            url = self.render_external_url.rstrip("/")
            if "frontend_url" not in self.model_fields_set:
                self.frontend_url = url
            if "backend_url" not in self.model_fields_set:
                self.backend_url = url
        return self

    @model_validator(mode="after")
    def _checks(self) -> Settings:
        if self.app_env == "production":
            if self.jwt_secret_key == DEV_JWT_SECRET or len(self.jwt_secret_key) < 32:
                raise ValueError("JWT_SECRET_KEY must be set to a random value of at least 32 characters")
            if len((self.data_encryption_key or "").split(",")[0].strip()) < 32:
                raise ValueError(
                    "DATA_ENCRYPTION_KEY must be set in production to at least 32 random characters "
                    "(it encrypts stored documents, exports and findings)"
                )
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def secure_cookies(self) -> bool:
        if self.cookie_secure is not None:
            return self.cookie_secure
        return self.is_production or self.backend_url.startswith("https://")

    @property
    def allowed_origins(self) -> list[str]:
        origins = {self.frontend_url.rstrip("/")}
        origins.update(o.strip().rstrip("/") for o in self.cors_origins.split(",") if o.strip())
        return sorted(o for o in origins if o)


@lru_cache
def get_settings() -> Settings:
    return Settings()
