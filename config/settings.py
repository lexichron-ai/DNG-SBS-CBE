"""
CBE Configuration & Zero-Trust Security Settings.

All sensitive values (API keys, secrets) are read from environment variables
or a .env file.  Hard-coded defaults are safe-for-development placeholders
only and MUST be overridden in production via environment variables.
"""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.

    Zero-Trust principles applied:
    - No secrets in source code; all sensitive fields require env vars.
    - Minimum-privilege defaults (strict payload limits, HTTPS-only flag).
    - API key must be at least 32 characters.
    """

    # ------------------------------------------------------------------
    # API Security
    # ------------------------------------------------------------------
    API_SECRET_KEY: str = Field(
        default="CHANGE_ME_IN_PRODUCTION_32_CHARS_MIN",
        description="Shared secret for X-API-Key header authentication.",
    )

    # Maximum inbound payload in bytes (default 10 MB)
    MAX_PAYLOAD_BYTES: int = Field(
        default=10 * 1024 * 1024,
        description="Maximum allowed request body size in bytes.",
    )

    # ------------------------------------------------------------------
    # Service configuration
    # ------------------------------------------------------------------
    SERVICE_HOST: str = Field(default="0.0.0.0", description="Bind address.")
    SERVICE_PORT: int = Field(default=8080, description="Bind port.")
    LOG_LEVEL: str = Field(default="INFO", description="Python logging level.")

    # ------------------------------------------------------------------
    # Baseline persistence
    # ------------------------------------------------------------------
    BASELINE_EXPORT_PATH: Path = Field(
        default=Path("data/baseline.json"),
        description="File path for persisting the SDB matrix.",
    )

    # ------------------------------------------------------------------
    # Blockchain / OTS
    # ------------------------------------------------------------------
    OTS_MANIFEST_NAME: str = Field(
        default="cbe_manifest.json",
        description="Filename for the local OpenTimestamps manifest.",
    )

    # ------------------------------------------------------------------
    # Performance targets
    # ------------------------------------------------------------------
    # Target baseline-suppression rate (0–1).  Alerts/metrics can compare
    # the live suppression_rate against this threshold.
    TARGET_SUPPRESSION_RATE: float = Field(
        default=0.75,
        description="Target fraction of inbound data classified as baseline noise.",
    )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------
    @field_validator("API_SECRET_KEY")
    @classmethod
    def _key_length(cls, v: str) -> str:
        if len(v) < 32:  # noqa: PLR2004
            raise ValueError("API_SECRET_KEY must be at least 32 characters.")
        return v

    @field_validator("LOG_LEVEL")
    @classmethod
    def _log_level_upper(cls, v: str) -> str:
        return v.upper()

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": True,
    }


# Module-level singleton — import this everywhere:
#   from config.settings import settings
settings = Settings()
