"""Typed environment configuration for Aegis using Pydantic BaseSettings.

Rebrand note: every variable is read as ``AEGIS_*`` first. The pre-rename
``CODEGUARD_*`` names stay in ``AliasChoices`` so an existing shell profile, CI
secret or Docker compose file keeps working without edits - the product rename
must not silently point an operator at a different database.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def default_policy_file() -> Path:
    """``.aegis.yaml``, but keep honouring a ``.codeguard.yaml`` that already exists."""
    current = Path(".aegis.yaml")
    if current.exists():
        return current
    legacy = Path(".codeguard.yaml")
    return legacy if legacy.exists() else current


class Settings(BaseSettings):
    """Centralized application configuration across local, CI, and production environments."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["development", "test", "production"] = Field(default="development")
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8000, ge=1, le=65535)
    # `AEGIS_DB` is the documented name; the two legacy aliases keep Alembic, the
    # API and the tests pointing at the same file after the rename.
    db_path: Path = Field(
        default=Path(".aegis/aegis.db"),
        validation_alias=AliasChoices(
            "AEGIS_DB", "AEGIS_DB_PATH", "CODEGUARD_DB", "CODEGUARD_DB_PATH"
        ),
    )
    policy_file: Path = Field(default_factory=default_policy_file)
    offline_only: bool = Field(
        default=True,
        validation_alias=AliasChoices("AEGIS_OFFLINE_ONLY", "CODEGUARD_OFFLINE_ONLY"),
    )
    project_root: Path = Field(
        default=Path("."),
        validation_alias=AliasChoices("AEGIS_ROOT", "CODEGUARD_ROOT"),
    )
    enable_ai: bool = Field(
        default=False,
        validation_alias=AliasChoices("AEGIS_ENABLE_AI", "CODEGUARD_ENABLE_AI"),
    )
    fail_on_severity: Literal["critical", "high", "medium", "low", "info", "never"] = Field(default="critical")
    log_level: str = Field(default="INFO")


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance validated against environment variables."""
    return Settings()
