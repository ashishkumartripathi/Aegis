"""Typed environment configuration for CodeGuard AI using Pydantic BaseSettings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized application configuration across local, CI, and production environments."""

    model_config = SettingsConfigDict(
        env_prefix="CODEGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["development", "test", "production"] = Field(default="development")
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8000, ge=1, le=65535)
    db_path: Path = Field(default=Path(".codeguard/codeguard.db"))
    policy_file: Path = Field(default=Path(".codeguard.yaml"))
    offline_only: bool = Field(default=True)
    enable_ai: bool = Field(default=False)
    fail_on_severity: Literal["critical", "high", "medium", "low", "info", "never"] = Field(default="critical")
    log_level: str = Field(default="INFO")


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance validated against environment variables."""
    return Settings()