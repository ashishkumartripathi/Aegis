"""Domain models that genuinely exist (CodeGuard Verify fixture)."""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["User", "Session"]


@dataclass
class User:
    user_id: int
    email: str
    display_name: str


@dataclass
class Session:
    token: str
    user_id: int
