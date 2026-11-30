"""Real, minimal data-access module (CodeGuard Verify fixture).

This file defines what actually exists. Anything imported from `database` in the
rest of the fixture must be one of these names - the Verify engine builds its
symbol table from this AST, not from an LLM's opinion.
"""

import sqlite3

DEFAULT_TIMEOUT_SECONDS = 5
DATABASE_PATH = "users.db"


class Database:
    """Thin connection wrapper."""

    def __init__(self, path: str = DATABASE_PATH) -> None:
        self.path = path
        self.timeout = DEFAULT_TIMEOUT_SECONDS

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=self.timeout)


def get_connection() -> sqlite3.Connection:
    """Open a connection to the configured database."""
    return Database().connect()
