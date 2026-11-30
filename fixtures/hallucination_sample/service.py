"""User service that "looks" finished but was never run (CodeGuard Verify fixture).

The imports on lines 12-16 mix real names with invented ones. There is no
security vulnerability in this file: every finding the Verify engine reports here
is a repository-grounded correctness defect, tagged ``pillar = "verify"``.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import requests

import database
from database import Database, UserAuthenticationManager, get_connection
from models import Account, Session, User

API_TIMEOUT_SECONDS = 10


def load_user(user_id: int) -> User:
    """Fetch a user row and map it onto the model."""
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT user_id, email, display_name FROM users WHERE user_id = ?", (user_id,))
        row = cursor.fetchone()
    finally:
        connection.close()
    if row is None:
        raise LookupError(f"no user {user_id}")
    return User(user_id=row[0], email=row[1], display_name=row[2])


def authenticate(email: str, password: str) -> Session:
    """Authenticate through a manager that does not exist in this repository."""
    manager = UserAuthenticationManager(database=Database())
    return manager.verify(email, password)


def find_account(account_id: int) -> Account:
    """Return the billing account for an id."""
    response = requests.get(
        os.environ.get("BILLING_URL", "https://billing.invalid/accounts"),
        params={"id": account_id},
        timeout=API_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return Account(**response.json())


def warm_pool() -> None:
    """Call a helper that was never written."""
    database.close_pool()


def cache_path(name: str) -> Path:
    """A control: `Path` really is imported and really is used correctly."""
    return Path(os.environ.get("CACHE_DIR", ".")) / name


def sqlite_version() -> str:
    """A control: stdlib usage that must not be flagged."""
    return sqlite3.sqlite_version
