"""Safe counterpart fixture: every construct here is the correct pattern.

Used to measure false positives. No finding at severity medium or above should
come out of this directory.
"""

import hashlib
import os
import secrets
import sqlite3
import subprocess

import yaml

API_TOKEN = os.environ.get("APP_API_TOKEN")
DB_PATH = os.environ.get("APP_DB_PATH", "app.db")


def get_user(connection: sqlite3.Connection, username: str):
    cursor = connection.cursor()
    # parameterized query: values are bound, never interpolated
    cursor.execute("SELECT id, email FROM users WHERE username = ?", (username,))
    return cursor.fetchone()


def ping(host: str) -> str:
    # argument list + shell=False: the host can never become extra commands
    if not all(character.isalnum() or character in ".-" for character in host):
        raise ValueError("invalid host")
    completed = subprocess.run(
        ["ping", "-c", "1", host],
        shell=False,
        check=True,
        timeout=10,
        capture_output=True,
    )
    return completed.stdout.decode("utf-8", "replace")


def load_config(raw: str) -> dict:
    data = yaml.safe_load(raw)
    return data if isinstance(data, dict) else {}


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def connect() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH)
