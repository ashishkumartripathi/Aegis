"""Redaction must remove every credential before a prompt or report is built."""

from __future__ import annotations

import pytest

from backend.ai.redactor import contains_secret, redact_snippet, redact_text
from backend.analysis.secret_patterns import REDACTED

AWS_KEY = "AKIAZ7Q4WJ3XK9LMNPQR"
GITHUB_TOKEN = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
DB_URL = "postgres://admin:SuperSecret123@db.internal:5432/app"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


@pytest.mark.parametrize(
    "secret",
    [
        AWS_KEY,
        GITHUB_TOKEN,
        DB_URL,
        JWT,
        "password = 'hunter2hunter2'",
        "Authorization: Bearer abcdef123456ghijkl7890",
    ],
)
def test_secret_is_redacted(secret: str) -> None:
    text = f"config value: {secret}"
    redacted = redact_text(text)
    assert REDACTED in redacted
    for fragment in (AWS_KEY, GITHUB_TOKEN, "SuperSecret123", "hunter2hunter2", "abcdef123456ghijkl7890"):
        assert fragment not in redacted


def test_redaction_is_idempotent() -> None:
    once = redact_text(f"key={AWS_KEY}")
    assert redact_text(once) == once


def test_environment_assignment_is_redacted() -> None:
    redacted = redact_text("export APP_SECRET_KEY=8f3kd92ldk39fk39fk39")
    assert "8f3kd92ldk39fk39fk39" not in redacted


def test_snippet_is_bounded() -> None:
    redacted = redact_snippet("x" * 10_000, max_chars=200)
    assert len(redacted) < 300
    assert "truncated" in redacted


def test_clean_text_is_untouched() -> None:
    clean = "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))"
    assert redact_text(clean) == clean
    assert contains_secret(redact_text(f"AKIA={AWS_KEY}")) is False
