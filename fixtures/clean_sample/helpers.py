"""Safe helper functions (false-positive control fixture)."""

import hmac
import json
import os
import shlex
from pathlib import Path


def verify_signature(expected: str, received: str) -> bool:
    return hmac.compare_digest(expected.encode("utf-8"), received.encode("utf-8"))


def parse_payload(raw: str) -> dict:
    data = json.loads(raw)
    return data if isinstance(data, dict) else {}


def secret_key() -> str:
    value = os.environ.get("APP_SECRET_KEY")
    if not value:
        raise RuntimeError("APP_SECRET_KEY is not configured")
    return value


def safe_join(base: Path, user_path: str) -> Path:
    candidate = (base / user_path).resolve()
    candidate.relative_to(base.resolve())  # raises if the path escapes the base
    return candidate


def split_command(command: str) -> list[str]:
    return shlex.split(command)
