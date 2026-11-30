"""Validation of model output against deterministic evidence.

A model answer is only marked ``validated_against_evidence`` when it names the
same file and a line range that intersects the evidence the scanner produced.
Anything else is kept as unverified prose and never promoted to fact.
"""

from __future__ import annotations

import json
import re
from typing import Any

from backend.schemas.contracts import Evidence

MAX_FIELD_CHARS = 4000
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def _strip_fences(raw: str) -> str:
    text = raw.strip()
    if text.startswith("```"):
        text = FENCE_RE.sub("", text).strip()
    return text


def _extract_json_object(raw: str) -> str | None:
    text = _strip_fences(raw)
    try:
        json.loads(text)
        return text
    except json.JSONDecodeError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidate = text[start : end + 1]
        try:
            json.loads(candidate)
            return candidate
        except json.JSONDecodeError:
            return None
    return None


def parse_model_output(raw: str) -> tuple[dict[str, Any] | None, str]:
    """Parse a model response into a dict, tolerating fences and chatter."""
    if not raw or not raw.strip():
        return None, "empty response"
    candidate = _extract_json_object(raw)
    if candidate is None:
        return None, "response is not valid JSON"
    try:
        data = json.loads(candidate)
    except json.JSONDecodeError as exc:  # pragma: no cover - defensive
        return None, f"json decode error: {exc}"
    if not isinstance(data, dict):
        return None, "response JSON is not an object"
    return data, ""


def _normalise_path(value: str) -> str:
    cleaned = value.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _parse_lines(value: Any) -> tuple[int, int] | None:
    if isinstance(value, (list, tuple)) and len(value) == 2:
        start, end = _as_int(value[0]), _as_int(value[1])
        if start is not None and end is not None:
            return min(start, end), max(start, end)
        return None
    if isinstance(value, str):
        numbers = re.findall(r"\d+", value)
        if len(numbers) >= 2:
            first, second = int(numbers[0]), int(numbers[1])
            return min(first, second), max(first, second)
        if len(numbers) == 1:
            return int(numbers[0]), int(numbers[0])
    if isinstance(value, int):
        return value, value
    return None


def validate_against_evidence(payload: dict[str, Any], evidence: Evidence) -> tuple[bool, str]:
    """Return ``(validated, reason)`` for a parsed model payload."""
    referenced_file = payload.get("referenced_file")
    referenced_lines = payload.get("referenced_lines")

    if not isinstance(referenced_file, str) or not referenced_file.strip():
        return False, "model did not state the file it analysed"
    if _normalise_path(referenced_file) != _normalise_path(evidence.file_path):
        return False, (
            f"model referenced '{referenced_file}' but evidence is '{evidence.file_path}'"
        )

    parsed = _parse_lines(referenced_lines)
    if parsed is None:
        return False, "model did not state the line range it analysed"

    start, end = parsed
    if end < evidence.start_line or start > evidence.end_line:
        return False, (
            f"model line range {start}-{end} does not intersect evidence lines "
            f"{evidence.start_line}-{evidence.end_line}"
        )
    return True, "file and line range match the deterministic evidence"


def sanitize_text(value: Any, fallback: str = "") -> str:
    """Coerce to a bounded, control-character-free string."""
    if value is None:
        return fallback
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False)
    else:
        text = str(value)
    text = CONTROL_CHARS_RE.sub("", text).strip()
    if len(text) > MAX_FIELD_CHARS:
        text = text[:MAX_FIELD_CHARS] + " …"
    return text or fallback
