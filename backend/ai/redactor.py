"""Secret redaction before any AI context is built.

Defence in depth: the scanner already removes secret values from findings, and
this layer scrubs the snippet again (plus bearer tokens and JWTs) so a prompt can
never carry a live credential.
"""

from __future__ import annotations

import re

from backend.analysis.secret_patterns import REDACTED, find_secrets_in_text, redact_secrets

BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]{12,}={0,2}")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
ENV_ASSIGN_RE = re.compile(
    r"(?im)^(\s*(?:export\s+)?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD)[A-Z0-9_]*\s*=\s*)(\S{6,})\s*$"
)
SENSITIVE_KV_RE = re.compile(
    r"(?i)\b((?:api[_-]?key|apikey|secret|token|passwd|password|pwd|client[_-]?secret|access[_-]?key)"
    r"\s*[:=]\s*)(['\"]?)([^\s'\"]{6,})\2"
)


def redact_text(text: str) -> str:
    """Redact every credential-like value in ``text``."""
    if not text:
        return text
    result = redact_secrets(text)
    result = JWT_RE.sub(REDACTED, result)
    result = BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", result)
    result = ENV_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", result)
    result = SENSITIVE_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(2)}", result)
    return result


def redact_snippet(code: str, max_chars: int = 4000) -> str:
    """Redact and bound a code snippet for prompt inclusion."""
    redacted = redact_text(code)
    if len(redacted) > max_chars:
        redacted = redacted[:max_chars] + "\n... [snippet truncated]"
    return redacted


def contains_secret(text: str) -> bool:
    """True when a detectable secret survived redaction (used by tests/guards)."""
    return bool(find_secrets_in_text(text or "", include_entropy=True))
