"""Shared secret-detection patterns.

Used by both the deterministic secret scanner (gitleaks fallback) and the AI
redactor, so a value that is detected is guaranteed to be redacted before any
prompt is built. Everything here is pure regex/entropy maths - no network.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

REDACTED = "[REDACTED_SECRET]"

PLACEHOLDER_HINTS: tuple[str, ...] = (
    "example",
    "sample",
    "dummy",
    "changeme",
    "change_me",
    "change-me",
    "your_",
    "your-",
    "placeholder",
    "xxxx",
    "****",
    "redacted",
    "not_a_real",
    "not-a-real",
    "fake",
    "lorem",
    "todo",
    "fixme",
    "none",
    "null",
    "undefined",
)

ENV_LOOKUP_HINTS: tuple[str, ...] = (
    "os.environ",
    "os.getenv",
    "getenv(",
    "environ[",
    "process.env",
    "${",
    "{{",
    "%(",
    "$(",
    "secretmanager",
    "vault:",
    "ssm://",
)


@dataclass(frozen=True)
class SecretPattern:
    rule_id: str
    title: str
    category: str
    cwe_id: str
    severity: str
    confidence: str
    regex: re.Pattern[str]


@dataclass(frozen=True)
class SecretMatch:
    rule_id: str
    title: str
    category: str
    cwe_id: str
    severity: str
    confidence: str
    line: int
    value: str
    entropy: float = 0.0


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return True
    if len(lowered) < 6:
        return True
    for hint in ENV_LOOKUP_HINTS:
        if hint in lowered:
            return True
    for hint in PLACEHOLDER_HINTS:
        if hint in lowered:
            return True
    if set(lowered) <= {"x", "*", ".", "-", "0", "1"}:
        return True
    return False


def looks_like_code(value: str) -> bool:
    """Filter out string values that are obviously code or formatting, not secrets."""
    stripped = value.strip()
    if stripped.startswith(("{", "[", "(", "f\"", "f'", "r\"", "r'", "b\"", "b'")):
        return True
    if stripped.endswith((".py", ".json", ".txt", ".html", ".css", ".js", ".ts")):
        return True
    if "://" in stripped and "@" not in stripped:
        return True
    if re.search(r"[A-Za-z_][A-Za-z0-9_]*\s*\(", stripped):
        return True
    if " " in stripped and len(stripped.split()) > 3:
        return True
    return False


PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        rule_id="secret-aws-access-key-id",
        title="AWS access key ID committed to source",
        category="hardcoded-secret",
        cwe_id="CWE-798",
        severity="critical",
        confidence="high",
        regex=re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b"),
    ),
    SecretPattern(
        rule_id="secret-aws-secret-key",
        title="AWS secret access key committed to source",
        category="hardcoded-secret",
        cwe_id="CWE-798",
        severity="critical",
        confidence="high",
        regex=re.compile(
            r"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*['\"]([A-Za-z0-9/+=]{32,45})['\"]"
        ),
    ),
    SecretPattern(
        rule_id="secret-private-key",
        title="Private key material embedded in the repository",
        category="hardcoded-secret",
        cwe_id="CWE-798",
        severity="critical",
        confidence="high",
        regex=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
    SecretPattern(
        rule_id="secret-github-token",
        title="GitHub personal access token committed to source",
        category="hardcoded-secret",
        cwe_id="CWE-798",
        severity="critical",
        confidence="high",
        regex=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"),
    ),
    SecretPattern(
        rule_id="secret-slack-token",
        title="Slack token committed to source",
        category="hardcoded-secret",
        cwe_id="CWE-798",
        severity="high",
        confidence="high",
        regex=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,72}\b"),
    ),
    SecretPattern(
        rule_id="secret-database-url",
        title="Database URL with embedded credentials",
        category="hardcoded-secret",
        cwe_id="CWE-798",
        severity="high",
        confidence="high",
        regex=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql)://"
            r"[^\s:'\"/@]{1,64}:[^\s'\"@/]{3,128}@[^\s'\"]+"
        ),
    ),
    SecretPattern(
        rule_id="secret-generic-credential",
        title="Hardcoded credential assigned in source",
        category="hardcoded-secret",
        cwe_id="CWE-798",
        severity="high",
        confidence="medium",
        regex=re.compile(
            r"(?i)\b([A-Za-z0-9_.\-]*(?:api[_-]?key|apikey|secret[_-]?key|secret|token|passwd|password|pwd"
            r"|access[_-]?key|client[_-]?secret|private[_-]?key|auth[_-]?key)[A-Za-z0-9_.\-]*)"
            r"\s*[:=]\s*(['\"])([^'\"\s]{8,160})\2"
        ),
    ),
)

QUOTED_LITERAL = re.compile(r"(?<![\w])(['\"])([A-Za-z0-9+/=_\-\.]{24,120})\1")

ENTROPY_MIN_LENGTH = 24
ENTROPY_THRESHOLD = 4.2


def _charset_classes(value: str) -> int:
    classes = 0
    if re.search(r"[a-z]", value):
        classes += 1
    if re.search(r"[A-Z]", value):
        classes += 1
    if re.search(r"[0-9]", value):
        classes += 1
    if re.search(r"[+/=_\-]", value):
        classes += 1
    return classes


def find_secrets_in_text(text: str, *, include_entropy: bool = True) -> list[SecretMatch]:
    """Return every secret match in ``text`` with 1-based line numbers."""
    matches: list[SecretMatch] = []
    seen: set[tuple[str, int, str]] = set()

    def add(match: SecretMatch) -> None:
        key = (match.rule_id, match.line, match.value[:16])
        if key in seen:
            return
        seen.add(key)
        matches.append(match)

    for pattern in PATTERNS:
        for regex_match in pattern.regex.finditer(text):
            if pattern.rule_id == "secret-generic-credential":
                value = regex_match.group(3)
                if is_placeholder(value) or looks_like_code(value):
                    continue
                if "://" in value:
                    continue
            elif pattern.rule_id == "secret-aws-secret-key":
                value = regex_match.group(1)
                if is_placeholder(value):
                    continue
            else:
                value = regex_match.group(0)
            line = text.count("\n", 0, regex_match.start()) + 1
            add(
                SecretMatch(
                    rule_id=pattern.rule_id,
                    title=pattern.title,
                    category=pattern.category,
                    cwe_id=pattern.cwe_id,
                    severity=pattern.severity,
                    confidence=pattern.confidence,
                    line=line,
                    value=value,
                    entropy=shannon_entropy(value),
                )
            )

    if include_entropy:
        for regex_match in QUOTED_LITERAL.finditer(text):
            value = regex_match.group(2)
            if is_placeholder(value) or looks_like_code(value):
                continue
            if _charset_classes(value) < 3:
                continue
            entropy = shannon_entropy(value)
            if entropy < ENTROPY_THRESHOLD:
                continue
            line = text.count("\n", 0, regex_match.start()) + 1
            add(
                SecretMatch(
                    rule_id="secret-high-entropy-literal",
                    title="High-entropy literal that looks like a credential",
                    category="hardcoded-secret",
                    cwe_id="CWE-798",
                    severity="medium",
                    confidence="medium",
                    line=line,
                    value=value,
                    entropy=entropy,
                )
            )
    return matches


def redact_secrets(text: str) -> str:
    """Replace every detected secret value with ``[REDACTED_SECRET]``."""
    if not text:
        return text
    redacted = text
    for pattern in PATTERNS:
        if pattern.rule_id == "secret-generic-credential":
            redacted = pattern.regex.sub(lambda m: f"{m.group(1)}={m.group(2)}{REDACTED}{m.group(2)}", redacted)
        elif pattern.rule_id == "secret-aws-secret-key":
            redacted = pattern.regex.sub(lambda m: m.group(0).replace(m.group(1), REDACTED), redacted)
        else:
            redacted = pattern.regex.sub(REDACTED, redacted)

    for regex_match in QUOTED_LITERAL.finditer(redacted):
        value = regex_match.group(2)
        if value == REDACTED or REDACTED in value:
            continue
        if _charset_classes(value) < 3 or shannon_entropy(value) < ENTROPY_THRESHOLD:
            continue
        quote = regex_match.group(1)
        redacted = redacted.replace(f"{quote}{value}{quote}", f"{quote}{REDACTED}{quote}")
    return redacted
