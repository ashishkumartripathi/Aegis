"""Exact evidence extraction and CWE mapping.

Snippets are numbered ``<line> | <code>`` so the dashboard can highlight the
exact vulnerable line without guessing offsets, and every line is length-capped
to keep payloads small.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from backend.ingestion.discovery import ensure_within_root
from backend.ingestion.parser import read_source
from backend.schemas.contracts import Evidence

CONTEXT_LINES = 3
MAX_LINE_CHARS = 400
MAX_SNIPPET_LINES = 80


@dataclass(frozen=True)
class CweInfo:
    id: str
    name: str
    url: str
    summary: str


CWE_CATALOG: dict[str, CweInfo] = {
    "CWE-78": CweInfo(
        "CWE-78",
        "Improper Neutralization of Special Elements used in an OS Command",
        "https://cwe.mitre.org/data/definitions/78.html",
        "User input reaches a shell, so shell metacharacters can inject extra commands.",
    ),
    "CWE-79": CweInfo(
        "CWE-79",
        "Improper Neutralization of Input During Web Page Generation",
        "https://cwe.mitre.org/data/definitions/79.html",
        "Untrusted input is rendered into HTML without escaping, enabling script injection.",
    ),
    "CWE-89": CweInfo(
        "CWE-89",
        "Improper Neutralization of Special Elements used in an SQL Command",
        "https://cwe.mitre.org/data/definitions/89.html",
        "Input is concatenated into a query, so it changes the SQL structure instead of being data.",
    ),
    "CWE-95": CweInfo(
        "CWE-95",
        "Improper Neutralization of Directives in Dynamically Evaluated Code",
        "https://cwe.mitre.org/data/definitions/95.html",
        "eval/exec/compile turn strings into executed code.",
    ),
    "CWE-295": CweInfo(
        "CWE-295",
        "Improper Certificate Validation",
        "https://cwe.mitre.org/data/definitions/295.html",
        "Disabling certificate checks removes authentication of the remote endpoint.",
    ),
    "CWE-327": CweInfo(
        "CWE-327",
        "Use of a Broken or Risky Cryptographic Algorithm",
        "https://cwe.mitre.org/data/definitions/327.html",
        "The algorithm is collision-broken or too fast for the security property it is used for.",
    ),
    "CWE-330": CweInfo(
        "CWE-330",
        "Use of Insufficiently Random Values",
        "https://cwe.mitre.org/data/definitions/330.html",
        "A predictable PRNG is used where unpredictability is a security requirement.",
    ),
    "CWE-377": CweInfo(
        "CWE-377",
        "Insecure Temporary File",
        "https://cwe.mitre.org/data/definitions/377.html",
        "Predictable temporary file names are raceable by other local users.",
    ),
    "CWE-489": CweInfo(
        "CWE-489",
        "Active Debug Code",
        "https://cwe.mitre.org/data/definitions/489.html",
        "Debug mode leaks stack traces, configuration and sometimes an interactive console.",
    ),
    "CWE-502": CweInfo(
        "CWE-502",
        "Deserialization of Untrusted Data",
        "https://cwe.mitre.org/data/definitions/502.html",
        "Deserializing attacker-controlled data can instantiate objects that execute code.",
    ),
    "CWE-693": CweInfo(
        "CWE-693",
        "Protection Mechanism Failure",
        "https://cwe.mitre.org/data/definitions/693.html",
        "A defensive control is missing or bypassable.",
    ),
    "CWE-703": CweInfo(
        "CWE-703",
        "Improper Check or Handling of Exceptional Conditions",
        "https://cwe.mitre.org/data/definitions/703.html",
        "Swallowed errors hide failures and can leave the system in an unsafe state.",
    ),
    "CWE-798": CweInfo(
        "CWE-798",
        "Use of Hard-coded Credentials",
        "https://cwe.mitre.org/data/definitions/798.html",
        "A credential lives in source control, so anyone with repo access has the secret.",
    ),
    "CWE-838": CweInfo(
        "CWE-838",
        "Inappropriate Encoding for Output Context",
        "https://cwe.mitre.org/data/definitions/838.html",
        "Bidirectional control characters can make code render differently than it executes.",
    ),
    "CWE-1104": CweInfo(
        "CWE-1104",
        "Use of Unmaintained Third Party Components",
        "https://cwe.mitre.org/data/definitions/1104.html",
        "A dependency no longer receives security fixes.",
    ),
    "CWE-1395": CweInfo(
        "CWE-1395",
        "Dependency on Vulnerable Third-Party Component",
        "https://cwe.mitre.org/data/definitions/1395.html",
        "A pinned dependency version has a published vulnerability.",
    ),
}


def cwe_info(cwe_id: str | None) -> CweInfo:
    if cwe_id and cwe_id in CWE_CATALOG:
        return CWE_CATALOG[cwe_id]
    return CweInfo(
        id=cwe_id or "CWE-693",
        name="Security-relevant weakness",
        url="https://cwe.mitre.org/",
        summary="A security-relevant coding pattern was detected by a deterministic analyzer.",
    )


def _read_lines(root: Path, rel_path: str) -> list[str]:
    try:
        safe = ensure_within_root(root, rel_path)
        return read_source(safe).splitlines()
    except (OSError, ValueError):
        return []


def extract_snippet(root: Path, rel_path: str, start_line: int, end_line: int, context: int = CONTEXT_LINES) -> str:
    """Return numbered context lines around the finding, or '' if unreadable."""
    lines = _read_lines(root, rel_path)
    if not lines:
        return ""
    total = len(lines)
    start = max(1, min(start_line, total))
    end = max(start, min(end_line, total))
    first = max(1, start - context)
    last = min(total, end + context)
    if last - first + 1 > MAX_SNIPPET_LINES:
        last = first + MAX_SNIPPET_LINES - 1

    rendered: list[str] = []
    for number in range(first, last + 1):
        code = lines[number - 1]
        if len(code) > MAX_LINE_CHARS:
            code = code[:MAX_LINE_CHARS] + " …"
        rendered.append(f"{number:>5} | {code}")
    return "\n".join(rendered)


def build_evidence(
    root: Path, rel_path: str, start_line: int, end_line: int, rule_id: str, cwe_id: str | None
) -> Evidence:
    snippet = extract_snippet(root, rel_path, start_line, end_line)
    if not snippet:
        snippet = f"{max(1, start_line):>5} | [source unavailable or outside repository]"
    return Evidence(
        file_path=rel_path,
        start_line=max(1, start_line),
        end_line=max(max(1, start_line), end_line),
        code_snippet=snippet,
        rule_id=rule_id,
        cwe_id=cwe_id,
    )
