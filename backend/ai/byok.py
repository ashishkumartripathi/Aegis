"""Bring-your-own-key explanations for a single finding.

Scope is enforced in one place: :func:`build_prompt` receives a finding and emits
a prompt containing the redacted snippet plus rule metadata. The repository path,
commit history and every other finding stay on the machine.

Nothing here is on the detection path. A provider failure degrades to an error -
it can never create, upgrade or dismiss a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from backend.ai.redactor import redact_secrets
from backend.analysis.secret_patterns import REDACTED
from backend.schemas.contracts import UnifiedFinding

DEFAULT_TIMEOUT = 30.0

# Provider output is untrusted text: a model that echoes a key back must not get
# it into the response. `redact_secrets` needs assignment context, so bare vendor
# token shapes are caught separately here (never on the detection path).
_BARE_TOKEN = re.compile(
    r"\b(?:sk_live|sk_test|rk_live|ghp|gho|ghu|ghs|ghr|glpat|xox[baprs]|AKIA|ASIA|AIza)"
    r"[A-Za-z0-9_\-]{8,}\b"
)


def scrub_model_output(text: str) -> str:
    """Redact assignment-context secrets and bare vendor tokens from model output."""
    cleaned = redact_secrets(text)
    return _BARE_TOKEN.sub(REDACTED, cleaned)

SYSTEM_PROMPT = (
    "You are a senior application security engineer. Explain the given finding to the "
    "developer who owns the code. Be concrete and brief: what the root cause is, how it "
    "could be triggered, and the exact change that fixes it. Never invent file names, line "
    "numbers or APIs that are not in the snippet. Do not ask follow-up questions."
)


@dataclass(frozen=True)
class ProviderSpec:
    label: str
    default_model: str
    key_required: bool
    endpoint: str


PROVIDER_SPECS: dict[str, ProviderSpec] = {
    "gemini": ProviderSpec(
        "Google Gemini",
        "gemini-2.0-flash",
        True,
        "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
    ),
    "openai": ProviderSpec("OpenAI", "gpt-4o-mini", True, "https://api.openai.com/v1/chat/completions"),
    "anthropic": ProviderSpec(
        "Anthropic", "claude-3-5-sonnet-latest", True, "https://api.anthropic.com/v1/messages"
    ),
    "openrouter": ProviderSpec(
        "OpenRouter", "openai/gpt-4o-mini", True, "https://openrouter.ai/api/v1/chat/completions"
    ),
    "ollama": ProviderSpec("Ollama (local)", "llama3.2", False, "http://localhost:11434/api/generate"),
}


class ProviderCallError(RuntimeError):
    """Raised when the configured provider cannot answer."""


def validate_provider(provider: str) -> str:
    candidate = (provider or "").strip().lower()
    if candidate not in PROVIDER_SPECS:
        raise ProviderCallError(
            f"unknown provider '{provider}'; expected one of {', '.join(sorted(PROVIDER_SPECS))}"
        )
    return candidate


def default_model(provider: str) -> str:
    return PROVIDER_SPECS[validate_provider(provider)].default_model


def build_prompt(finding: UnifiedFinding) -> str:
    """Only the isolated snippet and rule metadata leave the machine."""
    evidence = finding.evidence
    snippet = redact_secrets(evidence.code_snippet or "")
    remediation = redact_secrets(finding.deterministic_remediation or "")
    return "\n".join(
        [
            f"Rule: {evidence.rule_id}",
            f"Category: {finding.category}",
            f"Severity: {finding.severity.value} (confidence: {finding.confidence.value})",
            f"Title: {finding.title}",
            f"Line: {evidence.start_line}",
            "",
            "Code snippet (may contain masked values):",
            "```python",
            snippet,
            "```",
            "",
            "Deterministic remediation guidance already produced offline:",
            remediation,
            "",
            "Write: (1) one sentence on the root cause, (2) how an attacker reaches it, "
            "(3) a numbered fix with a short code sample.",
        ]
    )


def _read_openai_style(data: dict) -> str:
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise ProviderCallError("provider returned an unexpected payload") from exc


def _read_gemini(data: dict) -> str:
    try:
        parts = data["candidates"][0]["content"]["parts"]
        return "".join(part.get("text", "") for part in parts)
    except (KeyError, IndexError, TypeError) as exc:
        raise ProviderCallError("provider returned an unexpected payload") from exc


def _read_anthropic(data: dict) -> str:
    try:
        return "".join(block.get("text", "") for block in data["content"])
    except (KeyError, TypeError) as exc:
        raise ProviderCallError("provider returned an unexpected payload") from exc


def explain_finding(
    finding: UnifiedFinding,
    *,
    provider: str,
    model: str | None = None,
    api_key: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    client=None,
) -> str:
    """Ask the user's own provider for a root-cause explanation."""
    name = validate_provider(provider)
    spec = PROVIDER_SPECS[name]
    if spec.key_required and not api_key:
        raise ProviderCallError(f"{spec.label} requires an API key; add one in Settings")

    chosen_model = (model or spec.default_model).strip()
    prompt = build_prompt(finding)
    url = spec.endpoint.format(model=chosen_model)

    import httpx

    owns_client = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        if name == "gemini":
            response = http.post(
                url,
                params={"key": api_key},
                json={
                    "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                    "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                    "generationConfig": {"temperature": 0.0, "maxOutputTokens": 900},
                },
            )
        elif name == "anthropic":
            response = http.post(
                url,
                headers={"x-api-key": api_key or "", "anthropic-version": "2023-06-01"},
                json={
                    "model": chosen_model,
                    "max_tokens": 900,
                    "temperature": 0,
                    "system": SYSTEM_PROMPT,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
        elif name == "ollama":
            response = http.post(
                url,
                json={"model": chosen_model, "prompt": prompt, "system": SYSTEM_PROMPT, "stream": False},
            )
        else:  # openai + openrouter share the chat-completions shape
            response = http.post(
                url,
                headers={"Authorization": f"Bearer {api_key}"},
                json={
                    "model": chosen_model,
                    "temperature": 0,
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": prompt},
                    ],
                },
            )

        if response.status_code >= 400:
            raise ProviderCallError(f"{spec.label} returned HTTP {response.status_code}")
        data = response.json()

        if name == "gemini":
            text = _read_gemini(data)
        elif name == "anthropic":
            text = _read_anthropic(data)
        elif name == "ollama":
            text = data.get("response", "") if isinstance(data, dict) else ""
        else:
            text = _read_openai_style(data)
    except ProviderCallError:
        raise
    except Exception as exc:  # noqa: BLE001 - normalise transport failures
        raise ProviderCallError(f"{spec.label} request failed: {type(exc).__name__}") from exc
    finally:
        if owns_client:
            http.close()

    if not isinstance(text, str) or not text.strip():
        raise ProviderCallError(f"{spec.label} returned an empty explanation")

    # The model saw redacted input; scrub again so it cannot echo a secret back.
    return scrub_model_output(text.strip())
