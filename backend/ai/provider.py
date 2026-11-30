"""Provider abstraction: local Ollama by default, external endpoints only with consent.

The hard rule: when ``offline_only`` is true no provider is constructed at all, so
no HTTP client is created and no socket is opened. AI can never be the source of a
finding - it only annotates findings the deterministic engine already produced.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Literal

DEFAULT_OLLAMA_ENDPOINT = "http://localhost:11434"
DEFAULT_OLLAMA_MODEL = "llama3.2"
DEFAULT_TIMEOUT = 60.0


class ProviderError(RuntimeError):
    """Raised when a provider is reachable in theory but the call failed."""


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    model: str
    endpoint: str
    api_key: str | None = None


class AIProvider(ABC):
    def __init__(self, config: ProviderConfig, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.config = config
        self.timeout = timeout

    @property
    def name(self) -> str:
        return self.config.name

    @abstractmethod
    def generate(self, prompt: str, system: str) -> str:  # pragma: no cover - interface
        ...


class OllamaProvider(AIProvider):
    """Local model server (http://localhost:11434). No data leaves the machine."""

    def generate(self, prompt: str, system: str) -> str:
        import httpx  # imported lazily so offline runs never even load the client stack

        url = f"{self.config.endpoint.rstrip('/')}/api/generate"
        payload = {
            "model": self.config.model,
            "prompt": prompt,
            "system": system,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0, "num_predict": 700},
        }
        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(url, json=payload)
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001 - normalise every transport failure
            raise ProviderError(f"ollama request failed: {type(exc).__name__}: {exc}") from exc
        text = data.get("response") if isinstance(data, dict) else None
        if not isinstance(text, str) or not text.strip():
            raise ProviderError("ollama returned an empty response")
        return text


class ExternalChatProvider(AIProvider):
    """OpenAI-compatible endpoint. Requires explicit consent + an API key."""

    def generate(self, prompt: str, system: str) -> str:
        import httpx

        if not self.config.api_key:
            raise ProviderError("external provider requires CODEGUARD_AI_API_KEY")
        url = f"{self.config.endpoint.rstrip('/')}/chat/completions"
        payload = {
            "model": self.config.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        headers = {"Authorization": f"Bearer {self.config.api_key}", "Content-Type": "application/json"}
        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(url, json=payload, headers=headers)
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(f"external provider request failed: {type(exc).__name__}: {exc}") from exc
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("external provider returned an unexpected payload") from exc


ProviderStatus = Literal["not_requested", "blocked_offline", "unavailable", "ready"]


@dataclass(frozen=True)
class ProviderDecision:
    status: ProviderStatus
    reason: str
    provider: AIProvider | None = None

    @property
    def usable(self) -> bool:
        return self.provider is not None


def resolve_provider(
    *, offline_only: bool, enable_ai: bool, external_ai_consent: bool = False
) -> ProviderDecision:
    """Decide whether AI investigation is allowed, and with which provider."""
    if offline_only:
        return ProviderDecision(
            status="blocked_offline",
            reason="offline_only=True: no AI provider is contacted and no network call is made.",
        )
    if not enable_ai:
        return ProviderDecision(
            status="not_requested", reason="AI investigation is disabled (enable_ai=False)."
        )

    external_endpoint = os.environ.get("CODEGUARD_AI_ENDPOINT", "").strip()
    if external_endpoint:
        if not external_ai_consent:
            return ProviderDecision(
                status="unavailable",
                reason="An external AI endpoint is configured but external_ai_consent is false.",
            )
        config = ProviderConfig(
            name="external-openai-compatible",
            model=os.environ.get("CODEGUARD_AI_MODEL", "gpt-4o-mini"),
            endpoint=external_endpoint,
            api_key=os.environ.get("CODEGUARD_AI_API_KEY"),
        )
        return ProviderDecision(
            status="ready", reason="external provider with explicit consent", provider=ExternalChatProvider(config)
        )

    config = ProviderConfig(
        name="ollama",
        model=os.environ.get("CODEGUARD_OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL),
        endpoint=os.environ.get("CODEGUARD_OLLAMA_ENDPOINT", DEFAULT_OLLAMA_ENDPOINT),
    )
    return ProviderDecision(status="ready", reason="local ollama provider", provider=OllamaProvider(config))


def probe_ollama(endpoint: str | None = None, timeout: float = 1.0) -> bool:
    """Explicit, opt-in reachability check for ``/api/health``."""
    import httpx

    url = f"{(endpoint or os.environ.get('CODEGUARD_OLLAMA_ENDPOINT', DEFAULT_OLLAMA_ENDPOINT)).rstrip('/')}/api/tags"
    try:
        with httpx.Client(timeout=timeout) as client:
            return client.get(url).status_code == 200
    except Exception:  # noqa: BLE001
        return False
