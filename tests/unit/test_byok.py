"""BYOK: vault storage, prompt scoping and provider calls (httpx is stubbed)."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.ai import byok, vault
from backend.schemas.contracts import (
    Confidence,
    Evidence,
    ScannerSource,
    Severity,
    UnifiedFinding,
)

SECRET = "sk_live_9f8a7b6c5d4e3f2a1b0c"


@pytest.fixture(autouse=True)
def isolated_vault(tmp_path: Path, monkeypatch) -> Path:
    """Never touch the developer's real keychain or ~/.codeguard during tests."""
    path = tmp_path / "vault.json"
    monkeypatch.setenv("CODEGUARD_VAULT_PATH", str(path))
    return path


@pytest.fixture()
def finding() -> UnifiedFinding:
    return UnifiedFinding(
        finding_id="f-1",
        title="SQL query built with string interpolation",
        category="sql-injection",
        source=ScannerSource.CUSTOM_AST,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description="demo",
        why_it_matters="demo",
        deterministic_remediation="Use bound parameters.",
        evidence=Evidence(
            file_path="app.py",
            start_line=29,
            end_line=29,
            code_snippet=f'   29 | cursor.execute(f"SELECT * FROM users WHERE k = \'{SECRET}\' {{name}}")',
            rule_id="CG-SQLI",
        ),
    )


# ------------------------------------------------------------------- vault
def test_vault_roundtrip_masks_and_never_stores_plaintext(isolated_vault: Path) -> None:
    last4 = vault.save_api_key("openai", "sk-test-abcdef123456", backend="file")

    assert last4 == "3456"
    assert vault.load_api_key("openai", backend="file") == "sk-test-abcdef123456"
    assert "openai" in vault.configured_providers()

    raw = isolated_vault.read_text(encoding="utf-8")
    assert "sk-test-abcdef123456" not in raw
    assert "version" in raw


def test_vault_masks_short_and_empty_keys() -> None:
    assert vault.mask_key("ab") == "ab"
    assert vault.mask_key(None) is None
    assert vault.mask_key("") is None


def test_vault_delete_removes_the_key(isolated_vault: Path) -> None:
    vault.save_api_key("gemini", "AIza-something-9999", backend="file")
    assert vault.delete_api_key("gemini", backend="file") is True
    assert vault.load_api_key("gemini", backend="file") is None
    assert vault.delete_api_key("gemini", backend="file") is False


def test_vault_rejects_an_empty_key() -> None:
    with pytest.raises(vault.VaultError):
        vault.save_api_key("openai", "   ", backend="file")


def test_vault_detects_a_tampered_file(isolated_vault: Path) -> None:
    vault.save_api_key("openai", "sk-test-1234", backend="file")
    payload = isolated_vault.read_text(encoding="utf-8").replace("gAAAA", "gAAAB")
    isolated_vault.write_text(payload, encoding="utf-8")
    with pytest.raises(vault.VaultError):
        vault.load_api_key("openai", backend="file")


# ------------------------------------------------------------------ prompt
def test_prompt_carries_rule_metadata_and_no_repository_path(finding: UnifiedFinding) -> None:
    prompt = byok.build_prompt(finding)

    assert "CG-SQLI" in prompt
    assert "sql-injection" in prompt
    assert str(finding.evidence.start_line) in prompt
    assert "K:\\" not in prompt and "/Users/" not in prompt
    assert "cursor.execute" in prompt


def test_prompt_redacts_secrets_before_leaving_the_machine(finding: UnifiedFinding) -> None:
    prompt = byok.build_prompt(finding)
    assert SECRET not in prompt


def test_unknown_provider_is_rejected(finding: UnifiedFinding) -> None:
    with pytest.raises(byok.ProviderCallError):
        byok.explain_finding(finding, provider="not-a-provider")


def test_provider_requiring_a_key_fails_clearly(finding: UnifiedFinding) -> None:
    with pytest.raises(byok.ProviderCallError) as excinfo:
        byok.explain_finding(finding, provider="openai", api_key=None)
    assert "API key" in str(excinfo.value)


# ---------------------------------------------------------------- providers
class FakeResponse:
    def __init__(self, payload: dict, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def json(self) -> dict:
        return self._payload


class FakeClient:
    def __init__(self, payload: dict, status_code: int = 200) -> None:
        self.payload = payload
        self.status_code = status_code
        self.calls: list[tuple[str, dict]] = []

    def post(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse(self.payload, self.status_code)

    def close(self) -> None:
        pass


def test_openai_shaped_provider(finding: UnifiedFinding) -> None:
    client = FakeClient({"choices": [{"message": {"content": "Root cause: concatenation."}}]})
    text = byok.explain_finding(finding, provider="openai", api_key="sk-x", client=client)

    assert text == "Root cause: concatenation."
    url, kwargs = client.calls[0]
    assert url.endswith("/chat/completions")
    assert kwargs["headers"]["Authorization"] == "Bearer sk-x"
    assert kwargs["json"]["model"] == byok.default_model("openai")


def test_openrouter_uses_the_same_shape(finding: UnifiedFinding) -> None:
    client = FakeClient({"choices": [{"message": {"content": "ok"}}]})
    byok.explain_finding(finding, provider="openrouter", api_key="or-x", client=client)
    assert "openrouter.ai" in client.calls[0][0]


def test_gemini_shape(finding: UnifiedFinding) -> None:
    client = FakeClient({"candidates": [{"content": {"parts": [{"text": "Gemini answer"}]}}]})
    text = byok.explain_finding(finding, provider="gemini", api_key="AIza-x", client=client)

    assert text == "Gemini answer"
    url, kwargs = client.calls[0]
    assert ":generateContent" in url
    assert kwargs["params"]["key"] == "AIza-x"


def test_anthropic_shape(finding: UnifiedFinding) -> None:
    client = FakeClient({"content": [{"text": "Anthropic answer"}]})
    text = byok.explain_finding(finding, provider="anthropic", api_key="sk-ant", client=client)

    assert text == "Anthropic answer"
    _, kwargs = client.calls[0]
    assert kwargs["headers"]["x-api-key"] == "sk-ant"
    assert kwargs["headers"]["anthropic-version"]


def test_ollama_needs_no_key(finding: UnifiedFinding) -> None:
    client = FakeClient({"response": "Local answer"})
    text = byok.explain_finding(finding, provider="ollama", client=client)
    assert text == "Local answer"


def test_provider_http_error_is_surfaced(finding: UnifiedFinding) -> None:
    client = FakeClient({}, status_code=401)
    with pytest.raises(byok.ProviderCallError) as excinfo:
        byok.explain_finding(finding, provider="openai", api_key="bad", client=client)
    assert "401" in str(excinfo.value)


def test_empty_provider_answer_is_rejected(finding: UnifiedFinding) -> None:
    client = FakeClient({"choices": [{"message": {"content": "   "}}]})
    with pytest.raises(byok.ProviderCallError):
        byok.explain_finding(finding, provider="openai", api_key="sk-x", client=client)


def test_model_cannot_echo_a_secret_back(finding: UnifiedFinding) -> None:
    client = FakeClient({"choices": [{"message": {"content": f"you leaked {SECRET}"}}]})
    text = byok.explain_finding(finding, provider="openai", api_key="sk-x", client=client)
    assert SECRET not in text


def test_provider_catalogue_is_complete() -> None:
    assert set(byok.PROVIDER_SPECS) == {"gemini", "openai", "anthropic", "openrouter", "ollama"}
    assert [name for name, spec in byok.PROVIDER_SPECS.items() if not spec.key_required] == ["ollama"]
