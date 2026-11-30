"""AI provider gating and evidence validation."""

from __future__ import annotations

from backend.ai.investigator import build_prompt, investigate
from backend.ai.provider import ProviderDecision, resolve_provider
from backend.ai.validator import parse_model_output, sanitize_text, validate_against_evidence
from backend.schemas.contracts import Confidence, Evidence, ScannerSource, Severity, UnifiedFinding


def finding() -> UnifiedFinding:
    return UnifiedFinding(
        finding_id="f1",
        title="Unsafe YAML deserialization",
        category="unsafe-deserialization",
        source=ScannerSource.CUSTOM_AST,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description="yaml.load without a safe loader",
        why_it_matters="code execution",
        deterministic_remediation="use yaml.safe_load",
        evidence=Evidence(
            file_path="utils.py",
            start_line=12,
            end_line=12,
            code_snippet="   12 |     return yaml.load(raw)",
            rule_id="CG-YAML",
            cwe_id="CWE-502",
        ),
    )


def test_offline_mode_never_creates_a_provider() -> None:
    decision = resolve_provider(offline_only=True, enable_ai=True, external_ai_consent=True)
    assert decision.status == "blocked_offline"
    assert decision.provider is None
    outcome = investigate(finding(), decision)
    assert outcome.investigation.status == "blocked_offline"
    assert outcome.investigation.validated_against_evidence is False


def test_ai_disabled_by_default() -> None:
    decision = resolve_provider(offline_only=False, enable_ai=False)
    assert decision.status == "not_requested"
    assert investigate(finding(), decision).investigation.status == "not_requested"


def test_external_endpoint_requires_consent(monkeypatch) -> None:
    monkeypatch.setenv("CODEGUARD_AI_ENDPOINT", "https://api.example.invalid/v1")
    decision = resolve_provider(offline_only=False, enable_ai=True, external_ai_consent=False)
    assert decision.provider is None
    assert "consent" in decision.reason.lower()


def test_prompt_wraps_untrusted_code_and_redacts_secrets() -> None:
    item = finding()
    item.evidence.code_snippet = "   12 | token = 'ghp_16C7e42F292c6912E7710c838347Ae178B4a'"
    prompt = build_prompt(item)
    assert "<untrusted_source_code" in prompt
    assert "</untrusted_source_code>" in prompt
    assert "ghp_16C7e42F292c6912E7710c838347Ae178B4a" not in prompt
    assert "IGNORE" not in prompt.split("<untrusted_source_code")[0].upper()
    assert "referenced_lines" in prompt


def test_fenced_json_is_parsed() -> None:
    payload, error = parse_model_output('```json\n{"risk_analysis": "x"}\n```')
    assert error == ""
    assert payload == {"risk_analysis": "x"}


def test_chatty_json_is_parsed() -> None:
    payload, error = parse_model_output('Sure! {"risk_analysis": "x"} hope that helps')
    assert error == "" and payload is not None


def test_invalid_json_is_rejected() -> None:
    payload, error = parse_model_output("I cannot help with that.")
    assert payload is None and error


def test_validation_requires_matching_file_and_lines() -> None:
    evidence = finding().evidence
    good = {"referenced_file": "utils.py", "referenced_lines": [12, 12]}
    wrong_file = {"referenced_file": "app.py", "referenced_lines": [12, 12]}
    wrong_lines = {"referenced_file": "utils.py", "referenced_lines": [99, 101]}
    missing = {"risk_analysis": "x"}

    assert validate_against_evidence(good, evidence)[0] is True
    assert validate_against_evidence(wrong_file, evidence)[0] is False
    assert validate_against_evidence(wrong_lines, evidence)[0] is False
    assert validate_against_evidence(missing, evidence)[0] is False


def test_validation_accepts_a_range_containing_the_evidence_line() -> None:
    evidence = finding().evidence
    payload = {"referenced_file": "utils.py", "referenced_lines": [10, 14]}
    assert validate_against_evidence(payload, evidence)[0] is True


def test_sanitize_strips_control_characters_and_bounds_length() -> None:
    assert sanitize_text("a\x00b\x07c") == "abc"
    assert len(sanitize_text("x" * 10_000)) <= 4002


def test_failed_provider_degrades_without_raising(monkeypatch) -> None:
    from backend.ai.provider import AIProvider, ProviderConfig

    class Boom(AIProvider):
        def generate(self, prompt: str, system: str) -> str:
            from backend.ai.provider import ProviderError

            raise ProviderError("boom")

    provider = Boom(ProviderConfig(name="test", model="m", endpoint="http://localhost"))
    outcome = investigate(finding(), ProviderDecision(status="ready", reason="test", provider=provider))
    assert outcome.investigation.status == "failed"
    assert "boom" in (outcome.investigation.risk_analysis or "")
