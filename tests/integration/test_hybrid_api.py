"""HTTP surface for GitHub auditing, checkpoints and BYOK settings."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.github import auditor
from backend.github.cloner import clone_repository

GOOD_URL = "https://github.com/acme/checkout-service"


def _fake_git(args, **kwargs):
    destination = Path(args[-1])
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "app.py").write_text(
        "import os\n\n\ndef run(cmd):\n    return os.system(cmd)\n", encoding="utf-8"
    )
    (destination / "requirements.txt").write_text("requests==2.0.0\n", encoding="utf-8")
    return subprocess.CompletedProcess(args, 0, "", "")


def _online(monkeypatch) -> None:
    """Point both guards at an 'offline mode disabled' settings object."""
    stub = SimpleNamespace(offline_only=False)
    monkeypatch.setattr(auditor, "get_settings", lambda: stub)
    monkeypatch.setattr("backend.api.routes.get_settings", lambda: stub)


def _patch_clone(monkeypatch) -> None:
    def patched(repo_url, branch="main", token=None, **kwargs):
        return clone_repository(repo_url, branch, token, run=_fake_git, **kwargs)

    monkeypatch.setattr(auditor, "clone_repository", patched)


# --------------------------------------------------------------- GitHub scan
def test_github_scan_is_blocked_in_offline_mode(api_client) -> None:
    response = api_client.post("/api/scans/github", json={"repo_url": GOOD_URL})
    assert response.status_code == 403
    assert "offline" in response.json()["detail"].lower()


def test_github_scan_rejects_an_unsafe_url(api_client, monkeypatch) -> None:
    _online(monkeypatch)
    response = api_client.post("/api/scans/github", json={"repo_url": "file:///etc/passwd"})
    assert response.status_code == 400
    assert "https" in response.json()["detail"]


def test_github_scan_runs_end_to_end(api_client, monkeypatch) -> None:
    _online(monkeypatch)
    _patch_clone(monkeypatch)

    response = api_client.post(
        "/api/scans/github", json={"repo_url": GOOD_URL, "branch": "main", "generate_agents_md": True}
    )
    assert response.status_code == 200, response.text
    payload = response.json()

    assert payload["repo_url"] == GOOD_URL
    assert payload["owner"] == "acme"
    assert payload["branch"] == "main"
    assert payload["report"]["source_type"] == "github"
    assert payload["report"]["findings"], "the cloned fixture must produce findings"
    assert payload["agents_md"].startswith("# AGENTS.md")

    history = api_client.get("/api/scans").json()
    assert any(row["scan_id"] == payload["report"]["scan_id"] for row in history)


def test_github_scan_clone_failure_maps_to_502(api_client, monkeypatch) -> None:
    _online(monkeypatch)

    def failing(repo_url, branch="main", token=None, **kwargs):
        raise auditor.CloneError("git clone failed: repository not found")

    monkeypatch.setattr(auditor, "clone_repository", failing)
    response = api_client.post("/api/scans/github", json={"repo_url": GOOD_URL})
    assert response.status_code == 502


# ---------------------------------------------------------------- checkpoints
def test_checkpoint_lifecycle_over_http(api_client, project_copy: Path) -> None:
    created = api_client.post(
        "/api/checkpoints", json={"workspace_path": str(project_copy), "label": "before refactor"}
    )
    assert created.status_code == 200, created.text
    checkpoint = created.json()
    assert checkpoint["checkpoint_id"].startswith("cp_")
    assert checkpoint["file_count"] >= 4

    listed = api_client.get("/api/checkpoints", params={"workspace_path": str(project_copy)})
    assert listed.status_code == 200
    assert any(row["checkpoint_id"] == checkpoint["checkpoint_id"] for row in listed.json())

    before = (project_copy / "app.py").read_text(encoding="utf-8")
    (project_copy / "app.py").write_text("# agent broke this\n", encoding="utf-8")

    restored = api_client.post(f"/api/checkpoints/{checkpoint['checkpoint_id']}/restore", json={})
    assert restored.status_code == 200, restored.text
    assert restored.json()["restored_files"] >= 4
    assert (project_copy / "app.py").read_text(encoding="utf-8") == before


def test_checkpoint_restore_unknown_id_returns_404(api_client) -> None:
    response = api_client.post("/api/checkpoints/cp_missing/restore", json={})
    assert response.status_code == 404


def test_checkpoint_rejects_an_unknown_workspace(api_client, tmp_path: Path) -> None:
    response = api_client.post(
        "/api/checkpoints", json={"workspace_path": str(tmp_path / "does-not-exist"), "label": "x"}
    )
    assert response.status_code == 400


# -------------------------------------------------------------- BYOK settings
@pytest.fixture()
def fake_vault(monkeypatch):
    """Keep the real OS keychain out of the test run."""
    store: dict[str, str] = {}

    def save(provider: str, key: str, **_kwargs) -> str:
        store[provider] = key
        return key[-4:]

    def load(provider: str, **_kwargs):
        return store.get(provider)

    monkeypatch.setattr("backend.ai.vault.save_api_key", save)
    monkeypatch.setattr("backend.ai.vault.load_api_key", load)
    return store


def test_ai_settings_start_unconfigured(api_client) -> None:
    response = api_client.get("/api/settings/ai")
    assert response.status_code == 200
    payload = response.json()
    assert payload["configured"] is False
    assert "api_key" not in payload
    assert "openai" in payload["available_providers"]


def test_ai_settings_store_and_mask_the_key(api_client, fake_vault) -> None:
    response = api_client.post(
        "/api/settings/ai",
        json={"provider": "openai", "model": "gpt-4o-mini", "api_key": "sk-secret-value-6789"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()

    assert payload["configured"] is True
    assert payload["provider"] == "openai"
    assert payload["model"] == "gpt-4o-mini"
    assert payload["last4"] == "6789"
    assert "sk-secret-value-6789" not in response.text

    again = api_client.get("/api/settings/ai").json()
    assert again["last4"] == "6789"
    assert "sk-secret" not in str(again)


def test_ai_settings_rejects_an_unknown_provider(api_client) -> None:
    response = api_client.post("/api/settings/ai", json={"provider": "acme-llm", "api_key": "x"})
    assert response.status_code == 400


def test_ai_settings_require_a_key_on_first_configuration(api_client, fake_vault) -> None:
    response = api_client.post("/api/settings/ai", json={"provider": "openai"})
    assert response.status_code == 400
    assert "requires an api_key" in response.json()["detail"]


def test_ollama_needs_no_key(api_client, fake_vault) -> None:
    response = api_client.post("/api/settings/ai", json={"provider": "ollama"})
    assert response.status_code == 200
    assert response.json()["configured"] is True


# -------------------------------------------------------------------- explain
def test_explain_is_blocked_offline(api_client, project_copy: Path) -> None:
    report = api_client.post("/api/scans", json={"target_path": str(project_copy)}).json()
    finding_id = report["findings"][0]["finding_id"]

    response = api_client.post(f"/api/findings/{finding_id}/explain")
    assert response.status_code == 403
    assert "offline" in response.json()["detail"].lower()


def test_explain_returns_the_provider_answer(api_client, project_copy: Path, monkeypatch, fake_vault) -> None:
    _online(monkeypatch)
    api_client.post("/api/settings/ai", json={"provider": "openai", "api_key": "sk-test-0001"})

    report = api_client.post("/api/scans", json={"target_path": str(project_copy)}).json()
    finding_id = report["findings"][0]["finding_id"]

    captured: dict[str, object] = {}

    def fake_explain(finding, *, provider, model=None, api_key=None, **_kwargs):
        captured.update(provider=provider, model=model, has_key=bool(api_key), finding=finding.finding_id)
        return "Root cause: untrusted input reaches the query."

    monkeypatch.setattr("backend.ai.byok.explain_finding", fake_explain)

    response = api_client.post(f"/api/findings/{finding_id}/explain")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["provider"] == "openai"
    assert payload["explanation"].startswith("Root cause")
    assert captured["finding"] == finding_id
    assert captured["has_key"] is True


def test_explain_requires_a_configured_provider(api_client, project_copy: Path, monkeypatch, fake_vault) -> None:
    _online(monkeypatch)
    report = api_client.post("/api/scans", json={"target_path": str(project_copy)}).json()
    finding_id = report["findings"][0]["finding_id"]

    response = api_client.post(f"/api/findings/{finding_id}/explain")
    assert response.status_code == 400
    assert "No AI provider" in response.json()["detail"]


def test_explain_unknown_finding_returns_404(api_client, monkeypatch, fake_vault) -> None:
    _online(monkeypatch)
    api_client.post("/api/settings/ai", json={"provider": "openai", "api_key": "sk-test-0001"})
    response = api_client.post("/api/findings/does-not-exist/explain")
    assert response.status_code == 404
