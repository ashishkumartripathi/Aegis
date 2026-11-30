"""Policy engine: path jail, step budget, AI gating and the write gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.agent.policy import PolicyEngine, PolicyViolation
from backend.agent.tool_registry import ToolRegistry
from backend.storage.database import Database


@pytest.fixture
def policy(tmp_path: Path) -> PolicyEngine:
    root = tmp_path / "repo"
    (root / "pkg").mkdir(parents=True)
    (root / "app.py").write_text("print('hi')\n", encoding="utf-8")
    return PolicyEngine(root, max_steps=12, offline_only=True)


def test_relative_paths_resolve_inside(policy: PolicyEngine) -> None:
    assert policy.resolve_inside("app.py") == policy.root / "app.py"
    assert policy.relative("pkg/../app.py") == "app.py"


@pytest.mark.parametrize("candidate", ["../outside.py", "../../etc/passwd", "pkg/../../escape.py"])
def test_traversal_is_rejected(policy: PolicyEngine, candidate: str) -> None:
    with pytest.raises(PolicyViolation):
        policy.resolve_inside(candidate)


def test_absolute_path_outside_root_is_rejected(policy: PolicyEngine, tmp_path: Path) -> None:
    outside = tmp_path / "secret.py"
    outside.write_text("x\n", encoding="utf-8")
    with pytest.raises(PolicyViolation):
        policy.resolve_inside(outside)


def test_null_byte_is_rejected(policy: PolicyEngine) -> None:
    with pytest.raises(PolicyViolation):
        policy.resolve_inside("app.py\x00.txt")


def test_step_budget_is_enforced(policy: PolicyEngine) -> None:
    policy.check_step(12)
    with pytest.raises(PolicyViolation, match="budget"):
        policy.check_step(13)
    with pytest.raises(PolicyViolation):
        policy.check_step(0)


def test_unknown_tool_is_rejected(policy: PolicyEngine, tmp_path: Path) -> None:
    registry = ToolRegistry(policy, Database(tmp_path / "p.db"))
    with pytest.raises(PolicyViolation):
        registry.invoke("run_shell", command="rm -rf /")


def test_offline_mode_blocks_ai(policy: PolicyEngine) -> None:
    assert policy.check_ai().allowed is False
    assert "offline" in policy.check_ai().reason


def test_ai_requires_consent_when_online(tmp_path: Path) -> None:
    online = PolicyEngine(tmp_path, offline_only=False, external_ai_consent=False)
    assert online.check_ai().allowed is False
    consented = PolicyEngine(tmp_path, offline_only=False, external_ai_consent=True)
    assert consented.check_ai().allowed is True


def test_write_requires_approval(policy: PolicyEngine) -> None:
    decision = policy.authorize_write(patch_id="p-1", approved=False)
    assert decision.allowed is False
    assert decision.requires_permission is True
    assert policy.authorize_write(patch_id="p-1", approved=True).allowed is True


def test_verify_tool_refuses_to_write_before_approval(policy: PolicyEngine, tmp_path: Path) -> None:
    target = policy.root / "app.py"
    before = target.read_text(encoding="utf-8")
    registry = ToolRegistry(policy, Database(tmp_path / "p.db"))

    result = registry.invoke("verify_and_apply_patch", patch_id="does-not-exist", approved=False)

    assert result.ok is False
    assert result.data["requires_permission"] is True
    assert target.read_text(encoding="utf-8") == before


def test_read_window_is_path_jailed(policy: PolicyEngine, tmp_path: Path) -> None:
    registry = ToolRegistry(policy, Database(tmp_path / "p.db"))
    with pytest.raises(PolicyViolation):
        registry.invoke("read_code_window", file_path="../secret.py", start_line=1)
