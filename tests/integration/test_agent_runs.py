"""End-to-end autonomous agent lifecycle through the HTTP API."""

from __future__ import annotations

from pathlib import Path

GOAL = (
    "Investigate my entire repository. Find critical vulnerabilities, determine their exploitability, "
    "prioritize risks, propose fixes, and verify those fixes after my approval."
)

OBSERVABILITY_FIELDS = (
    "current_action",
    "tool_rationale",
    "evidence_discovered",
    "next_planned_action",
    "requires_permission",
)


def launch(client, target: Path, **overrides):
    payload = {
        "target_path": str(target),
        "goal": GOAL,
        "offline_only": True,
        "enable_ai": False,
        "external_ai_consent": False,
        "max_steps": 12,
    }
    payload.update(overrides)
    return client.post("/api/agent/runs", json=payload)


def snapshot(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*.py"))
    }


def test_run_reaches_approval_gate_without_writing(api_client, project_copy: Path) -> None:
    before = snapshot(project_copy)
    response = launch(api_client, project_copy)
    assert response.status_code == 200, response.text
    state = response.json()

    assert state["status"] == "awaiting_approval"
    assert state["plan"], "the agent must produce a plan"
    assert state["steps"], "the agent must record every step"

    phases = [step["phase"] for step in state["steps"]]
    assert phases[0] == "understand"
    assert "plan" in phases and "investigate" in phases and "reason" in phases
    assert phases[-1] == "await_approval"

    for step in state["steps"]:
        for field in OBSERVABILITY_FIELDS:
            assert field in step, f"step {step['step_number']} missing {field}"
        assert step["current_action"]
        assert step["next_planned_action"]
        assert step["status"] in {"running", "completed", "awaiting_approval", "blocked", "failed"}

    gate = [s for s in state["steps"] if s["requires_permission"]]
    assert gate, "the loop must request permission before any write"
    assert gate[0]["permission_reason"]

    # Nothing on disk may change before approval.
    assert snapshot(project_copy) == before


def test_exploitability_distinguishes_reachable_and_safe_sinks(api_client, project_copy: Path) -> None:
    state = launch(api_client, project_copy).json()
    by_ref = {
        assessment["evidence_refs"][0].split(":")[0]: assessment
        for assessment in state["assessments"]
        if assessment["evidence_refs"]
    }

    webhook = next(
        a for a in state["assessments"] if a["evidence_refs"][0].startswith("webhook_runner.py")
    )
    assert webhook["verdict"] == "exploitable"
    assert webhook["priority_score"] >= 80
    assert webhook["call_chain"], "the caller chain must be quoted as evidence"
    assert any("request_data" in source or "parameter" in source for source in webhook["taint_sources"])
    assert "webhook_runner.py" in by_ref


def test_approval_applies_verified_patches_and_raises_health(api_client, project_copy: Path) -> None:
    state = launch(api_client, project_copy).json()
    patches = state["proposed_patches"]
    assert patches, "exploitable findings should yield deterministic patch proposals"

    original = snapshot(project_copy)
    patch_ids = [patch["patch_id"] for patch in patches]

    response = api_client.post(
        f"/api/agent/runs/{state['run_id']}/approve", json={"patch_ids": patch_ids}
    )
    assert response.status_code == 200, response.text
    after = response.json()

    assert after["status"] == "completed"
    assert after["verified_patch_ids"], "at least one patch must survive sandbox verification"
    assert after["current_health_score"] > after["initial_health_score"], (
        after["initial_health_score"],
        after["current_health_score"],
    )

    applied = [p for p in after["proposed_patches"] if p["status"] == "applied"]
    assert applied, "an applied patch must be recorded"
    assert snapshot(project_copy) != original, "the verified fix must reach disk"

    verify_steps = [s for s in after["steps"] if s["phase"] == "verify"]
    assert verify_steps
    assert any("re-scan" in s["current_action"].lower() or "scan" in s["tool_rationale"].lower() for s in verify_steps)

    # The audit trail is durable.
    reloaded = api_client.get(f"/api/agent/runs/{state['run_id']}").json()
    assert reloaded["run_id"] == state["run_id"]
    assert len(reloaded["steps"]) == len(after["steps"])
    assert reloaded["verified_patch_ids"] == after["verified_patch_ids"]


def test_rejection_keeps_repository_untouched(api_client, project_copy: Path) -> None:
    state = launch(api_client, project_copy).json()
    patch_ids = [patch["patch_id"] for patch in state["proposed_patches"]]
    before = snapshot(project_copy)

    response = api_client.post(
        f"/api/agent/runs/{state['run_id']}/reject",
        json={"patch_ids": patch_ids, "reason": "risk accepted for this demo"},
    )
    assert response.status_code == 200, response.text
    after = response.json()

    assert after["status"] == "completed"
    assert after["rejected_patch_ids"] == patch_ids
    assert after["verified_patch_ids"] == []
    assert after["unresolved_finding_ids"], "rejected findings must stay visible as accepted risk"
    assert snapshot(project_copy) == before


def test_step_budget_halts_the_loop(api_client, project_copy: Path) -> None:
    state = launch(api_client, project_copy, max_steps=3).json()
    assert state["status"] == "failed"
    assert len(state["steps"]) == 3
    assert state["steps"][-1]["status"] == "blocked"
    assert "halted" in state["steps"][-1]["next_planned_action"].lower()


def test_agent_endpoints_reject_bad_input(api_client, project_copy: Path) -> None:
    traversal = launch(api_client, project_copy, target_path="../../etc")
    assert traversal.status_code == 400

    assert api_client.get("/api/agent/runs/does-not-exist").status_code == 404
    assert (
        api_client.post("/api/agent/runs/does-not-exist/approve", json={"patch_ids": ["x"]}).status_code
        == 404
    )

    state = launch(api_client, project_copy).json()
    unknown_patch = api_client.post(
        f"/api/agent/runs/{state['run_id']}/approve", json={"patch_ids": ["not-a-real-patch"]}
    )
    assert unknown_patch.status_code == 404


def test_run_history_lists_health_and_counts(api_client, project_copy: Path) -> None:
    state = launch(api_client, project_copy).json()
    runs = api_client.get("/api/agent/runs").json()
    row = next(item for item in runs if item["run_id"] == state["run_id"])

    assert row["status"] == "awaiting_approval"
    assert row["initial_health_score"] == state["initial_health_score"]
    assert row["step_count"] == len(state["steps"])
    assert row["pending_approvals"] == len(state["proposed_patches"])
    assert "goal" in row and row["goal"]
