"""Patches must never modify the repository without approval and validation."""

from __future__ import annotations

import pytest

from backend.pipeline import run_scan
from backend.remediation.manager import ApprovalError, PatchManager
from backend.schemas.contracts import ScanRequest


def target_finding(report, rule_id: str):
    return next(f for f in report.findings if f.evidence.rule_id == rule_id)


def test_unapproved_patch_does_not_touch_the_file(project_copy, db) -> None:
    report = run_scan(ScanRequest(target_path=str(project_copy)), db).report
    finding = target_finding(report, "CG-YAML")
    before = (project_copy / "utils.py").read_text(encoding="utf-8")

    proposal = PatchManager(db).propose(finding, str(project_copy))
    assert proposal.patch is not None
    assert proposal.patch.status == "proposed"
    assert "yaml.load(raw)" in before
    assert (project_copy / "utils.py").read_text(encoding="utf-8") == before


def test_approve_requires_an_explicit_flag(project_copy, db) -> None:
    report = run_scan(ScanRequest(target_path=str(project_copy)), db).report
    proposal = PatchManager(db).propose(target_finding(report, "CG-YAML"), str(project_copy))
    assert proposal.patch is not None

    with pytest.raises(ApprovalError):
        PatchManager(db).approve(proposal.patch.patch_id, approved=False)

    assert "yaml.load(raw)" in (project_copy / "utils.py").read_text(encoding="utf-8")


def test_rejected_patch_cannot_be_applied(project_copy, db) -> None:
    report = run_scan(ScanRequest(target_path=str(project_copy)), db).report
    manager = PatchManager(db)
    proposal = manager.propose(target_finding(report, "CG-YAML"), str(project_copy))
    assert proposal.patch is not None

    assert manager.reject(proposal.patch.patch_id).status == "rejected"
    with pytest.raises(ApprovalError):
        manager.approve(proposal.patch.patch_id, approved=True)
    assert "yaml.load(raw)" in (project_copy / "utils.py").read_text(encoding="utf-8")


def test_stale_file_aborts_the_apply(project_copy, db) -> None:
    report = run_scan(ScanRequest(target_path=str(project_copy)), db).report
    manager = PatchManager(db)
    proposal = manager.propose(target_finding(report, "CG-YAML"), str(project_copy))
    assert proposal.patch is not None

    modified = (project_copy / "utils.py").read_text(encoding="utf-8") + "\n# someone else edited this\n"
    (project_copy / "utils.py").write_text(modified, encoding="utf-8")

    result = manager.approve(proposal.patch.patch_id, approved=True)
    assert result.applied is False
    assert result.status == "validation_failed"
    assert "changed after this patch was proposed" in result.validation_summary
    assert (project_copy / "utils.py").read_text(encoding="utf-8") == modified


def test_unsupported_rule_yields_no_proposal(project_copy, db) -> None:
    report = run_scan(ScanRequest(target_path=str(project_copy)), db).report
    manager = PatchManager(db)
    outcome = manager.propose(target_finding(report, "CG-EXEC"), str(project_copy))
    assert outcome.patch is None
    assert "no semantics-preserving" in outcome.reason.lower() or "no deterministic rewrite" in outcome.reason.lower()


def test_approved_patch_is_validated_then_applied(project_copy, db) -> None:
    report = run_scan(ScanRequest(target_path=str(project_copy)), db).report
    manager = PatchManager(db)
    proposal = manager.propose(target_finding(report, "CG-YAML"), str(project_copy))
    assert proposal.patch is not None

    result = manager.approve(proposal.patch.patch_id, approved=True)
    assert result.applied is True
    assert result.status == "applied"
    assert "syntax=ok" in result.validation_summary
    assert "rescan=verified" in result.validation_summary

    patched = (project_copy / "utils.py").read_text(encoding="utf-8")
    assert "yaml.safe_load(raw)" in patched
    assert "yaml.load(raw)" not in patched

    rescan = run_scan(ScanRequest(target_path=str(project_copy))).report
    assert not any(f.evidence.rule_id == "CG-YAML" for f in rescan.findings)
