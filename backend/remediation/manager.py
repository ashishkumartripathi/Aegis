"""Approval state machine for patches.

proposed -> approved -> validated -> applied
        -> rejected
        -> validation_failed

Nothing writes to the repository without an explicit ``approved=True`` call, a
successful sandbox validation, and a path that is proven to be inside the scan
target. Every transition is logged.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

from backend.ingestion.discovery import PathValidationError, ensure_within_root, validate_target_path
from backend.ingestion.parser import read_source
from backend.remediation.patch_generator import PatchGenerationError, generate_patch, no_patch_reason
from backend.sandbox.validator import validate_patch
from backend.schemas.contracts import PatchApprovalResult, PatchProposal, UnifiedFinding
from backend.storage.database import Database


class ApprovalError(RuntimeError):
    """Raised when a patch transition is not allowed."""


@dataclass
class ProposalOutcome:
    patch: PatchProposal | None
    reason: str


class PatchManager:
    def __init__(self, db: Database) -> None:
        self.db = db

    # -- proposal ----------------------------------------------------------
    def propose(self, finding: UnifiedFinding, target_path: str) -> ProposalOutcome:
        try:
            root = validate_target_path(target_path)
            source_file = ensure_within_root(root, finding.evidence.file_path)
        except (PathValidationError, ValueError) as exc:
            return ProposalOutcome(None, f"refused: {exc}")

        if not source_file.is_file():
            return ProposalOutcome(None, "refused: the finding's file no longer exists")

        try:
            source = read_source(source_file)
        except (OSError, ValueError) as exc:
            return ProposalOutcome(None, f"refused: cannot read source ({exc})")

        try:
            generated = generate_patch(
                rel_path=finding.evidence.file_path,
                source=source,
                rule_id=finding.evidence.rule_id,
                category=finding.category,
                start_line=finding.evidence.start_line,
            )
        except PatchGenerationError as exc:
            return ProposalOutcome(None, f"patch generation failed safely: {exc}")

        if generated is None:
            return ProposalOutcome(None, no_patch_reason(finding.evidence.rule_id, finding.category))

        patch = PatchProposal(
            patch_id=str(uuid.uuid4()),
            finding_id=finding.finding_id,
            file_path=finding.evidence.file_path,
            unified_diff=generated.unified_diff,
            generator="libcst-rule",
            status="proposed",
            validation_summary=(
                f"{generated.description}. Sandbox validation runs only after you approve."
                + (" Review required: this rewrite can change runtime behaviour." if generated.requires_review else "")
            ),
        )
        stored = self.db.get_finding(finding.finding_id)
        scan_id = stored["scan_id"] if stored else "unknown"
        self.db.save_patch(patch, scan_id)
        pre_image = hashlib.sha256(source.encode("utf-8")).hexdigest()
        self.db.log_validation(patch.patch_id, "pre_image", True, f"sha256:{pre_image}")
        self.db.log_validation(patch.patch_id, "proposed", True, generated.description)
        self.db.update_finding(finding.model_copy(update={"patch_proposal": patch}), scan_id=scan_id)

        return ProposalOutcome(patch, "proposed")

    # -- approval ----------------------------------------------------------
    def approve(self, patch_id: str, *, approved: bool) -> PatchApprovalResult:
        if approved is not True:
            raise ApprovalError("explicit approval is required: send {\"approved\": true}")

        row = self.db.get_patch(patch_id)
        if row is None:
            raise ApprovalError(f"patch {patch_id} not found")
        if row["status"] == "rejected":
            raise ApprovalError("patch was rejected; propose a new one")
        if row["status"] == "applied":
            logs = self.db.get_validation_logs(patch_id)
            return PatchApprovalResult(
                patch_id=patch_id,
                status="applied",
                applied=True,
                validation_summary=row["validation_summary"] or "already applied",
                steps=logs,
            )

        stored = self.db.get_finding(row["finding_id"])
        if stored is None:
            raise ApprovalError("the finding for this patch no longer exists")
        finding: UnifiedFinding = stored["finding"]
        scan_target = stored["target_path"]

        # transition: proposed -> approved
        self.db.update_patch(patch_id, "approved", finding_id=finding.finding_id)

        try:
            root = validate_target_path(scan_target)
        except PathValidationError as exc:
            return self._fail(patch_id, finding, f"scan target is gone: {exc}", [])

        # Stale-file guard: if the file changed since the proposal, the diff may still
        # apply by luck and silently revert someone else's edit. Refuse instead.
        pre_image = next(
            (
                log["detail"].removeprefix("sha256:")
                for log in reversed(self.db.get_validation_logs(patch_id))
                if log["stage"] == "pre_image"
            ),
            None,
        )
        if pre_image:
            try:
                current_source = read_source(ensure_within_root(root, row["file_path"]))
            except (OSError, ValueError) as exc:
                return self._fail(patch_id, finding, f"cannot re-read target: {exc}", [])
            if hashlib.sha256(current_source.encode("utf-8")).hexdigest() != pre_image:
                return self._fail(
                    patch_id,
                    finding,
                    "the file changed after this patch was proposed; regenerate the proposal before applying",
                    [],
                )

        validation = validate_patch(
            root=root,
            rel_path=row["file_path"],
            unified_diff=row["unified_diff"],
            rule_id=finding.evidence.rule_id,
            category=finding.category,
        )
        for step in validation.steps:
            self.db.log_validation(patch_id, step.stage, step.ok, step.detail)

        if not validation.ok:
            return self._fail(patch_id, finding, validation.summary, validation.steps)

        # transition: validated -> applied
        self.db.update_patch(patch_id, "validated", validation.summary, finding.finding_id)
        try:
            self._write_atomic(root, row["file_path"], row["unified_diff"])
        except (OSError, ValueError, RuntimeError) as exc:
            return self._fail(patch_id, finding, f"write failed: {exc}", validation.steps)

        self.db.update_patch(patch_id, "applied", validation.summary, finding.finding_id)
        self.db.log_validation(patch_id, "applied", True, f"written to {row['file_path']}")

        return PatchApprovalResult(
            patch_id=patch_id,
            status="applied",
            applied=True,
            validation_summary=validation.summary,
            steps=[*[s.as_dict() for s in validation.steps], {"stage": "applied", "ok": True, "detail": row["file_path"]}],
        )

    def _fail(self, patch_id: str, finding: UnifiedFinding, summary: str, steps) -> PatchApprovalResult:
        self.db.update_patch(patch_id, "validation_failed", summary, finding.finding_id)
        return PatchApprovalResult(
            patch_id=patch_id,
            status="validation_failed",
            applied=False,
            validation_summary=summary,
            steps=[s.as_dict() if hasattr(s, "as_dict") else dict(s) for s in steps],
        )

    def reject(self, patch_id: str) -> PatchProposal:
        row = self.db.get_patch(patch_id)
        if row is None:
            raise ApprovalError(f"patch {patch_id} not found")
        if row["status"] == "applied":
            raise ApprovalError("patch is already applied and cannot be rejected")
        self.db.update_patch(patch_id, "rejected", "rejected by the user", row["finding_id"])
        self.db.log_validation(patch_id, "rejected", True, "user rejected the proposal")
        return PatchProposal(
            patch_id=patch_id,
            finding_id=row["finding_id"],
            file_path=row["file_path"],
            unified_diff=row["unified_diff"],
            generator=row["generator"],
            status="rejected",
            validation_summary="rejected by the user",
        )

    # -- filesystem --------------------------------------------------------
    def _write_atomic(self, root: Path, rel_path: str, unified_diff: str) -> None:
        target = ensure_within_root(root, rel_path)
        if target.is_symlink():
            raise ValueError("refusing to write through a symlink")
        if not target.is_file():
            raise ValueError("target file no longer exists")

        current = read_source(target)
        from backend.remediation.patch_generator import apply_unified_diff  # local import keeps module graph flat

        patched = apply_unified_diff(current, unified_diff)

        backup = target.with_name(target.name + ".codeguard.bak")
        shutil.copy2(target, backup)

        directory = target.parent
        handle, temp_name = tempfile.mkstemp(prefix=".codeguard-", suffix=".tmp", dir=str(directory))
        try:
            with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
                stream.write(patched)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, target)
        except Exception:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
            raise
