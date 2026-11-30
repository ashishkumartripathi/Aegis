"""The 7-stage autonomous loop.

understand -> plan -> investigate -> reason -> remediate -> await_approval -> verify

The loop is deterministic and synchronous; the only thing it cannot do by itself is
write to the repository, which is why it stops at ``awaiting_approval`` with an
explicit permission request.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from backend.agent import ast_tools
from backend.agent.evaluator import assess_findings, compute_health_score
from backend.agent.memory import AgentMemory
from backend.agent.planner import build_plan
from backend.agent.policy import PolicyEngine
from backend.agent.tool_registry import ToolRegistry
from backend.ingestion.discovery import validate_target_path
from backend.remediation.manager import ApprovalError
from backend.schemas.contracts import (
    AgentGoalRequest,
    AgentRunState,
    AgentStepTrace,
    InvestigationTask,
    PatchProposal,
    ScanReport,
    Severity,
)
from backend.storage.database import Database

PATCH_VERDICTS = {"exploitable", "likely_exploitable"}
MAX_PATCH_PROPOSALS = 3


class StepBudgetExceeded(RuntimeError):
    """The run tried to exceed ``max_steps``; the loop halts."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AgentOrchestrator:
    def __init__(self, db: Database, request: AgentGoalRequest) -> None:
        self.db = db
        self.request = request
        self.memory = AgentMemory(db)
        self.root = validate_target_path(request.target_path)
        self._bind(self.root, request.offline_only, request.external_ai_consent, request.max_steps)
        self.state: AgentRunState | None = None
        self._step_number = 0

    def _bind(self, root, offline_only: bool, consent: bool, max_steps: int) -> None:
        self.policy = PolicyEngine(
            root,
            max_steps=max_steps,
            offline_only=offline_only,
            external_ai_consent=consent,
        )
        self.registry = ToolRegistry(self.policy, self.db)

    # -- plumbing ------------------------------------------------------------
    def _add_step(
        self,
        *,
        phase: str,
        action: str,
        rationale: str,
        next_action: str,
        evidence: list[str] | None = None,
        tool: str | None = None,
        requires_permission: bool = False,
        permission_reason: str | None = None,
        status: str = "completed",
        enforce_budget: bool = True,
    ) -> AgentStepTrace:
        assert self.state is not None
        number = self._step_number + 1
        if enforce_budget:
            try:
                self.policy.check_step(number)
            except Exception as exc:  # PolicyViolation
                raise StepBudgetExceeded(str(exc)) from exc
        self._step_number = number
        step = AgentStepTrace(
            step_id=str(uuid.uuid4()),
            run_id=self.state.run_id,
            step_number=number,
            phase=phase,  # type: ignore[arg-type]
            current_action=action,
            tool_selected=tool,
            tool_rationale=rationale,
            evidence_discovered=evidence or [],
            next_planned_action=next_action,
            requires_permission=requires_permission,
            permission_reason=permission_reason,
            status=status,  # type: ignore[arg-type]
            timestamp=_now(),
        )
        self.state.steps.append(step)
        self.state.updated_at = step.timestamp
        return step

    def _refresh_patch(self, patch_id: str, finding_id: str) -> PatchProposal | None:
        stored = self.db.get_finding(finding_id)
        if stored and stored["finding"].patch_proposal:
            return stored["finding"].patch_proposal
        row = self.db.get_patch(patch_id)
        if row is None:
            return None
        return PatchProposal(
            patch_id=row["patch_id"],
            finding_id=row["finding_id"],
            file_path=row["file_path"],
            unified_diff=row["unified_diff"],
            generator=row["generator"],
            status=row["status"],
            validation_summary=row["validation_summary"],
        )

    def _halt_budget(self, reason: str) -> AgentRunState:
        assert self.state is not None
        self.state.status = "failed"
        if self.state.steps:
            self.state.steps[-1].next_planned_action = f"Halted: {reason}"
            self.state.steps[-1].status = "blocked"
        self.state.updated_at = _now()
        self.memory.save(self.state, self.request)
        return self.state

    # -- public API ----------------------------------------------------------
    def run(self) -> AgentRunState:
        started = _now()
        self.state = AgentRunState(
            run_id=str(uuid.uuid4()),
            target_path=str(self.root),
            goal=self.request.goal,
            status="running",
            initial_health_score=100,
            current_health_score=100,
            created_at=started,
            updated_at=started,
        )

        try:
            report = self._understand()
            self._plan(report)
            self._investigate(report)
            self._reason(report)
            self._remediate(report)
        except StepBudgetExceeded as exc:
            return self._halt_budget(str(exc))

        self._await_approval()
        self.state.status = "awaiting_approval"
        self.memory.save(self.state, self.request)
        return self.state

    def approve(self, run_id: str, patch_ids: list[str]) -> AgentRunState:
        loaded = self.memory.load(run_id)
        if loaded is None:
            raise KeyError(f"unknown run {run_id}")
        self.state, request = loaded
        self.request = request
        self._bind(self.root, request.offline_only, request.external_ai_consent, request.max_steps)
        self._step_number = len(self.state.steps)

        if self.state.status not in {"awaiting_approval", "verifying"}:
            raise ApprovalError(f"run {run_id} is '{self.state.status}', not awaiting approval")

        known = {patch.patch_id: patch for patch in self.state.proposed_patches}
        unknown = [pid for pid in patch_ids if pid not in known]
        if unknown:
            raise KeyError(f"unknown patch id(s): {', '.join(unknown)}")

        self.state.status = "verifying"
        failed: list[str] = []

        for patch_id in patch_ids:
            patch = known[patch_id]
            step = self._add_step(
                phase="verify",
                action=f"Validate and apply patch {patch_id[:8]} to {patch.file_path}",
                tool="verify_and_apply_patch",
                rationale=(
                    "Human approval was recorded for this patch id, so the sandbox may now run "
                    "syntax checks, tests and an independent re-scan before writing."
                ),
                evidence=[],
                next_action="Apply only if the sandbox validates; otherwise re-queue the finding.",
                status="running",
                enforce_budget=False,
            )
            result = self.registry.invoke(
                "verify_and_apply_patch", patch_id=patch_id, approved=True
            )
            step.evidence_discovered = [
                f"validation: {result.summary}",
                *[
                    f"{s.get('stage')}: {'ok' if s.get('ok') else 'failed'} - {s.get('detail', '')[:120]}"
                    for s in result.data.get("steps", [])
                ],
            ]
            refreshed = self._refresh_patch(patch_id, patch.finding_id)
            if refreshed is not None:
                self.state.proposed_patches = [
                    refreshed if p.patch_id == patch_id else p for p in self.state.proposed_patches
                ]

            if result.data.get("applied"):
                step.status = "completed"
                step.current_action = f"Applied verified patch {patch_id[:8]}"
                step.next_planned_action = "Re-scan the repository to confirm the finding is gone."
                if patch_id not in self.state.verified_patch_ids:
                    self.state.verified_patch_ids.append(patch_id)
            else:
                step.status = "failed"
                step.current_action = f"Patch {patch_id[:8]} failed verification; no file was written"
                step.next_planned_action = "Re-queue an investigation task for the still-open finding."
                failed.append(patch_id)
                if patch.finding_id not in self.state.unresolved_finding_ids:
                    self.state.unresolved_finding_ids.append(patch.finding_id)
            self.state.updated_at = _now()
            self.memory.save(self.state, self.request)

        self._verify_after_apply(failed)
        self.state.status = "completed"
        self.state.updated_at = _now()
        self.memory.save(self.state, self.request)
        return self.state

    def reject(self, run_id: str, patch_ids: list[str], reason: str = "") -> AgentRunState:
        loaded = self.memory.load(run_id)
        if loaded is None:
            raise KeyError(f"unknown run {run_id}")
        self.state, request = loaded
        self.request = request
        self._bind(self.root, request.offline_only, request.external_ai_consent, request.max_steps)
        self._step_number = len(self.state.steps)

        known = {patch.patch_id: patch for patch in self.state.proposed_patches}
        rejected = []
        for patch_id in patch_ids:
            patch = known.get(patch_id)
            if patch is None:
                continue
            self.registry.manager.reject(patch_id)
            refreshed = self._refresh_patch(patch_id, patch.finding_id)
            if refreshed is not None:
                self.state.proposed_patches = [
                    refreshed if p.patch_id == patch_id else p for p in self.state.proposed_patches
                ]
            if patch_id not in self.state.rejected_patch_ids:
                self.state.rejected_patch_ids.append(patch_id)
            if patch.finding_id not in self.state.unresolved_finding_ids:
                self.state.unresolved_finding_ids.append(patch.finding_id)
            rejected.append(f"{patch.file_path} ({patch_id[:8]})")

        self._add_step(
            phase="verify",
            action=f"Rejected {len(rejected)} proposed patch(es); repository left untouched",
            rationale="A rejection is a human decision and is recorded as an accepted risk.",
            evidence=[f"rejected: {item}" for item in rejected] + ([f"reason: {reason}"] if reason else []),
            next_action="Report the finding as an unresolved / accepted risk.",
            status="completed",
            enforce_budget=False,
        )
        self.state.status = "completed"
        self.state.updated_at = _now()
        self.memory.save(self.state, self.request)
        return self.state

    # -- phases --------------------------------------------------------------
    def _understand(self) -> ScanReport:
        assert self.state is not None
        result = self.registry.invoke(
            "run_repository_scan",
            offline_only=self.request.offline_only,
            enable_ai=self.request.enable_ai,
            external_ai_consent=self.request.external_ai_consent,
        )
        report = self.registry.last_report
        if report is None:
            raise RuntimeError(f"baseline scan produced no report: {result.summary}")
        self.state.scan_id = report.scan_id
        critical = sum(1 for f in report.findings if f.severity is Severity.CRITICAL)
        high = sum(1 for f in report.findings if f.severity is Severity.HIGH)
        self._add_step(
            phase="understand",
            action="Scan the repository with the deterministic engine to establish a baseline",
            tool="run_repository_scan",
            rationale=(
                "Severity and location must come from the scanners, never from a model, so the "
                "baseline scan is always the first action."
            ),
            evidence=[
                f"{result.summary}",
                f"critical={critical}, high={high}",
                f"scanners: {', '.join(report.metrics.scanners_used) or 'none'}",
            ],
            next_action="Decompose the findings into a prioritized investigation plan.",
        )
        return report

    def _plan(self, report: ScanReport) -> None:
        assert self.state is not None
        # understand + plan + reason + await_approval consume 4 steps, and up to
        # MAX_PATCH_PROPOSALS remediation steps follow, so size the plan to fit.
        slots = max(1, min(6, self.policy.max_steps - 4 - MAX_PATCH_PROPOSALS))
        self.state.plan = build_plan(report, limit=slots, max_tasks=slots)
        self._add_step(
            phase="plan",
            action=f"Build a {len(self.state.plan)}-task investigation plan",
            tool=None,
            rationale=(
                "Task order is driven by severity, confidence and sink type so the highest-impact "
                "questions are answered first within the step budget."
            ),
            evidence=[
                f"{task.priority.upper()}: {task.title}" for task in self.state.plan[:6]
            ],
            next_action=f"Investigate the first task: {self.state.plan[0].title}",
        )

    def _investigate(self, report: ScanReport) -> None:
        assert self.state is not None
        by_id = {finding.finding_id: finding for finding in report.findings}

        for task in self.state.plan:
            finding = by_id.get(task.target_finding_id or "")
            if finding is None:
                task.status = "skipped"
                continue

            task.status = "in_progress"
            file_path = finding.evidence.file_path
            line = finding.evidence.start_line
            evidence: list[str] = [f"target {file_path}:{line} ({finding.evidence.rule_id})"]
            tool_name = "ast_find_function_callers"
            tool_rationale = (
                "Exploitability depends on whether an attacker can reach this code, so map callers "
                "upward before judging the finding."
            )

            if task.title.startswith("Deep dive"):
                sink = ast_tools.sink_call_at(self.policy.root, file_path, line)
                argument = sink.get("argument_name")
                if argument:
                    trace = self.registry.invoke(
                        "ast_trace_variable_origin",
                        file_path=file_path,
                        line_number=line,
                        variable_name=argument,
                    ).data
                    evidence.append(
                        f"{sink.get('call')}({argument}) origin={trace.get('origin')}, "
                        f"externally_reachable={trace.get('externally_reachable')}"
                    )
                    for source in trace.get("sources", [])[:3]:
                        evidence.append(f"taint source: {source}")
                    tool_name = "ast_trace_variable_origin"
                    tool_rationale = (
                        "The sink interprets attacker-influenced data, so trace the argument back "
                        "through assignments and one caller hop."
                    )
                else:
                    evidence.append("no traceable argument on this line")

            callers = self.registry.invoke(
                "ast_find_function_callers", file_path=file_path, line_number=line
            ).data
            if callers.get("callers"):
                evidence.append("call chain: " + " -> ".join(callers.get("chain", [])))
                if callers.get("reachable_from_entrypoint"):
                    evidence.append("reachable from an entrypoint")

            task.status = "completed"
            self._add_step(
                phase="investigate",
                action=task.title,
                tool=tool_name,
                rationale=tool_rationale,
                evidence=evidence,
                next_action="Record the exploitability verdict for this finding.",
            )

    def _reason(self, report: ScanReport) -> None:
        assert self.state is not None
        self.state.assessments = assess_findings(report, self.registry)
        score = compute_health_score(report, self.state.assessments)
        self.state.initial_health_score = score
        self.state.current_health_score = score

        exploitable = [a for a in self.state.assessments if a.verdict == "exploitable"]
        self._add_step(
            phase="reason",
            action="Assign exploitability verdicts and compute the repository health score",
            tool=None,
            rationale=(
                "Verdicts combine deterministic taint and caller evidence. AI, when enabled, may add "
                "prose but cannot change a verdict or the score."
            ),
            evidence=[
                f"health score {score}/100",
                f"{len(exploitable)} exploitable, {len(self.state.assessments)} assessed",
                *[
                    f"{a.verdict}: {a.attack_path_summary[:110]}"
                    for a in self.state.assessments[:3]
                ],
            ],
            next_action="Propose deterministic patches for the exploitable findings.",
        )

    def _remediate(self, report: ScanReport) -> None:
        assert self.state is not None
        by_id = {finding.finding_id: finding for finding in report.findings}
        # Keep exactly one step in reserve for the approval gate.
        slots = max(0, self.policy.max_steps - self._step_number - 1)

        # One patch per file: a second diff against the same file would be stale as
        # soon as the first is applied. Filter by file *before* slicing the budget so
        # a skipped duplicate cannot waste a slot.
        unique: list = []
        seen_files: set[str] = set()
        for assessment in sorted(
            self.state.assessments, key=lambda a: a.priority_score, reverse=True
        ):
            if assessment.verdict not in PATCH_VERDICTS:
                continue
            finding = by_id.get(assessment.finding_id)
            if finding is None or finding.evidence.file_path in seen_files:
                continue
            seen_files.add(finding.evidence.file_path)
            unique.append(assessment)

        candidates = unique[: min(MAX_PATCH_PROPOSALS, slots)]

        if slots == 0:
            return

        if not candidates:
            self._add_step(
                phase="remediate",
                action="No exploitable finding had a deterministic rewrite available",
                tool=None,
                rationale="Only confirmed high-risk findings are worth patching automatically.",
                evidence=["no patch proposals generated"],
                next_action="Ask the human whether to accept the current risk posture.",
            )
            return

        for assessment in candidates:
            finding = by_id.get(assessment.finding_id)
            if finding is None:
                continue
            result = self.registry.invoke("generate_patch_proposal", finding_id=finding.finding_id)
            if result.data.get("patch"):
                patch = PatchProposal.model_validate(result.data["patch"])
                self.state.proposed_patches.append(patch)
                evidence = [
                    f"diff: {patch.file_path}",
                    f"generator: {patch.generator}",
                    f"{assessment.verdict} (score {assessment.priority_score})",
                ]
                status = "completed"
            else:
                evidence = [f"no safe rewrite: {result.summary}"]
                status = "completed"

            self._add_step(
                phase="remediate",
                action=f"Propose a fix for {finding.evidence.file_path}:{finding.evidence.start_line}",
                tool="generate_patch_proposal",
                rationale=(
                    "LibCST rewrites preserve formatting and are generated from the rule, not from a "
                    "model guess, so the diff is reviewable line by line."
                ),
                evidence=evidence,
                next_action="Wait for a human to approve the proposed patches.",
                status=status,
            )

    def _await_approval(self) -> None:
        assert self.state is not None
        self._add_step(
            phase="await_approval",
            action="Pause and request human authorization for repository writes",
            tool=None,
            rationale=(
                "Nothing is written to disk without an explicit approval of these patch ids. The "
                "sandbox only runs after that approval is recorded."
            ),
            evidence=[
                f"{len(self.state.proposed_patches)} patch proposal(s) awaiting review",
                *[f"{p.file_path}: {p.patch_id[:8]}" for p in self.state.proposed_patches[:5]],
            ],
            next_action="On approval: sandbox-validate, re-scan, then update the health score.",
            requires_permission=True,
            permission_reason="Applying patches modifies files in the target repository.",
            status="awaiting_approval",
        )

    def _verify_after_apply(self, failed_patch_ids: list[str]) -> None:
        assert self.state is not None
        scan = self.registry.invoke(
            "run_repository_scan",
            offline_only=self.request.offline_only,
            enable_ai=False,
            external_ai_consent=self.request.external_ai_consent,
        )
        report = self.registry.last_report
        if report is None:
            return

        self.state.assessments = assess_findings(report, self.registry)
        self.state.current_health_score = compute_health_score(report, self.state.assessments)

        applied = [p for p in self.state.proposed_patches if p.status == "applied"]
        evidence = [
            scan.summary,
            f"health {self.state.initial_health_score} -> {self.state.current_health_score}",
            f"{len(self.state.verified_patch_ids)} verified patch(es)",
        ]
        for assessment in self.state.assessments:
            if assessment.verdict == "exploitable" and assessment.finding_id not in self.state.unresolved_finding_ids:
                evidence.append(f"still exploitable: {assessment.finding_id[:8]}")

        self._add_step(
            phase="verify",
            action="Re-scan the patched repository and recompute the health score",
            tool="run_repository_scan",
            rationale=(
                "Verification must be independent of the patch generator: only a fresh deterministic "
                "scan can prove the vulnerability is gone."
            ),
            evidence=evidence,
            next_action="Close the run or re-queue investigation for unresolved findings.",
            status="completed",
            enforce_budget=False,
        )

        if failed_patch_ids:
            # Automatic re-investigation: append and immediately work the follow-up task.
            task = InvestigationTask(
                task_id=f"task-{len(self.state.plan) + 1:02d}",
                title=f"Re-investigate {len(failed_patch_ids)} finding(s) whose fix failed verification",
                priority="critical",
                status="in_progress",
                target_finding_id=self.state.unresolved_finding_ids[0]
                if self.state.unresolved_finding_ids
                else None,
                rationale="A patch that does not survive verification means the root cause is still open.",
            )
            self.state.plan.append(task)
            self._add_step(
                phase="investigate",
                action=task.title,
                tool=None,
                rationale=(
                    "Post-patch verification failed, so the loop re-opens the finding instead of "
                    "reporting a fix that does not exist."
                ),
                evidence=[
                    f"failed patches: {', '.join(pid[:8] for pid in failed_patch_ids)}",
                    f"unresolved findings: {len(self.state.unresolved_finding_ids)}",
                ],
                next_action="Leave the finding open for manual remediation.",
                status="completed",
                enforce_budget=False,
            )
            task.status = "completed"

        if applied:
            self._add_step(
                phase="verify",
                action="Record verified fixes",
                tool=None,
                rationale="A verified fix is only recorded after the sandbox and the re-scan both agree.",
                evidence=[f"{len(applied)} patch(es) applied and verified"],
                next_action="Report the before/after evidence.",
                status="completed",
                enforce_budget=False,
            )
