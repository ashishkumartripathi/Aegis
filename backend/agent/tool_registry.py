"""Controlled tool registry.

Every capability the agent has is one of these six audited tools. There is no
general shell, no arbitrary import, no network tool. Each call is bounded by the
policy engine and returns a structured, quotable result.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.agent import ast_tools
from backend.agent.policy import PolicyEngine, PolicyViolation
from backend.ingestion.parser import read_source
from backend.pipeline import run_scan
from backend.remediation.manager import ApprovalError, PatchManager
from backend.schemas.contracts import PatchProposal, ScanRequest
from backend.storage.database import Database


@dataclass
class ToolResult:
    tool: str
    ok: bool
    summary: str
    data: dict = field(default_factory=dict)


class ToolRegistry:
    def __init__(self, policy: PolicyEngine, db: Database | None = None) -> None:
        self.policy = policy
        self.db = db or Database()
        self.manager = PatchManager(self.db)
        self.last_report = None

    # -- dispatch ------------------------------------------------------------
    def invoke(self, tool: str, **kwargs) -> ToolResult:
        self.policy.check_tool(tool)
        handler = getattr(self, f"_tool_{tool}")
        try:
            return handler(**kwargs)
        except PolicyViolation:
            raise
        except (OSError, ValueError, SyntaxError, ApprovalError) as exc:
            return ToolResult(tool, False, f"{type(exc).__name__}: {exc}", {})

    # -- 1. deterministic scan ----------------------------------------------
    def _tool_run_repository_scan(
        self, offline_only: bool = True, enable_ai: bool = False, external_ai_consent: bool = False
    ) -> ToolResult:
        request = ScanRequest(
            target_path=str(self.policy.root),
            offline_only=offline_only,
            enable_ai=enable_ai and not offline_only,
            external_ai_consent=external_ai_consent,
        )
        outcome = run_scan(request, self.db)
        report = outcome.report
        self.last_report = report
        return ToolResult(
            "run_repository_scan",
            report.status == "completed",
            f"scanned {report.metrics.files_scanned} files, {len(report.findings)} findings "
            f"in {report.metrics.duration_seconds:.2f}s",
            {
                "scan_id": report.scan_id,
                "findings": len(report.findings),
                "files": report.metrics.files_scanned,
                "scanners": report.metrics.scanners_used,
            },
        )

    # -- 2. taint trace ------------------------------------------------------
    def _tool_ast_trace_variable_origin(
        self, file_path: str, line_number: int, variable_name: str
    ) -> ToolResult:
        rel = self.policy.relative(file_path)
        trace = ast_tools.trace_variable_origin(self.policy.root, rel, int(line_number), variable_name)
        kind = trace["origin"]
        reachable = trace["externally_reachable"]
        summary = (
            f"{variable_name} at {rel}:{line_number} originates from {kind}"
            + (" and is externally reachable" if reachable else "")
        )
        return ToolResult("ast_trace_variable_origin", True, summary, trace)

    # -- 3. caller chain -----------------------------------------------------
    def _tool_ast_find_function_callers(
        self, file_path: str, function_name: str | None = None, line_number: int | None = None
    ) -> ToolResult:
        rel = self.policy.relative(file_path)
        mapping = ast_tools.find_callers(self.policy.root, rel, function_name or "", line_number)
        chain = " -> ".join(mapping["chain"])
        return ToolResult(
            "ast_find_function_callers",
            True,
            f"call chain {chain or mapping['function']}"
            + (" (reachable from an entrypoint)" if mapping["reachable_from_entrypoint"] else ""),
            mapping,
        )

    # -- 4. bounded read -----------------------------------------------------
    def _tool_read_code_window(self, file_path: str, start_line: int, context: int = 5) -> ToolResult:
        path = self.policy.resolve_inside(file_path)
        context = max(1, min(int(context), 20))
        lines = read_source(path).splitlines()
        start = max(1, int(start_line) - context)
        end = min(len(lines), int(start_line) + context)
        window = [f"{n:>5} | {lines[n - 1][:300]}" for n in range(start, end + 1)]
        rel = path.relative_to(self.policy.root).as_posix()
        return ToolResult(
            "read_code_window",
            True,
            f"read {len(window)} lines around {rel}:{start_line}",
            {"file": rel, "start": start, "end": end, "lines": window},
        )

    # -- 5. patch proposal ---------------------------------------------------
    def _tool_generate_patch_proposal(self, finding_id: str) -> ToolResult:
        stored = self.db.get_finding(finding_id)
        if stored is None:
            raise ValueError(f"unknown finding {finding_id}")
        finding = stored["finding"]
        # The diff must be generated against *this* run's root, and the file must
        # still live inside it (a scan record can outlive the directory it came from).
        self.policy.resolve_inside(finding.evidence.file_path)
        outcome = self.manager.propose(finding, str(self.policy.root))
        if outcome.patch is None:
            return ToolResult(
                "generate_patch_proposal",
                False,
                outcome.reason,
                {"patch": None, "reason": outcome.reason},
            )
        return ToolResult(
            "generate_patch_proposal",
            True,
            f"proposed {outcome.patch.generator} patch for {finding.evidence.file_path}",
            {"patch": outcome.patch.model_dump(mode="json"), "reason": outcome.reason},
        )

    # -- 6. verify + apply ---------------------------------------------------
    def _tool_verify_and_apply_patch(self, patch_id: str, approved: bool = False) -> ToolResult:
        decision = self.policy.authorize_write(patch_id=patch_id, approved=approved)
        if not decision.allowed:
            return ToolResult(
                "verify_and_apply_patch",
                False,
                decision.reason,
                {"requires_permission": decision.requires_permission, "applied": False},
            )
        result = self.manager.approve(patch_id, approved=True)
        return ToolResult(
            "verify_and_apply_patch",
            result.applied,
            result.validation_summary,
            {"applied": result.applied, "status": result.status, "steps": result.steps},
        )

    # -- helpers -------------------------------------------------------------
    def proposal_for(self, finding_id: str) -> PatchProposal | None:
        stored = self.db.get_finding(finding_id)
        return stored["finding"].patch_proposal if stored else None
