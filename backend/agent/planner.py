"""Goal decomposition into a prioritized, bounded investigation plan."""

from __future__ import annotations

from backend.schemas.contracts import InvestigationTask, ScanReport, Severity

SEVERITY_PRIORITY = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.INFO: "low",
}

SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}

# Sinks where the difference between "reachable from input" and "hardcoded"
# decides the remediation priority, so they earn a dedicated deep-dive task.
DEEP_DIVE_CATEGORIES = frozenset(
    {"command-injection", "sql-injection", "code-execution", "unsafe-deserialization"}
)

MAX_DEEP_DIVE = 4


def rank_findings(report: ScanReport) -> list:
    return sorted(
        report.findings,
        key=lambda f: (
            SEVERITY_RANK[f.severity],
            CONFIDENCE_RANK[f.confidence.value],
            f.evidence.file_path,
            f.evidence.start_line,
        ),
    )


def build_plan(
    report: ScanReport, *, limit: int = 6, max_tasks: int = 5
) -> list[InvestigationTask]:
    """Prioritized tasks: one assessment per top finding, plus sink deep-dives.

    ``max_tasks`` keeps the plan inside the agent's step budget.
    """
    tasks: list[InvestigationTask] = []
    deep_dives = 0

    for finding in rank_findings(report)[:limit]:
        if len(tasks) >= max_tasks:
            break
        priority = SEVERITY_PRIORITY[finding.severity]
        location = f"{finding.evidence.file_path}:{finding.evidence.start_line}"
        tasks.append(
            InvestigationTask(
                task_id=f"task-{len(tasks) + 1:02d}",
                title=f"Assess {finding.title.lower()} at {location}",
                priority=priority,
                target_finding_id=finding.finding_id,
                rationale=(
                    f"{finding.severity.value.upper()} severity, {finding.confidence.value} confidence, "
                    f"{finding.evidence.cwe_id or 'no CWE'}. Decide whether attacker-controlled data can reach it."
                ),
            )
        )
        if (
            finding.category in DEEP_DIVE_CATEGORIES
            and deep_dives < MAX_DEEP_DIVE
            and len(tasks) < max_tasks
        ):
            deep_dives += 1
            tasks.append(
                InvestigationTask(
                    task_id=f"task-{len(tasks) + 1:02d}",
                    title=f"Deep dive: trace taint reaching {finding.evidence.rule_id} at {location}",
                    priority=priority,
                    target_finding_id=finding.finding_id,
                    rationale=(
                        "This sink executes or interprets attacker-influenced data, so trace the argument "
                        "back through callers before assigning a verdict."
                    ),
                )
            )

    if not tasks:
        tasks.append(
            InvestigationTask(
                task_id="task-01",
                title="Confirm the repository has no critical or high findings",
                priority="low",
                rationale="The baseline scan produced nothing to remediate; verify the scan covered the target.",
            )
        )
    return tasks
