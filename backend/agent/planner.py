"""Goal decomposition and patch candidacy.

Two jobs live here because they answer the same question from different angles:
which findings deserve work first (``build_plan``) and which findings can be
rewritten deterministically at all (``rank_patch_candidates``).
"""

from __future__ import annotations

from backend.remediation.patch_generator import RULES_WITH_PATCH
from backend.schemas.contracts import (
    ExploitabilityAssessment,
    InvestigationTask,
    ScanReport,
    Severity,
    UnifiedFinding,
)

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

# Verdicts that justify spending a patch slot: the exploitability work already
# proved the finding is reachable.
PATCH_VERDICTS: frozenset[str] = frozenset({"exploitable", "likely_exploitable"})

# Rules whose rewrite is semantics-preserving *by construction* - yaml.load ->
# yaml.safe_load, md5 -> sha256 - so a reachability verdict is not a
# precondition. Refusing to propose them because a caller chain was "uncertain"
# leaves an obviously-wrong primitive in place for no security benefit.
DETERMINISTIC_PATCH_RULES: frozenset[str] = frozenset({"CG-YAML", "B506", "CG-WEAKHASH", "B303", "B324"})

VERDICT_RANK: dict[str, int] = {
    "exploitable": 0,
    "likely_exploitable": 1,
    "uncertain": 2,
    "unlikely_false_positive": 3,
}

SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def is_patch_candidate(finding: UnifiedFinding, assessment: ExploitabilityAssessment | None) -> bool:
    """Whether a deterministic, reviewable rewrite exists for this finding.

    Three gates, in order: the finding must belong to the Protect pillar, the
    rule must have a LibCST strategy, and either the verdict is exploitable or
    the rule is one of the provably safe rewrites at high confidence. Verify
    findings never qualify - there is no "formatting-preserving" way to invent a
    missing function.
    """
    if finding.pillar != "protect":
        return False
    if finding.evidence.rule_id not in RULES_WITH_PATCH:
        return False
    verdict = assessment.verdict if assessment is not None else "uncertain"
    if verdict in PATCH_VERDICTS:
        return True
    return (
        finding.evidence.rule_id in DETERMINISTIC_PATCH_RULES
        and finding.confidence.value == "high"
    )


def patch_candidate_rank(
    finding: UnifiedFinding, assessment: ExploitabilityAssessment | None
) -> tuple:
    """Sort key: proven-exploitable first, then priority, severity, location."""
    verdict = assessment.verdict if assessment is not None else "uncertain"
    score = assessment.priority_score if assessment is not None else 0
    return (
        VERDICT_RANK.get(verdict, 2),
        -score,
        -SEVERITY_WEIGHT.get(finding.severity, 0),
        finding.evidence.file_path,
        finding.evidence.start_line,
    )


def rank_patch_candidates(
    findings: list[UnifiedFinding],
    assessments: list[ExploitabilityAssessment],
    *,
    limit: int = 3,
    one_per_file: bool = True,
) -> list[UnifiedFinding]:
    """Ordered, de-duplicated patch candidates.

    ``one_per_file`` matters for correctness, not cosmetics: a second diff against
    the same file is stale the moment the first is applied.
    """
    by_assessment = {assessment.finding_id: assessment for assessment in assessments}

    ranked: list[tuple[tuple, UnifiedFinding]] = []
    for finding in findings:
        assessment = by_assessment.get(finding.finding_id)
        if not is_patch_candidate(finding, assessment):
            continue
        ranked.append((patch_candidate_rank(finding, assessment), finding))
    ranked.sort(key=lambda item: item[0])

    selected: list[UnifiedFinding] = []
    seen_files: set[str] = set()
    for _key, finding in ranked:
        if one_per_file and finding.evidence.file_path in seen_files:
            continue
        seen_files.add(finding.evidence.file_path)
        selected.append(finding)
        if len(selected) >= max(0, limit):
            break
    return selected


def patch_candidate_count(findings: list[UnifiedFinding], assessments: list) -> int:
    """How many findings *could* be patched, ignoring the step budget."""
    by_assessment = {a.finding_id: a for a in assessments}
    return sum(
        1 for finding in findings if is_patch_candidate(finding, by_assessment.get(finding.finding_id))
    )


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
