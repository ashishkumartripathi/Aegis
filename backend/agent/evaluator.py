"""Exploitability reasoning and the deterministic health score.

The verdict is derived from AST evidence: a sink whose argument is reachable from
an entrypoint beats a sink fed by a literal. AI, when enabled, may add prose but
never changes a verdict or a score.
"""

from __future__ import annotations

from backend.agent import ast_tools
from backend.agent.tool_registry import ToolRegistry
from backend.schemas.contracts import (
    ExploitabilityAssessment,
    ScanReport,
    Severity,
    UnifiedFinding,
)

SINK_CATEGORIES = frozenset(
    {"command-injection", "sql-injection", "code-execution", "unsafe-deserialization"}
)

SEVERITY_PENALTY = {
    Severity.CRITICAL: 14.0,
    Severity.HIGH: 9.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}

VERDICT_MULTIPLIER = {
    "exploitable": 1.0,
    "likely_exploitable": 0.8,
    "uncertain": 0.55,
    "unlikely_false_positive": 0.15,
}


def compute_health_score(
    report: ScanReport | list[UnifiedFinding],
    assessments: list[ExploitabilityAssessment],
) -> int:
    """0-100 repository health. Deterministic: same findings, same score."""
    findings = report.findings if isinstance(report, ScanReport) else report
    verdicts = {a.finding_id: a.verdict for a in assessments}
    penalty = 0.0
    for finding in findings:
        verdict = verdicts.get(finding.finding_id, "uncertain")
        penalty += SEVERITY_PENALTY[finding.severity] * VERDICT_MULTIPLIER[verdict]
    return max(0, min(100, round(100 - 0.5 * penalty)))


def _sink_assessment(finding: UnifiedFinding, registry: ToolRegistry) -> ExploitabilityAssessment:
    file_path = finding.evidence.file_path
    line = finding.evidence.start_line
    root = registry.policy.root

    sink = ast_tools.sink_call_at(root, file_path, line)
    argument = sink.get("argument_name")
    evidence: list[str] = [f"{file_path}:{line}"]
    taint_sources: list[str] = []
    call_chain: list[str] = []

    verdict = "uncertain"
    score = 50
    summary = (
        f"{sink.get('call') or finding.evidence.rule_id} is reachable at {file_path}:{line}, "
        "but no attacker-controlled value could be proven to reach it."
    )

    candidates = list(sink.get("argument_names") or [])
    if candidates:
        best: tuple[int, str, dict] | None = None
        for candidate in candidates[:4]:
            traced = registry.invoke(
                "ast_trace_variable_origin",
                file_path=file_path,
                line_number=line,
                variable_name=candidate,
            ).data
            if traced.get("externally_reachable"):
                rank = 3
            else:
                rank = {"external_input": 3, "function_parameter": 2, "hardcoded_literal": 1}.get(
                    traced.get("origin", "unknown"), 0
                )
            if best is None or rank > best[0]:
                best = (rank, candidate, traced)

        rank, argument, trace = best  # type: ignore[misc]
        callers = registry.invoke(
            "ast_find_function_callers", file_path=file_path, line_number=line
        ).data

        taint_sources = list(trace.get("sources", []))
        call_chain = list(callers.get("chain", [])) or list(trace.get("chain", []))
        for caller in trace.get("callers", []):
            evidence.append(f"{caller['file']}:{caller['line']}")
            taint_sources.extend(caller.get("sources", []))
        taint_sources = sorted({source for source in taint_sources if source})

        origin = trace.get("origin")
        reachable = bool(trace.get("externally_reachable"))

        if reachable:
            verdict = "exploitable"
            score = 95 if finding.severity is Severity.CRITICAL else 85
            via = " -> ".join(call_chain) if call_chain else "a caller"
            sources = ", ".join(taint_sources[:3]) or "an external entrypoint"
            summary = (
                f"{sink.get('call') or 'sink'} receives '{argument}' from {sources} via {via}. "
                "An attacker who controls that input chooses the argument, so this is directly exploitable."
            )
        elif origin == "hardcoded_literal":
            verdict = "unlikely_false_positive"
            score = 20
            summary = (
                f"'{argument}' is built from literals only, so the sink cannot be steered by input. "
                "Treat as informational unless the literal itself is attacker-controlled at runtime."
            )
        else:
            verdict = "uncertain"
            score = 50
            summary = (
                f"'{argument}' could not be traced to either a literal or an external source "
                f"(origin: {origin}). Manual review recommended before ranking it as exploitable."
            )

    return ExploitabilityAssessment(
        finding_id=finding.finding_id,
        verdict=verdict,  # type: ignore[arg-type]
        priority_score=max(1, min(100, score)),
        attack_path_summary=summary,
        taint_sources=taint_sources,
        call_chain=call_chain,
        evidence_refs=evidence[:10],
    )


def _category_assessment(finding: UnifiedFinding) -> ExploitabilityAssessment:
    evidence = [f"{finding.evidence.file_path}:{finding.evidence.start_line}"]
    category = finding.category

    if category == "hardcoded-secret":
        critical = finding.severity is Severity.CRITICAL
        return ExploitabilityAssessment(
            finding_id=finding.finding_id,
            verdict="exploitable" if critical else "likely_exploitable",
            priority_score=90 if critical else 72,
            attack_path_summary=(
                "A live credential is committed to the repository. Anyone with read access to the "
                "history can use it directly, and rotation is the only real fix."
            ),
            taint_sources=["committed source"],
            call_chain=[],
            evidence_refs=evidence,
        )

    if category == "vulnerable-dependency":
        return ExploitabilityAssessment(
            finding_id=finding.finding_id,
            verdict="likely_exploitable",
            priority_score=65,
            attack_path_summary=(
                "The pinned version carries a published advisory. Exploitation depends on whether the "
                "vulnerable code path is used, but an upgrade is available and cheap."
            ),
            taint_sources=["dependency advisory"],
            call_chain=[],
            evidence_refs=evidence,
        )

    if category == "weak-crypto":
        return ExploitabilityAssessment(
            finding_id=finding.finding_id,
            verdict="uncertain",
            priority_score=40,
            attack_path_summary=(
                "The broken primitive needs a position to attack (a leaked digest, a chosen input), "
                "so impact depends on where the hash is exposed."
            ),
            taint_sources=[],
            call_chain=[],
            evidence_refs=evidence,
        )

    if category == "insecure-random":
        return ExploitabilityAssessment(
            finding_id=finding.finding_id,
            verdict="uncertain",
            priority_score=35,
            attack_path_summary=(
                "A predictable PRNG is used near security-sensitive naming. Exploitability depends on "
                "whether the generated value is exposed to an attacker."
            ),
            taint_sources=[],
            call_chain=[],
            evidence_refs=evidence,
        )

    return ExploitabilityAssessment(
        finding_id=finding.finding_id,
        verdict="uncertain",
        priority_score=45,
        attack_path_summary="No deterministic exploitability path was established for this category.",
        taint_sources=[],
        call_chain=[],
        evidence_refs=evidence,
    )


def assess_finding(finding: UnifiedFinding, registry: ToolRegistry) -> ExploitabilityAssessment:
    if finding.category in SINK_CATEGORIES:
        return _sink_assessment(finding, registry)
    return _category_assessment(finding)


def assess_findings(report: ScanReport, registry: ToolRegistry) -> list[ExploitabilityAssessment]:
    """Assess every critical/high finding (medium/low stay unscored to bound work)."""
    return [
        assess_finding(finding, registry)
        for finding in report.findings
        if finding.severity in (Severity.CRITICAL, Severity.HIGH)
    ]
