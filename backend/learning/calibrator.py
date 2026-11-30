"""Confidence calibration from verified human feedback.

The calibrator never changes what was detected, only how much CodeGuard trusts
its own confidence label - and only when a *dominant* human verdict exists for
the same fingerprint. A split or single-sample history leaves the finding
untouched, which is what stops two clicks from rewriting a whole rule's output.

Severity is deliberately out of scope: downgrading a real vulnerability because
a developer called it a false positive is exactly the failure mode this design
refuses to have. Confidence is a claim about evidence; severity is a claim about
impact.
"""

from __future__ import annotations

from backend.learning.store import FeedbackStore, fingerprint_for, normalize_signature
from backend.schemas.contracts import (
    CalibrationResult,
    Confidence,
    FeedbackStats,
    UnifiedFinding,
)
from backend.storage.database import Database

CONFIDENCE_LADDER: tuple[Confidence, ...] = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)
CONFIDENCE_INDEX: dict[Confidence, int] = {value: index for index, value in enumerate(CONFIDENCE_LADDER)}

# A verdict only counts once it is a clear majority of the verified history.
MIN_AGREEMENT_SHARE = 0.6
MIN_SAMPLES = 1

STEP_BY_VERDICT: dict[str, int] = {
    "confirmed_vulnerability": 1,
    "confirmed_hallucination": 1,
    "false_positive": -1,
    "accepted_risk": 0,  # accepting a risk says nothing about whether it is real
}


def _shift(confidence: Confidence, steps: int) -> Confidence:
    index = CONFIDENCE_INDEX[confidence] + steps
    index = max(0, min(len(CONFIDENCE_LADDER) - 1, index))
    return CONFIDENCE_LADDER[index]


class ConfidenceCalibrator:
    """Adjust confidence using only verified feedback for the same fingerprint."""

    def __init__(
        self,
        db_or_store: Database | FeedbackStore,
        *,
        min_share: float = MIN_AGREEMENT_SHARE,
        min_samples: int = MIN_SAMPLES,
    ) -> None:
        self.store = (
            db_or_store if isinstance(db_or_store, FeedbackStore) else FeedbackStore(db_or_store)
        )
        self.min_share = min_share
        self.min_samples = max(1, int(min_samples))

    # -- single finding ------------------------------------------------------
    def calibration_for(self, finding: UnifiedFinding) -> CalibrationResult:
        fingerprint = fingerprint_for(finding)
        counts = self.store.verdict_counts(fingerprint)
        total = sum(counts.values())
        original = finding.confidence

        if total < self.min_samples:
            return CalibrationResult(
                finding_id=finding.finding_id,
                fingerprint=fingerprint,
                original_confidence=original,
                calibrated_confidence=original,
                sample_size=0,
                reason="no verified feedback for this fingerprint; confidence left untouched",
            )

        verdict, count = max(counts.items(), key=lambda item: (item[1], item[0]))
        share = count / total
        if share < self.min_share:
            return CalibrationResult(
                finding_id=finding.finding_id,
                fingerprint=fingerprint,
                original_confidence=original,
                calibrated_confidence=original,
                sample_size=total,
                reason=(
                    f"verified feedback is split ({count}/{total} for {verdict}, "
                    f"{share:.0%} < {self.min_share:.0%}); no adjustment applied"
                ),
            )

        steps = STEP_BY_VERDICT.get(verdict, 0)
        adjusted = _shift(original, steps)
        if steps == 0 or adjusted is original:
            return CalibrationResult(
                finding_id=finding.finding_id,
                fingerprint=fingerprint,
                original_confidence=original,
                calibrated_confidence=original,
                sample_size=total,
                reason=f"{verdict} ({count}/{total}) does not change the confidence label",
            )

        direction = "boosted" if steps > 0 else "down-ranked"
        return CalibrationResult(
            finding_id=finding.finding_id,
            fingerprint=fingerprint,
            original_confidence=original,
            calibrated_confidence=adjusted,
            sample_size=total,
            reason=(
                f"{direction} {original.value} -> {adjusted.value}: {count}/{total} verified verdicts "
                f"agree on {verdict} for this fingerprint"
            ),
        )

    def calibrate(self, finding: UnifiedFinding) -> UnifiedFinding:
        result = self.calibration_for(finding)
        if result.calibrated_confidence == result.original_confidence:
            return finding
        return finding.model_copy(update={"confidence": result.calibrated_confidence})

    def calibrate_findings(self, findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
        return [self.calibrate(finding) for finding in findings]

    # -- dataset -------------------------------------------------------------
    def stats(self) -> FeedbackStats:
        return self.store.stats()

    def export_training_jsonl(self, limit: int = 5000) -> str:
        return self.store.export_training_jsonl(limit=limit)

    def explain_fingerprint(self, finding: UnifiedFinding) -> str:
        """Human-readable summary of the history behind one finding."""
        fingerprint = fingerprint_for(finding)
        counts = self.store.verdict_counts(fingerprint)
        signature = normalize_signature(finding.title)
        if not counts:
            return f"no verified feedback for {fingerprint} (signature: {signature or 'n/a'})"
        parts = ", ".join(f"{verdict}={count}" for verdict, count in sorted(counts.items()))
        return f"{fingerprint} (signature: {signature or 'n/a'}): {parts}"


__all__ = [
    "CONFIDENCE_LADDER",
    "ConfidenceCalibrator",
    "MIN_AGREEMENT_SHARE",
    "STEP_BY_VERDICT",
]
