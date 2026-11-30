"""Human-verified feedback store: the only training signal CodeGuard accepts.

Two rules keep this honest:

1. **Only human verdicts are stored.** Nothing is inferred from model output,
   scan scores or heuristics, so the dataset cannot drift into self-confirmation.
2. **One row per finding.** A developer changing their mind replaces the verdict
   instead of appending a contradicting label, so counts are per finding, not
   per click.

``fingerprint`` is ``category:rule_id:hash`` where the hash covers a normalized
AST/pattern signature - never the file path or line number - so feedback
generalizes from one occurrence of a rule to the next without leaking location.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone

from backend.schemas.contracts import (
    FeedbackRequest,
    FeedbackStats,
    UnifiedFinding,
    VerifiedFeedback,
)
from backend.storage.database import Database

FEEDBACK_NAMESPACE = uuid.UUID("0b2559f5-821f-4d3a-9a1e-6c6f3d2b7a10")
POSITIVE_VERDICTS: frozenset[str] = frozenset({"confirmed_vulnerability", "confirmed_hallucination"})
NEGATIVE_VERDICTS: frozenset[str] = frozenset({"false_positive"})

_TOKEN_RE = re.compile(r"[a-z][a-z0-9]+")
_DIGITS_RE = re.compile(r"\b\d+\b")


def normalize_signature(text: str) -> str:
    """Location-free, case-free signature of what a finding *is*.

    ``"SQL query built with string interpolation"`` and the same rule fired on
    another line produce the same signature; a different rule or category does
    not. Only the tokens are kept so line numbers and identifiers cannot leak
    into the fingerprint.
    """
    if not text:
        return ""
    lowered = _DIGITS_RE.sub("", text.lower())
    tokens = sorted(set(_TOKEN_RE.findall(lowered)))
    return " ".join(tokens[:24])


def build_fingerprint(*, rule_id: str, category: str, signature: str) -> str:
    digest = hashlib.sha256(f"{rule_id}|{category}|{signature}".encode("utf-8")).hexdigest()[:16]
    return f"{category}:{rule_id or 'unknown'}:{digest}"


def default_features(finding: UnifiedFinding) -> dict:
    """Stable, non-identifying features used for calibration and export."""
    signature = normalize_signature(finding.title)
    return {
        "rule_id": finding.evidence.rule_id,
        "category": finding.category,
        "pillar": finding.pillar,
        "severity": finding.severity.value,
        "source": finding.source.value,
        "confidence": finding.confidence.value,
        "cwe_id": finding.evidence.cwe_id,
        "ast_signature": signature,
    }


def fingerprint_for(finding: UnifiedFinding) -> str:
    features = default_features(finding)
    return build_fingerprint(
        rule_id=finding.evidence.rule_id,
        category=finding.category,
        signature=features["ast_signature"],
    )


class FeedbackStore:
    """Read/write access to verified developer verdicts."""

    def __init__(self, db: Database) -> None:
        self.db = db

    # -- write ---------------------------------------------------------------
    def record(self, request: FeedbackRequest) -> VerifiedFeedback:
        """Persist one developer verdict, replacing any earlier verdict for it."""
        stored = self.db.get_finding(request.finding_id)
        finding: UnifiedFinding | None = stored["finding"] if stored else None

        if finding is not None:
            category = finding.category
            rule_id = finding.evidence.rule_id
            features = {**default_features(finding), **(request.features or {})}
            fingerprint = build_fingerprint(
                rule_id=rule_id, category=category, signature=features.get("ast_signature", "")
            )
        else:
            # Feedback on a finding that is not in SQLite (e.g. a Guardian event)
            # is still useful, but it must carry its own identity.
            if not (request.category and request.rule_id):
                raise ValueError(
                    f"unknown finding {request.finding_id}: supply category and rule_id with the verdict"
                )
            category = request.category
            rule_id = request.rule_id
            features = {
                "rule_id": rule_id,
                "category": category,
                "pillar": request.pillar or "protect",
                "ast_signature": normalize_signature(request.developer_note),
                **(request.features or {}),
            }
            fingerprint = build_fingerprint(
                rule_id=rule_id, category=category, signature=features.get("ast_signature", "")
            )

        feedback = VerifiedFeedback(
            feedback_id=str(uuid.uuid5(FEEDBACK_NAMESPACE, request.finding_id)),
            finding_id=request.finding_id,
            fingerprint=fingerprint,
            pillar=(request.pillar or features.get("pillar") or "protect"),  # type: ignore[arg-type]
            category=category,
            rule_id=rule_id,
            features=features,
            verdict=request.verdict,
            developer_note=request.developer_note.strip(),
            created_at=datetime.now(timezone.utc),
        )
        self.db.save_feedback(feedback)
        return feedback

    # -- read ----------------------------------------------------------------
    def rows(self, **kwargs) -> list[dict]:
        return self.db.feedback_rows(**kwargs)

    def verdict_counts(self, fingerprint: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for row in self.db.feedback_rows(fingerprint=fingerprint, limit=5000):
            verdict = row.get("verdict", "")
            counts[verdict] = counts.get(verdict, 0) + 1
        return counts

    def stats(self) -> FeedbackStats:
        raw = self.db.feedback_stats()
        last = raw.get("last_recorded_at")
        return FeedbackStats(
            total=raw["total"],
            confirmed_vulnerability=raw["confirmed_vulnerability"],
            confirmed_hallucination=raw["confirmed_hallucination"],
            false_positive=raw["false_positive"],
            accepted_risk=raw["accepted_risk"],
            protect=raw["protect"],
            verify=raw["verify"],
            distinct_fingerprints=raw["distinct_fingerprints"],
            last_recorded_at=datetime.fromisoformat(last) if last else None,
        )

    # -- export --------------------------------------------------------------
    def export_rows(self, limit: int = 5000) -> list[dict]:
        exported: list[dict] = []
        for row in self.db.feedback_rows(limit=limit):
            verdict = row["verdict"]
            exported.append(
                {
                    "feedback_id": row["feedback_id"],
                    "finding_id": row["finding_id"],
                    "fingerprint": row["fingerprint"],
                    "pillar": row["pillar"],
                    "category": row["category"],
                    "rule_id": row["rule_id"],
                    "features": row["features"],
                    "verdict": verdict,
                    # 1 = the finding is real, 0 = it is noise, null = risk accepted.
                    "label": 1 if verdict in POSITIVE_VERDICTS else (0 if verdict in NEGATIVE_VERDICTS else None),
                    "developer_note": row["developer_note"],
                    "created_at": row["created_at"],
                }
            )
        return exported

    def export_training_jsonl(self, limit: int = 5000) -> str:
        """JSONL with one labelled example per line, ready for offline training."""
        lines = [json.dumps(row, sort_keys=True) for row in self.export_rows(limit=limit)]
        return "\n".join(lines) + ("\n" if lines else "")


__all__ = [
    "FEEDBACK_NAMESPACE",
    "FeedbackStore",
    "NEGATIVE_VERDICTS",
    "POSITIVE_VERDICTS",
    "build_fingerprint",
    "default_features",
    "fingerprint_for",
    "normalize_signature",
]
