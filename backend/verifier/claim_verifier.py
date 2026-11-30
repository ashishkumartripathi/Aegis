"""Fact-check the claims an agent (or a human) makes about a run.

Two claims are cheap enough to check exhaustively and expensive enough to be
worth lying about:

* "this test file covers the change" -> does the file exist on disk?
* "the tests passed"                 -> is there recorded execution evidence in
                                        the validation logs (not just prose)?

Both checks read local state only. A missing record is reported as
``unverified`` rather than ``verified``: absence of evidence is not evidence.
"""

from __future__ import annotations

import re
from pathlib import Path

from backend.ingestion.discovery import PathValidationError, ensure_within_root
from backend.schemas.contracts import ClaimVerification

TEST_PATH_RE = re.compile(
    r"\b((?:[A-Za-z0-9_.\-]+/)*test_[A-Za-z0-9_.\-]*\.py|(?:[A-Za-z0-9_.\-]+/)*[A-Za-z0-9_.\-]*_test\.py)\b"
)
TEST_STAGES = frozenset({"tests", "pytest", "test_suite"})
TEST_PASS_TOKENS = ("tests=ok", "tests=passed", "passed", "ok")


def extract_test_paths(text: str, limit: int = 25) -> list[str]:
    """Every ``test_*.py`` / ``*_test.py`` path mentioned in free text."""
    if not text:
        return []
    found: list[str] = []
    for match in TEST_PATH_RE.finditer(text):
        candidate = match.group(1).strip("./")
        if candidate and candidate not in found:
            found.append(candidate)
        if len(found) >= limit:
            break
    return found


def verify_test_file(root: Path | str, rel_path: str) -> ClaimVerification:
    """A referenced test file must exist inside the repository root."""
    root = Path(root).resolve()
    try:
        candidate = ensure_within_root(root, rel_path)
    except PathValidationError as exc:
        return ClaimVerification(
            claim=f"test file {rel_path} exists",
            kind="test_file",
            status="unverified",
            detail=f"path refused: {exc}",
            evidence_ref=rel_path,
        )
    if candidate.is_file():
        return ClaimVerification(
            claim=f"test file {rel_path} exists",
            kind="test_file",
            status="verified",
            detail=f"found at {rel_path}",
            evidence_ref=rel_path,
        )
    return ClaimVerification(
        claim=f"test file {rel_path} exists",
        kind="test_file",
        status="missing",
        detail=f"no file at {rel_path}; the claim references a test that is not in the repository",
        evidence_ref=rel_path,
    )


def _log_says_pass(detail: str) -> bool:
    lowered = (detail or "").lower()
    if "fail" in lowered or "error" in lowered:
        return False
    return any(token in lowered for token in TEST_PASS_TOKENS)


def verify_test_execution(db, patch_ids: list[str]) -> list[ClaimVerification]:
    """Recorded sandbox evidence that tests actually ran for these patches."""
    results: list[ClaimVerification] = []
    for patch_id in patch_ids:
        try:
            logs = db.get_validation_logs(patch_id)
        except Exception:  # noqa: BLE001 - a broken log must not mask the claim
            logs = []
        test_logs = [log for log in logs if log.get("stage") in TEST_STAGES]
        executed = [log for log in test_logs if log.get("ok") and _log_says_pass(log.get("detail", ""))]
        skipped = [log for log in test_logs if "skip" in (log.get("detail") or "").lower()]

        if executed:
            results.append(
                ClaimVerification(
                    claim=f"tests executed for patch {patch_id[:8]}",
                    kind="test_execution",
                    status="verified",
                    detail=executed[-1].get("detail", "recorded test run")[:300],
                    evidence_ref=patch_id,
                )
            )
        elif skipped:
            results.append(
                ClaimVerification(
                    claim=f"tests executed for patch {patch_id[:8]}",
                    kind="test_execution",
                    status="unverified",
                    detail=(
                        "the sandbox recorded a skipped test step (no test files discovered); "
                        "no execution evidence exists"
                    ),
                    evidence_ref=patch_id,
                )
            )
        else:
            results.append(
                ClaimVerification(
                    claim=f"tests executed for patch {patch_id[:8]}",
                    kind="test_execution",
                    status="missing",
                    detail="no test-run record in validation_logs for this patch",
                    evidence_ref=patch_id,
                )
            )
    return results


def verify_text_claims(root: Path | str, text: str) -> list[ClaimVerification]:
    """Verify every test path quoted in a blob of agent prose/evidence."""
    return [verify_test_file(root, path) for path in extract_test_paths(text)]


def verify_run_claims(run, db, root: Path | str | None = None) -> list[ClaimVerification]:
    """Verify test-file and test-execution claims for a stored agent run."""
    target_root = Path(root) if root is not None else Path(run.target_path)
    haystack: list[str] = []
    for step in run.steps:
        haystack.extend(step.evidence_discovered)
        haystack.append(step.current_action)
        haystack.append(step.next_planned_action)
    for patch in run.proposed_patches:
        if patch.validation_summary:
            haystack.append(patch.validation_summary)
    for step in run.steps:
        for item in step.evidence_discovered:
            if item.startswith("tests:") or "pytest" in item.lower():
                haystack.append(item)

    claims = verify_text_claims(target_root, "\n".join(haystack))
    patch_ids = list(run.verified_patch_ids) or [p.patch_id for p in run.proposed_patches]
    claims.extend(verify_test_execution(db, patch_ids))

    # De-duplicate identical test-file claims while keeping order.
    seen: set[tuple[str, str]] = set()
    unique: list[ClaimVerification] = []
    for claim in claims:
        key = (claim.kind, claim.claim)
        if key in seen:
            continue
        seen.add(key)
        unique.append(claim)
    return unique


__all__ = [
    "TEST_PATH_RE",
    "extract_test_paths",
    "verify_run_claims",
    "verify_test_execution",
    "verify_test_file",
    "verify_text_claims",
]
