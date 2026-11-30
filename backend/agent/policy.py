"""Policy engine: the hard limits every agent step must pass through.

Four invariants:

1. every path is canonicalised and must stay inside the target repository
2. the autonomous loop cannot exceed ``max_steps``
3. no external AI call while ``offline_only`` or without consent
4. nothing writes to the repository without explicit human approval
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from backend.ingestion.discovery import PathValidationError, ensure_within_root


class PolicyViolation(RuntimeError):
    """Raised when an agent attempt is not permitted. Always fail closed."""


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    requires_permission: bool = False


class PolicyEngine:
    ALLOWED_TOOLS: frozenset[str] = frozenset(
        {
            "run_repository_scan",
            "ast_trace_variable_origin",
            "ast_find_function_callers",
            "read_code_window",
            "generate_patch_proposal",
            "verify_and_apply_patch",
        }
    )

    def __init__(
        self,
        target_root: Path | str,
        *,
        max_steps: int = 12,
        offline_only: bool = True,
        external_ai_consent: bool = False,
    ) -> None:
        self.root = Path(target_root).resolve()
        self.max_steps = max_steps
        self.offline_only = offline_only
        self.external_ai_consent = external_ai_consent

    # -- paths ---------------------------------------------------------------
    def resolve_inside(self, candidate: str | Path) -> Path:
        """Return a canonical path proven to live inside the target repository."""
        raw = str(candidate)
        if "\x00" in raw:
            raise PolicyViolation("path contains a null byte")
        if not raw.strip():
            raise PolicyViolation("empty path")

        path = Path(raw)
        if not path.is_absolute():
            path = self.root / path
        try:
            resolved = ensure_within_root(self.root, path)
        except PathValidationError as exc:
            raise PolicyViolation(str(exc)) from exc
        if not resolved.is_relative_to(self.root):
            raise PolicyViolation(f"path escapes repository root: {raw}")
        return resolved

    def relative(self, candidate: str | Path) -> str:
        return self.resolve_inside(candidate).relative_to(self.root).as_posix()

    # -- budget --------------------------------------------------------------
    def check_step(self, step_number: int) -> None:
        if step_number < 1:
            raise PolicyViolation("step numbers start at 1")
        if step_number > self.max_steps:
            raise PolicyViolation(
                f"step budget exceeded: step {step_number} > max_steps {self.max_steps}"
            )

    # -- tools / AI ----------------------------------------------------------
    def check_tool(self, tool: str) -> None:
        if tool not in self.ALLOWED_TOOLS:
            raise PolicyViolation(f"tool '{tool}' is not registered")

    def check_ai(self) -> PolicyDecision:
        if self.offline_only:
            return PolicyDecision(False, "offline_only=True forbids every AI call")
        if not self.external_ai_consent:
            return PolicyDecision(False, "external AI requires external_ai_consent=True")
        return PolicyDecision(True, "AI permitted")

    # -- writes --------------------------------------------------------------
    def authorize_write(self, *, patch_id: str, approved: bool) -> PolicyDecision:
        if not patch_id:
            return PolicyDecision(False, "a patch id is required", requires_permission=False)
        if not approved:
            return PolicyDecision(
                False,
                "writing to the repository requires explicit human approval",
                requires_permission=True,
            )
        return PolicyDecision(True, "human approval recorded")
