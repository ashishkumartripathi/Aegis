"""Remediation package (proposals only; application requires approval)."""

from backend.remediation.manager import ApprovalError, PatchManager
from backend.remediation.patch_generator import (
    GeneratedPatch,
    PatchApplyError,
    PatchGenerationError,
    apply_unified_diff,
    generate_patch,
    make_unified_diff,
)

__all__ = [
    "ApprovalError",
    "GeneratedPatch",
    "PatchApplyError",
    "PatchGenerationError",
    "PatchManager",
    "apply_unified_diff",
    "generate_patch",
    "make_unified_diff",
]
