"""Sandbox re-scan criteria: resolve the target without hiding regressions."""

from __future__ import annotations

from pathlib import Path

from backend.remediation.patch_generator import generate_patch
from backend.sandbox.validator import validate_patch

TWO_SECRETS = '''API_KEY = "AKIAZ7Q4WJ3XK9LMNPQR"
OTHER_TOKEN = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
'''


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "auth.py").write_text(TWO_SECRETS, encoding="utf-8")
    return root


def test_one_fixed_secret_of_two_is_resolved(tmp_path: Path) -> None:
    root = _project(tmp_path)
    generated = generate_patch(
        rel_path="auth.py", source=TWO_SECRETS, rule_id="CG-SECRET", category="hardcoded-secret", start_line=1
    )
    assert generated is not None

    result = validate_patch(
        root=root,
        rel_path="auth.py",
        unified_diff=generated.unified_diff,
        rule_id="CG-SECRET",
        category="hardcoded-secret",
        run_tests=False,
    )
    assert result.syntax_ok is True
    assert result.target_resolved is True, result.summary
    assert result.ok is True


def test_no_op_patch_is_not_resolved(tmp_path: Path) -> None:
    root = _project(tmp_path)
    # A diff that rewrites an unrelated comment leaves both secrets in place.
    diff = "--- a/auth.py\n+++ b/auth.py\n@@ -1,2 +1,3 @@\n+# reviewed\n API_KEY = \"AKIAZ7Q4WJ3XK9LMNPQR\"\n OTHER_TOKEN = \"ghp_16C7e42F292c6912E7710c838347Ae178B4a\"\n"
    result = validate_patch(
        root=root,
        rel_path="auth.py",
        unified_diff=diff,
        rule_id="CG-SECRET",
        category="hardcoded-secret",
        run_tests=False,
    )
    assert result.target_resolved is False
    assert result.ok is False


def test_syntax_error_blocks_the_patch(tmp_path: Path) -> None:
    root = _project(tmp_path)
    diff = "--- a/auth.py\n+++ b/auth.py\n@@ -1,2 +1,2 @@\n-API_KEY = \"AKIAZ7Q4WJ3XK9LMNPQR\"\n+API_KEY = (\n OTHER_TOKEN = \"ghp_16C7e42F292c6912E7710c838347Ae178B4a\"\n"
    result = validate_patch(
        root=root,
        rel_path="auth.py",
        unified_diff=diff,
        rule_id="CG-SECRET",
        category="hardcoded-secret",
        run_tests=False,
    )
    assert result.syntax_ok is False
    assert result.ok is False
