"""Path traversal, null bytes and escape attempts are refused everywhere."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.ingestion.discovery import PathValidationError, ensure_within_root, validate_target_path
from backend.sandbox.validator import validate_patch


def test_missing_path_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PathValidationError):
        validate_target_path(str(tmp_path / "does-not-exist"))


def test_file_instead_of_directory_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "file.py"
    target.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(PathValidationError):
        validate_target_path(str(target))


def test_null_byte_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PathValidationError):
        validate_target_path(f"{tmp_path}\x00/etc")


@pytest.mark.parametrize("relative", ["../outside.py", "../../etc/passwd", "sub/../../../outside.py"])
def test_ensure_within_root_blocks_escapes(tmp_path: Path, relative: str) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "sub").mkdir()
    with pytest.raises(PathValidationError):
        ensure_within_root(root, relative)


def test_absolute_path_outside_root_is_blocked(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "secret.py"
    outside.write_text("secret\n", encoding="utf-8")
    with pytest.raises(PathValidationError):
        ensure_within_root(root, str(outside))


def test_symlink_escape_is_blocked(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("secret\n", encoding="utf-8")
    link = root / "link.py"
    try:
        link.symlink_to(outside / "secret.py")
    except (OSError, NotImplementedError):  # pragma: no cover - needs privileges on Windows
        pytest.skip("symlink creation is not permitted in this environment")
    with pytest.raises(PathValidationError):
        ensure_within_root(root, "link.py")


def test_sandbox_refuses_a_patch_outside_the_root(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    result = validate_patch(
        root=root,
        rel_path="../outside.py",
        unified_diff="--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
        rule_id="CG-YAML",
        category="unsafe-deserialization",
        run_tests=False,
    )
    assert result.ok is False
    assert "escapes repository root" in result.summary or "inside the scan root" in result.summary
