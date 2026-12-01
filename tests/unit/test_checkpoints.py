"""Vibe-checkpoints: snapshot contents, restore semantics and audit trail."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from backend.checkpoints import CheckpointError, create_checkpoint, list_checkpoints, restore_checkpoint


def test_checkpoint_records_metadata_and_writes_an_archive(project_copy: Path, db) -> None:
    record = create_checkpoint(db, project_copy, "before refactor")

    assert record["checkpoint_id"].startswith("cp_")
    assert record["label"] == "before refactor"
    assert record["file_count"] >= 4
    assert record["total_bytes"] > 0

    archive = project_copy / ".codeguard" / "checkpoints" / record["checkpoint_id"] / "snapshot.tar.gz"
    assert archive.is_file()

    stored = db.get_checkpoint(record["checkpoint_id"])
    assert stored is not None
    assert stored["workspace_path"] == str(project_copy.resolve())
    assert any(item["path"] == "app.py" for item in stored["manifest"])


def test_checkpoint_skips_ignored_directories(project_copy: Path, db) -> None:
    for ignored in (".git", "node_modules", ".venv", "__pycache__"):
        target = project_copy / ignored
        target.mkdir(exist_ok=True)
        (target / "noise.py").write_text("print('noise')\n", encoding="utf-8")

    record = create_checkpoint(db, project_copy, "ignores vendor dirs")
    manifest = {item["path"] for item in db.get_checkpoint(record["checkpoint_id"])["manifest"]}

    assert "app.py" in manifest
    assert not any(path.startswith((".git/", "node_modules/", ".venv/", "__pycache__/")) for path in manifest)


def test_list_is_scoped_to_the_workspace(project_copy: Path, tmp_path: Path, db) -> None:
    create_checkpoint(db, project_copy, "one")
    create_checkpoint(db, project_copy, "two")

    other = tmp_path / "other"
    other.mkdir()
    (other / "main.py").write_text("print(1)\n", encoding="utf-8")
    create_checkpoint(db, other, "elsewhere")

    mine = list_checkpoints(db, project_copy)
    assert {item["label"] for item in mine} == {"one", "two"}
    assert len(list_checkpoints(db, other)) == 1
    assert len(list_checkpoints(db)) == 3


def test_restore_returns_the_exact_file_contents(project_copy: Path, db) -> None:
    before = (project_copy / "app.py").read_text(encoding="utf-8")
    record = create_checkpoint(db, project_copy, "clean state")

    (project_copy / "app.py").write_text("# agent overwrote this\n", encoding="utf-8")
    (project_copy / "utils.py").unlink()

    result = restore_checkpoint(db, project_copy, record["checkpoint_id"])

    assert result["restored_files"] >= 4
    assert (project_copy / "app.py").read_text(encoding="utf-8") == before
    assert (project_copy / "utils.py").is_file(), "deleted files must come back"


def test_restore_removes_files_created_after_the_checkpoint(project_copy: Path, db) -> None:
    record = create_checkpoint(db, project_copy, "before agent wrote extra files")

    (project_copy / "agent_scratch.py").write_text("print('hallucinated')\n", encoding="utf-8")
    (project_copy / "sub").mkdir()
    (project_copy / "sub" / "more.py").write_text("x = 1\n", encoding="utf-8")

    result = restore_checkpoint(db, project_copy, record["checkpoint_id"])

    assert result["removed_files"] >= 2
    assert not (project_copy / "agent_scratch.py").exists()
    assert not (project_copy / "sub" / "more.py").exists()


def test_restore_logs_a_guardian_event(project_copy: Path, db) -> None:
    record = create_checkpoint(db, project_copy, "audited")
    restore_checkpoint(db, project_copy, record["checkpoint_id"])

    events = db.list_guardian_events(limit=10)
    restored = [event for event in events if event["tool_name"] == "restore_vibe_checkpoint"]
    assert restored, "a restore must leave an audit trail"
    assert record["checkpoint_id"] in restored[0]["reason"]
    assert restored[0]["decision"] == "warn"


def test_unknown_checkpoint_is_rejected(project_copy: Path, db) -> None:
    with pytest.raises(CheckpointError):
        restore_checkpoint(db, project_copy, "cp_doesnotexist")


def test_cross_workspace_restore_is_rejected(project_copy: Path, tmp_path: Path, db) -> None:
    record = create_checkpoint(db, project_copy, "belongs here")

    elsewhere = tmp_path / "elsewhere"
    shutil.copytree(project_copy, elsewhere)

    with pytest.raises(CheckpointError) as excinfo:
        restore_checkpoint(db, elsewhere, record["checkpoint_id"])
    assert "different workspace" in str(excinfo.value)


def test_missing_archive_is_reported(project_copy: Path, db) -> None:
    record = create_checkpoint(db, project_copy, "will lose its archive")
    archive = project_copy / ".codeguard" / "checkpoints" / record["checkpoint_id"] / "snapshot.tar.gz"
    archive.unlink()

    with pytest.raises(CheckpointError) as excinfo:
        restore_checkpoint(db, project_copy, record["checkpoint_id"])
    assert "missing" in str(excinfo.value)
