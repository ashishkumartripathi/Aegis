"""Vibe-checkpoints: cheap local snapshots before an agent edits a workspace.

A checkpoint is a gzipped tar of every tracked source file plus a manifest, stored
under ``<workspace>/.codeguard/checkpoints/<id>/``. Metadata lives in SQLite so
listing is instant; the bytes never enter the database.

Restore is deliberately conservative: files in the snapshot are written back,
and only files *created after* the checkpoint (mtime newer, absent from the
manifest) are removed. That reproduces the checkpoint state without deleting work
the developer did before it.
"""

from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from backend.ingestion.discovery import (
    EXCLUDED_DIR_NAMES,
    PathValidationError,
    ensure_within_root,
    validate_target_path,
)
from backend.schemas.contracts import GuardianEvent
from backend.storage.database import Database

CHECKPOINT_DIRNAME = ".codeguard"
SNAPSHOT_NAME = "snapshot.tar.gz"
MAX_FILE_BYTES = 4 * 1024 * 1024
SKIP_DIRS = frozenset(EXCLUDED_DIR_NAMES) | {CHECKPOINT_DIRNAME}


class CheckpointError(RuntimeError):
    """Raised for an invalid checkpoint operation (bad id, foreign workspace)."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iter_files(root: Path):
    """Yield regular files, skipping ignored directories and symlinks."""
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def create_checkpoint(
    db: Database, workspace: str | Path, label: str = "", *, keep: int = 0
) -> dict:
    """Snapshot ``workspace`` and record it in SQLite."""
    root = validate_target_path(workspace)
    checkpoint_id = f"cp_{uuid.uuid4().hex[:12]}"
    folder = root / CHECKPOINT_DIRNAME / "checkpoints" / checkpoint_id
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / SNAPSHOT_NAME

    manifest: list[dict] = []
    total_bytes = 0
    with tarfile.open(archive, "w:gz") as tar:
        for path in _iter_files(root):
            relative = path.relative_to(root).as_posix()
            size = path.stat().st_size
            tar.add(path, arcname=relative, recursive=False)
            manifest.append({"path": relative, "size": size})
            total_bytes += size

    record = {
        "checkpoint_id": checkpoint_id,
        "workspace_path": str(root),
        "label": label.strip()[:120],
        "file_count": len(manifest),
        "total_bytes": total_bytes,
        "snapshot_path": str(archive),
        "manifest": manifest,
        "created_at": _utc_now(),
    }
    db.save_checkpoint(record)
    if keep > 0:
        prune_checkpoints(db, root, keep=keep)
    return {key: record[key] for key in ("checkpoint_id", "workspace_path", "label", "file_count",
                                        "total_bytes", "created_at")}


def list_checkpoints(db: Database, workspace: str | Path | None = None) -> list[dict]:
    resolved = str(validate_target_path(workspace)) if workspace else None
    return db.list_checkpoints(resolved)


def prune_checkpoints(db: Database, workspace: "Path | str", *, keep: int = 20) -> int:
    """Delete all but the newest ``keep`` snapshots for a workspace."""
    root = Path(workspace)
    records = db.list_checkpoints(str(root))
    removed = 0
    for record in records[keep:]:
        _remove_snapshot(record, root)
        removed += 1
    return removed


def _remove_snapshot(record: dict, root: Path) -> None:
    try:
        archive = ensure_within_root(root, record["snapshot_path"])
    except (PathValidationError, KeyError):
        return
    shutil.rmtree(archive.parent, ignore_errors=True)


def _safe_members(tar: tarfile.TarFile):
    """Reject absolute paths, traversal and links before extracting."""
    for member in tar.getmembers():
        name = PurePosixPath(member.name)
        if member.name.startswith("/") or ".." in name.parts or name.is_absolute():
            raise CheckpointError(f"unsafe archive member: {member.name}")
        if not (member.isfile() or member.isdir()):
            raise CheckpointError(f"unsupported archive member: {member.name}")
        yield member


def restore_checkpoint(db: Database, workspace: str | Path, checkpoint_id: str) -> dict:
    """Restore a snapshot, then log the action to the guardian stream."""
    root = validate_target_path(workspace)
    record = db.get_checkpoint(checkpoint_id)
    if record is None:
        raise CheckpointError(f"unknown checkpoint: {checkpoint_id}")
    if Path(record["workspace_path"]).resolve() != root:
        raise CheckpointError("checkpoint belongs to a different workspace")

    archive = ensure_within_root(root, record["snapshot_path"])
    if not archive.is_file():
        raise CheckpointError("snapshot archive is missing on disk")

    created_at = datetime.fromisoformat(record["created_at"]).timestamp()
    manifest = {item["path"] for item in record.get("manifest", [])}
    restored = 0

    with tempfile.TemporaryDirectory(prefix="codeguard-restore-") as staging:
        with tarfile.open(archive, "r:gz") as tar:
            try:
                # `filter` is the hardened extraction mode (Python 3.12+); the
                # members are already validated by _safe_members.
                tar.extractall(staging, members=_safe_members(tar), filter="data")
            except TypeError:  # pragma: no cover - Python < 3.12
                tar.extractall(staging, members=_safe_members(tar))
        staging_root = Path(staging)
        for source in _iter_files(staging_root):
            relative = source.relative_to(staging_root).as_posix()
            target = ensure_within_root(root, relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            restored += 1

    # Remove anything the agent created after the checkpoint was taken.
    removed = 0
    for path in list(_iter_files(root)):
        relative = path.relative_to(root).as_posix()
        if relative in manifest:
            continue
        try:
            if path.stat().st_mtime <= created_at:
                continue
        except OSError:
            continue
        path.unlink(missing_ok=True)
        removed += 1

    db.save_guardian_event(
        GuardianEvent(
            event_id=f"cp-restore-{uuid.uuid4().hex[:12]}",
            session_id=None,
            agent="codeguard",
            hook="post_tool",
            tool_name="restore_vibe_checkpoint",
            target_file=str(root),
            decision="warn",
            risk_level="medium",
            reason=f"restored checkpoint {checkpoint_id} ({restored} files, {removed} removed)",
            evidence=[f"label: {record['label'] or 'unnamed'}", f"created: {record['created_at']}"],
            findings_count=0,
            latency_ms=0.0,
            created_at=datetime.now(timezone.utc),
        )
    )

    return {
        "checkpoint_id": checkpoint_id,
        "workspace_path": str(root),
        "restored_files": restored,
        "removed_files": removed,
    }
