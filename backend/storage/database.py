"""SQLite persistence (WAL, parameterized queries only).

The database is the only state CodeGuard keeps: scans, findings, patch
proposals and sandbox validation logs. It is safe to inspect with any SQLite
client, and it works fully offline.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from backend.schemas.contracts import (
    PatchProposal,
    ScanMetrics,
    ScanReport,
    ScanSummary,
    UnifiedFinding,
)

DEFAULT_DB_FILENAME = "codeguard.db"
SCHEMA_VERSION = 5

# Additive migrations for databases created by an earlier schema. Each entry is
# (table, column, declaration); `CREATE TABLE IF NOT EXISTS` cannot add columns
# to a file that already exists, and dropping user data is never acceptable.
COLUMN_MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    ("guardian_events", "latency_ms", "REAL NOT NULL DEFAULT 0"),
    # Provenance for hybrid scans: a local folder or a cloned GitHub repository.
    ("scans", "source_type", "TEXT NOT NULL DEFAULT 'local'"),
    ("scans", "repo_url", "TEXT"),
)


def default_db_path() -> Path:
    override = os.environ.get("CODEGUARD_DB")
    if override:
        return Path(override).expanduser()
    return Path(__file__).resolve().parents[2] / DEFAULT_DB_FILENAME


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target_path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_seconds REAL NOT NULL DEFAULT 0,
    peak_rss_mb REAL NOT NULL DEFAULT 0,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    lines_scanned INTEGER NOT NULL DEFAULT 0,
    ai_requests_made INTEGER NOT NULL DEFAULT 0,
    scanners_used TEXT NOT NULL DEFAULT '[]',
    source_type TEXT NOT NULL DEFAULT 'local',
    repo_url TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload TEXT NOT NULL,
    file_path TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id),
    FOREIGN KEY (scan_id) REFERENCES scans (scan_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings (scan_id, seq);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings (severity);

CREATE TABLE IF NOT EXISTS patches (
    patch_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    unified_diff TEXT NOT NULL,
    generator TEXT NOT NULL,
    status TEXT NOT NULL,
    validation_summary TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_patches_finding ON patches (finding_id);
CREATE INDEX IF NOT EXISTS idx_patches_scan ON patches (scan_id);

CREATE TABLE IF NOT EXISTS validation_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patch_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    ok INTEGER NOT NULL,
    detail TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_validation_patch ON validation_logs (patch_id);

-- Layer 3: autonomous agent runtime -----------------------------------------
CREATE TABLE IF NOT EXISTS agent_runs (
    run_id TEXT PRIMARY KEY,
    target_path TEXT NOT NULL,
    goal TEXT NOT NULL,
    status TEXT NOT NULL,
    initial_health_score INTEGER NOT NULL,
    current_health_score INTEGER NOT NULL,
    scan_id TEXT,
    request_json TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_runs_created ON agent_runs (created_at DESC);

CREATE TABLE IF NOT EXISTS agent_steps (
    step_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    step_number INTEGER NOT NULL,
    phase TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES agent_runs (run_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_steps_run ON agent_steps (run_id, step_number);

-- Improve engine: human-verified feedback only ------------------------------
CREATE TABLE IF NOT EXISTS verified_feedback (
    feedback_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    pillar TEXT NOT NULL,
    category TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    features_json TEXT NOT NULL DEFAULT '{}',
    verdict TEXT NOT NULL,
    developer_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_fingerprint ON verified_feedback (fingerprint);
CREATE INDEX IF NOT EXISTS idx_feedback_finding ON verified_feedback (finding_id);
CREATE INDEX IF NOT EXISTS idx_feedback_verdict ON verified_feedback (pillar, verdict);

-- Guardian: side-by-side coding-agent decisions ------------------------------
CREATE TABLE IF NOT EXISTS guardian_events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT,
    agent TEXT NOT NULL,
    hook TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    target_file TEXT,
    decision TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    findings_count INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_guardian_created ON guardian_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_guardian_decision ON guardian_events (decision);

-- Vibe-checkpoints: metadata only; snapshots live on disk under .codeguard/.
CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    workspace_path TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    file_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    snapshot_path TEXT NOT NULL,
    manifest_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checkpoints_workspace ON checkpoints (workspace_path, created_at DESC);

-- BYOK settings. Provider + model are ordinary data; the API key never lands here.
CREATE TABLE IF NOT EXISTS ai_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    key_last4 TEXT,
    updated_at TEXT NOT NULL
);

-- Cross-device sync: pairing ------------------------------------------------
-- Short-lived, single-use codes. `secret` is the workspace key handed out in the
-- QR payload; it moves into the OS keychain the moment pairing completes and the
-- row is deleted, so it never sits in SQLite for longer than the pairing window.
CREATE TABLE IF NOT EXISTS sync_pairing_codes (
    code TEXT PRIMARY KEY,
    secret TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT
);

-- Only a SHA-256 of the sync token lives here; the token itself is in the vault.
CREATE TABLE IF NOT EXISTS sync_devices (
    device_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'desktop',
    platform TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    token_hash TEXT NOT NULL,
    paired_at TEXT NOT NULL,
    last_seen_at TEXT,
    pull_cursor INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sync_devices_status ON sync_devices (status, paired_at DESC);

-- Append-only journal: the `seq` is the monotonic cursor clients pull with.
-- `payload` is a Fernet token; nothing readable is ever stored here.
CREATE TABLE IF NOT EXISTS sync_changes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    entity TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    op TEXT NOT NULL DEFAULT 'upsert',
    payload TEXT NOT NULL,
    origin_device TEXT NOT NULL,
    entity_updated_at TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sync_changes_entity ON sync_changes (entity, entity_id);
CREATE INDEX IF NOT EXISTS idx_sync_changes_seq ON sync_changes (seq);

-- Approval Gates: a guardian `require_approval` decision that a paired device
-- can resolve remotely. `diff` carries the unified diff the user is approving.
CREATE TABLE IF NOT EXISTS approval_gates (
    event_id TEXT PRIMARY KEY,
    session_id TEXT,
    agent TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    target_file TEXT,
    risk_level TEXT NOT NULL,
    reason TEXT NOT NULL,
    diff TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    decided_by TEXT,
    decided_at TEXT,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approval_gates_status ON approval_gates (status, created_at DESC);
"""


class Database:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else default_db_path()
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init()

    # -- connection --------------------------------------------------------
    @contextmanager
    def connect(self):
        connection = sqlite3.connect(str(self.path), timeout=30.0)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=30000")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def init(self) -> None:
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            for table, column, declaration in COLUMN_MIGRATIONS:
                if not (table.isidentifier() and column.isidentifier()):
                    raise ValueError(f"Unsafe migration identifier: {table}.{column}")
                pragma_sql = "".join(["PRAGMA table_info(", table, ")"])
                existing = {
                    row["name"]
                    for row in connection.execute(pragma_sql).fetchall()
                }
                if column not in existing:
                    alter_sql = "".join(["ALTER TABLE ", table, " ADD COLUMN ", column, " ", declaration])
                    connection.execute(alter_sql)
            connection.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                ("schema_version", str(SCHEMA_VERSION)),
            )

    # -- scans -------------------------------------------------------------
    # -- agent runs --------------------------------------------------------
    def save_agent_run(self, state, request_json: str = "{}") -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO agent_runs (run_id, target_path, goal, status, initial_health_score,
                                        current_health_score, scan_id, request_json, payload,
                                        created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status = excluded.status,
                    current_health_score = excluded.current_health_score,
                    scan_id = excluded.scan_id,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (
                    state.run_id,
                    state.target_path,
                    state.goal,
                    state.status,
                    int(state.initial_health_score),
                    int(state.current_health_score),
                    state.scan_id,
                    request_json,
                    state.model_dump_json(),
                    state.created_at.isoformat(),
                    state.updated_at.isoformat(),
                ),
            )
            for step in state.steps:
                connection.execute(
                    """
                    INSERT INTO agent_steps (step_id, run_id, step_number, phase, payload, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(step_id) DO UPDATE SET
                        step_number = excluded.step_number,
                        phase = excluded.phase,
                        payload = excluded.payload
                    """,
                    (
                        step.step_id,
                        step.run_id,
                        int(step.step_number),
                        step.phase,
                        step.model_dump_json(),
                        step.timestamp.isoformat(),
                    ),
                )

    def get_agent_run_row(self, run_id: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT payload, request_json, created_at, updated_at FROM agent_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "payload": row["payload"],
            "request_json": row["request_json"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_agent_runs(self, limit: int = 30) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT r.run_id, r.target_path, r.goal, r.status, r.initial_health_score,
                       r.current_health_score, r.created_at, r.updated_at, r.payload,
                       (SELECT COUNT(*) FROM agent_steps s WHERE s.run_id = r.run_id) AS step_count
                FROM agent_runs r
                ORDER BY r.created_at DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()

        summaries: list[dict] = []
        for row in rows:
            item = dict(row)
            try:
                payload = json.loads(item.pop("payload") or "{}")
            except json.JSONDecodeError:
                payload = {}
            patches = payload.get("proposed_patches") or []
            item["patch_count"] = len(patches)
            item["pending_approvals"] = sum(1 for patch in patches if patch.get("status") == "proposed")
            item["verified_fixes"] = len(payload.get("verified_patch_ids") or [])
            item["unresolved"] = len(payload.get("unresolved_finding_ids") or [])
            summaries.append(item)
        return summaries

    def get_agent_steps(self, run_id: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT payload FROM agent_steps WHERE run_id = ? ORDER BY step_number ASC",
                (run_id,),
            ).fetchall()
        return [row["payload"] for row in rows]

    def save_report(self, report: ScanReport) -> None:
        metrics = report.metrics
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO scans (scan_id, target_path, created_at, status, duration_seconds, peak_rss_mb,
                                   files_scanned, lines_scanned, ai_requests_made, scanners_used,
                                   source_type, repo_url)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    status = excluded.status,
                    duration_seconds = excluded.duration_seconds,
                    peak_rss_mb = excluded.peak_rss_mb,
                    files_scanned = excluded.files_scanned,
                    lines_scanned = excluded.lines_scanned,
                    ai_requests_made = excluded.ai_requests_made,
                    scanners_used = excluded.scanners_used,
                    source_type = excluded.source_type,
                    repo_url = excluded.repo_url
                """,
                (
                    report.scan_id,
                    report.target_path,
                    report.created_at.isoformat(),
                    report.status,
                    float(metrics.duration_seconds),
                    float(metrics.peak_rss_mb),
                    int(metrics.files_scanned),
                    int(metrics.lines_scanned),
                    int(metrics.ai_requests_made),
                    json.dumps(metrics.scanners_used),
                    getattr(report, "source_type", "local") or "local",
                    getattr(report, "repo_url", None),
                ),
            )
            connection.execute("DELETE FROM findings WHERE scan_id = ?", (report.scan_id,))
            for seq, finding in enumerate(report.findings):
                connection.execute(
                    """
                    INSERT INTO findings (finding_id, scan_id, seq, payload, file_path, start_line, severity,
                                          category, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding.finding_id,
                        report.scan_id,
                        seq,
                        finding.model_dump_json(),
                        finding.evidence.file_path,
                        int(finding.evidence.start_line),
                        finding.severity.value,
                        finding.category,
                        finding.source.value,
                    ),
                )

    def get_report(self, scan_id: str) -> ScanReport | None:
        with self.connect() as connection:
            scan = connection.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if scan is None:
                return None
            rows = connection.execute(
                "SELECT payload FROM findings WHERE scan_id = ? ORDER BY seq ASC", (scan_id,)
            ).fetchall()
        findings = [UnifiedFinding.model_validate_json(row["payload"]) for row in rows]
        return ScanReport(
            scan_id=scan["scan_id"],
            target_path=scan["target_path"],
            created_at=datetime.fromisoformat(scan["created_at"]),
            status=scan["status"],
            metrics=ScanMetrics(
                duration_seconds=float(scan["duration_seconds"]),
                peak_rss_mb=float(scan["peak_rss_mb"]),
                files_scanned=int(scan["files_scanned"]),
                lines_scanned=int(scan["lines_scanned"]),
                ai_requests_made=int(scan["ai_requests_made"]),
                scanners_used=json.loads(scan["scanners_used"] or "[]"),
            ),
            source_type=(scan["source_type"] or "local") if "source_type" in scan.keys() else "local",
            repo_url=scan["repo_url"] if "repo_url" in scan.keys() else None,
            findings=findings,
        )

    def list_scans(self, limit: int = 50) -> list[ScanSummary]:
        limit = max(1, min(int(limit), 500))
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT s.*,
                       COUNT(f.finding_id) AS total,
                       SUM(CASE WHEN f.severity = 'critical' THEN 1 ELSE 0 END) AS critical,
                       SUM(CASE WHEN f.severity = 'high' THEN 1 ELSE 0 END) AS high,
                       SUM(CASE WHEN f.severity = 'medium' THEN 1 ELSE 0 END) AS medium,
                       SUM(CASE WHEN f.severity = 'low' THEN 1 ELSE 0 END) AS low,
                       SUM(CASE WHEN f.severity = 'info' THEN 1 ELSE 0 END) AS info
                FROM scans s
                LEFT JOIN findings f ON f.scan_id = s.scan_id
                GROUP BY s.scan_id
                ORDER BY s.created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        summaries: list[ScanSummary] = []
        for row in rows:
            summaries.append(
                ScanSummary(
                    scan_id=row["scan_id"],
                    target_path=row["target_path"],
                    created_at=datetime.fromisoformat(row["created_at"]),
                    status=row["status"],
                    total_findings=int(row["total"] or 0),
                    critical=int(row["critical"] or 0),
                    high=int(row["high"] or 0),
                    medium=int(row["medium"] or 0),
                    low=int(row["low"] or 0),
                    info=int(row["info"] or 0),
                    duration_seconds=float(row["duration_seconds"]),
                    peak_rss_mb=float(row["peak_rss_mb"]),
                )
            )
        return summaries

    def delete_scan(self, scan_id: str) -> None:
        with self.connect() as connection:
            connection.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            connection.execute("DELETE FROM patches WHERE scan_id = ?", (scan_id,))
            connection.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))

    # -- findings ----------------------------------------------------------
    def get_finding(self, finding_id: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT f.payload, f.scan_id, s.target_path FROM findings f "
                "JOIN scans s ON s.scan_id = f.scan_id WHERE f.finding_id = ? "
                "ORDER BY s.created_at DESC LIMIT 1",
                (finding_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "finding": UnifiedFinding.model_validate_json(row["payload"]),
            "scan_id": row["scan_id"],
            "target_path": row["target_path"],
        }

    def update_finding(self, finding: UnifiedFinding, scan_id: str | None = None) -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE findings SET payload = ?, severity = ?, category = ?, source = ?, file_path = ?, "
                "start_line = ? WHERE finding_id = ? AND scan_id = COALESCE(?, scan_id)",
                (
                    finding.model_dump_json(),
                    finding.severity.value,
                    finding.category,
                    finding.source.value,
                    finding.evidence.file_path,
                    int(finding.evidence.start_line),
                    finding.finding_id,
                    scan_id,
                ),
            )

    # -- patches -----------------------------------------------------------
    def save_patch(self, patch: PatchProposal, scan_id: str) -> None:
        now = _utc_now()
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO patches (patch_id, finding_id, scan_id, file_path, unified_diff, generator,
                                     status, validation_summary, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(patch_id) DO UPDATE SET
                    status = excluded.status,
                    validation_summary = excluded.validation_summary,
                    updated_at = excluded.updated_at
                """,
                (
                    patch.patch_id,
                    patch.finding_id,
                    scan_id,
                    patch.file_path,
                    patch.unified_diff,
                    patch.generator,
                    patch.status,
                    patch.validation_summary,
                    now,
                    now,
                ),
            )

    def get_patch(self, patch_id: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM patches WHERE patch_id = ?", (patch_id,)).fetchone()
        if row is None:
            return None
        return dict(row)

    def list_patches_for_scan(self, scan_id: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM patches WHERE scan_id = ? ORDER BY created_at DESC", (scan_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def update_patch(
        self, patch_id: str, status: str, validation_summary: str | None = None, finding_id: str | None = None
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE patches SET status = ?, validation_summary = COALESCE(?, validation_summary), "
                "updated_at = ? WHERE patch_id = ?",
                (status, validation_summary, _utc_now(), patch_id),
            )
        if finding_id:
            stored = self.get_finding(finding_id)
            patch_row = self.get_patch(patch_id)
            if stored is not None and patch_row is not None:
                finding: UnifiedFinding = stored["finding"]
                if finding.patch_proposal is None:
                    proposal = PatchProposal(
                        patch_id=patch_row["patch_id"],
                        finding_id=patch_row["finding_id"],
                        file_path=patch_row["file_path"],
                        unified_diff=patch_row["unified_diff"],
                        generator=patch_row["generator"],
                        status=patch_row["status"],
                        validation_summary=patch_row["validation_summary"],
                    )
                else:
                    proposal = finding.patch_proposal.model_copy(
                        update={"status": status, "validation_summary": validation_summary}
                    )
                self.update_finding(
                    finding.model_copy(update={"patch_proposal": proposal}), scan_id=stored["scan_id"]
                )

    # -- verified feedback (Improve engine) --------------------------------
    def save_feedback(self, feedback) -> None:
        """Insert or update one developer verdict, keyed by ``feedback_id``."""
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO verified_feedback (feedback_id, finding_id, fingerprint, pillar, category,
                                               rule_id, features_json, verdict, developer_note, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(feedback_id) DO UPDATE SET
                    verdict = excluded.verdict,
                    features_json = excluded.features_json,
                    developer_note = excluded.developer_note,
                    created_at = excluded.created_at
                """,
                (
                    feedback.feedback_id,
                    feedback.finding_id,
                    feedback.fingerprint,
                    feedback.pillar,
                    feedback.category,
                    feedback.rule_id,
                    json.dumps(feedback.features, sort_keys=True),
                    feedback.verdict,
                    feedback.developer_note[:2000],
                    feedback.created_at.isoformat(),
                ),
            )

    def feedback_rows(
        self,
        *,
        fingerprint: str | None = None,
        pillar: str | None = None,
        limit: int = 500,
    ) -> list[dict]:
        query = "SELECT * FROM verified_feedback WHERE 1 = 1"
        params: list[object] = []
        if fingerprint is not None:
            query += " AND fingerprint = ?"
            params.append(fingerprint)
        if pillar is not None:
            query += " AND pillar = ?"
            params.append(pillar)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 5000)))
        with self.connect() as connection:
            rows = connection.execute(query, tuple(params)).fetchall()
        results: list[dict] = []
        for row in rows:
            item = dict(row)
            try:
                item["features"] = json.loads(item.pop("features_json") or "{}")
            except json.JSONDecodeError:
                item["features"] = {}
            results.append(item)
        return results

    def feedback_stats(self) -> dict:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN verdict = 'confirmed_vulnerability' THEN 1 ELSE 0 END) AS confirmed_vulnerability,
                       SUM(CASE WHEN verdict = 'confirmed_hallucination' THEN 1 ELSE 0 END) AS confirmed_hallucination,
                       SUM(CASE WHEN verdict = 'false_positive' THEN 1 ELSE 0 END) AS false_positive,
                       SUM(CASE WHEN verdict = 'accepted_risk' THEN 1 ELSE 0 END) AS accepted_risk,
                       SUM(CASE WHEN pillar = 'protect' THEN 1 ELSE 0 END) AS protect,
                       SUM(CASE WHEN pillar = 'verify' THEN 1 ELSE 0 END) AS verify,
                       COUNT(DISTINCT fingerprint) AS distinct_fingerprints,
                       MAX(created_at) AS last_recorded_at
                FROM verified_feedback
                """
            ).fetchone()
        stats = {key: row[key] for key in row.keys()} if row is not None else {}
        for key in (
            "total",
            "confirmed_vulnerability",
            "confirmed_hallucination",
            "false_positive",
            "accepted_risk",
            "protect",
            "verify",
            "distinct_fingerprints",
        ):
            stats[key] = int(stats.get(key) or 0)
        last = stats.get("last_recorded_at")
        stats["last_recorded_at"] = last
        return stats

    # -- guardian events ---------------------------------------------------
    def save_guardian_event(self, event) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO guardian_events (event_id, session_id, agent, hook, tool_name, target_file,
                                             decision, risk_level, reason, evidence_json, findings_count,
                                             latency_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_id) DO NOTHING
                """,
                (
                    event.event_id,
                    event.session_id,
                    event.agent,
                    event.hook,
                    event.tool_name,
                    event.target_file,
                    event.decision,
                    event.risk_level,
                    event.reason[:2000],
                    json.dumps(event.evidence),
                    int(event.findings_count),
                    float(getattr(event, "latency_ms", 0.0) or 0.0),
                    event.created_at.isoformat(),
                ),
            )

    def list_guardian_events(self, limit: int = 50, decision: str | None = None) -> list[dict]:
        query = "SELECT * FROM guardian_events"
        params: list[object] = []
        if decision:
            query += " WHERE decision = ?"
            params.append(decision)
        query += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self.connect() as connection:
            rows = connection.execute(query, tuple(params)).fetchall()
        events: list[dict] = []
        for row in rows:
            item = dict(row)
            try:
                item["evidence"] = json.loads(item.pop("evidence_json") or "[]")
            except json.JSONDecodeError:
                item["evidence"] = []
            events.append(item)
        return events

    # -- validation logs ---------------------------------------------------

    # -- vibe checkpoints --------------------------------------------------
    def save_checkpoint(self, record: dict) -> None:
        """Persist checkpoint metadata; the snapshot itself stays on disk."""
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO checkpoints (checkpoint_id, workspace_path, label, file_count, total_bytes,
                                         snapshot_path, manifest_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(checkpoint_id) DO UPDATE SET
                    label = excluded.label,
                    file_count = excluded.file_count,
                    total_bytes = excluded.total_bytes,
                    snapshot_path = excluded.snapshot_path,
                    manifest_json = excluded.manifest_json
                """,
                (
                    record["checkpoint_id"],
                    record["workspace_path"],
                    record.get("label", ""),
                    int(record.get("file_count", 0)),
                    int(record.get("total_bytes", 0)),
                    record["snapshot_path"],
                    json.dumps(record.get("manifest", [])),
                    record["created_at"],
                ),
            )

    def list_checkpoints(self, workspace_path: str | None = None, limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        sql = "SELECT * FROM checkpoints"
        params: list[object] = []
        if workspace_path:
            sql += " WHERE workspace_path = ?"
            params.append(workspace_path)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self.connect() as connection:
            rows = connection.execute(sql, tuple(params)).fetchall()
        return [self._checkpoint_row(row) for row in rows]

    def get_checkpoint(self, checkpoint_id: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM checkpoints WHERE checkpoint_id = ?", (checkpoint_id,)
            ).fetchone()
        return self._checkpoint_row(row) if row is not None else None

    @staticmethod
    def _checkpoint_row(row) -> dict:
        return {
            "checkpoint_id": row["checkpoint_id"],
            "workspace_path": row["workspace_path"],
            "label": row["label"],
            "file_count": int(row["file_count"]),
            "total_bytes": int(row["total_bytes"]),
            "snapshot_path": row["snapshot_path"],
            "manifest": json.loads(row["manifest_json"] or "[]"),
            "created_at": row["created_at"],
        }

    # -- BYOK settings (never stores the key itself) ------------------------
    def save_ai_settings(self, provider: str, model: str, key_last4: str | None) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO ai_settings (id, provider, model, key_last4, updated_at)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    provider = excluded.provider,
                    model = excluded.model,
                    key_last4 = excluded.key_last4,
                    updated_at = excluded.updated_at
                """,
                (provider, model, key_last4, _utc_now()),
            )

    def get_ai_settings(self) -> dict | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM ai_settings WHERE id = 1").fetchone()
        if row is None:
            return None
        return {
            "provider": row["provider"],
            "model": row["model"],
            "key_last4": row["key_last4"],
            "updated_at": row["updated_at"],
        }

    def log_validation(self, patch_id: str, stage: str, ok: bool, detail: str = "") -> None:
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO validation_logs (patch_id, stage, ok, detail, created_at) VALUES (?, ?, ?, ?, ?)",
                (patch_id, stage, 1 if ok else 0, detail[:4000], _utc_now()),
            )

    def get_validation_logs(self, patch_id: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT stage, ok, detail, created_at FROM validation_logs WHERE patch_id = ? ORDER BY id ASC",
                (patch_id,),
            ).fetchall()
        return [
            {"stage": row["stage"], "ok": bool(row["ok"]), "detail": row["detail"], "created_at": row["created_at"]}
            for row in rows
        ]
