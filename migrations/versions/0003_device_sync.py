"""Cross-device sync: pairing codes, devices, change journal, approval gates.

Like ``0002`` this revision is additive and idempotent. ``0001`` executes the live
``SCHEMA`` constant, so a database created from scratch already has these tables
and this migration is a no-op; an older database gets them here.

The journal's ``seq`` column is the sync cursor. It has to be an
``AUTOINCREMENT`` primary key rather than a timestamp: a monotonic integer is the
only thing two devices can order reliably when one of them has been offline.
"""

from alembic import op
import sqlalchemy as sa

revision = "0003_device_sync"
down_revision = "0002_checkpoints_and_settings"
branch_labels = None
depends_on = None


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def upgrade() -> None:
    """Create the sync tables and their indexes."""
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS sync_pairing_codes (
            code TEXT PRIMARY KEY,
            secret TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT
        )
        """
    )
    op.execute(
        """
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
        )
        """
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_sync_devices_status "
        "ON sync_devices (status, paired_at DESC)"
    )
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS sync_changes (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            entity TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            op TEXT NOT NULL DEFAULT 'upsert',
            payload TEXT NOT NULL,
            origin_device TEXT NOT NULL,
            entity_updated_at TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_sync_changes_entity ON sync_changes (entity, entity_id)"
    )
    op.execute("CREATE INDEX IF NOT EXISTS idx_sync_changes_seq ON sync_changes (seq)")
    op.execute(
        """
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
        )
        """
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_approval_gates_status "
        "ON approval_gates (status, created_at DESC)"
    )


def downgrade() -> None:
    """Drop only what this revision created."""
    existing = _tables()
    for table in ("approval_gates", "sync_changes", "sync_devices", "sync_pairing_codes"):
        if table in existing:
            op.execute(f"DROP TABLE IF EXISTS {table}")
