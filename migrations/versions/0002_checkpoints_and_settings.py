"""Checkpoints, BYOK settings and scan provenance.

Revision 0002 is intentionally additive and idempotent: ``0001`` executes the live
``SCHEMA`` constant, which already contains these tables for a *fresh* database.
Running this revision against such a database is therefore a no-op, while an
existing database created before this change gets the new columns and tables.
"""

from alembic import op
import sqlalchemy as sa

revision = "0002_checkpoints_and_settings"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def _columns(table: str) -> set[str]:
    inspector = sa.inspect(op.get_bind())
    if table not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns(table)}


def upgrade() -> None:
    """Add checkpoint + AI settings tables and scan provenance columns."""
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS checkpoints (
            checkpoint_id TEXT PRIMARY KEY,
            workspace_path TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            file_count INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            snapshot_path TEXT NOT NULL,
            manifest_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL
        )
        """
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_checkpoints_workspace "
        "ON checkpoints (workspace_path, created_at DESC)"
    )
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            key_last4 TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )

    scan_columns = _columns("scans")
    if scan_columns:
        if "source_type" not in scan_columns:
            with op.batch_alter_table("scans") as batch:
                batch.add_column(
                    sa.Column("source_type", sa.Text(), nullable=False, server_default="local")
                )
        if "repo_url" not in scan_columns:
            with op.batch_alter_table("scans") as batch:
                batch.add_column(sa.Column("repo_url", sa.Text(), nullable=True))


def downgrade() -> None:
    """Drop the 0002 additions, leaving the baseline schema intact."""
    scan_columns = _columns("scans")
    if scan_columns:
        if "repo_url" in scan_columns:
            with op.batch_alter_table("scans") as batch:
                batch.drop_column("repo_url")
        if "source_type" in scan_columns:
            with op.batch_alter_table("scans") as batch:
                batch.drop_column("source_type")
    op.execute("DROP TABLE IF EXISTS ai_settings")
    op.execute("DROP TABLE IF EXISTS checkpoints")
