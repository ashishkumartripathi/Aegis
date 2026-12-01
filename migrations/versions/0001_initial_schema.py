"""Initial baseline schema migration for CodeGuard AI SQLite storage."""

from alembic import op
from backend.storage.database import SCHEMA

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Apply baseline CodeGuard AI tables and indexes."""
    conn = op.get_bind()
    conn.exec_driver_sql(SCHEMA)


def downgrade() -> None:
    """Drop baseline CodeGuard AI tables."""
    for table in ("guardian_events", "agent_runs", "patches", "findings", "scans", "meta"):
        op.execute(f"DROP TABLE IF EXISTS {table}")