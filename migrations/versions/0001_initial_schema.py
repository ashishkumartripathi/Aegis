"""Initial baseline schema migration for CodeGuard AI SQLite storage."""

from alembic import op
from backend.storage.database import SCHEMA

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def _run_script(sql: str) -> None:
    """Execute a multi-statement SQLite script.

    ``exec_driver_sql`` forwards the whole string to the DBAPI, and sqlite3
    refuses anything containing more than one statement ("You can only execute
    one statement at a time"). The schema constant is a script, so it has to go
    through the connection's own ``executescript``.
    """
    bind = op.get_bind()
    connection = bind.connection
    dbapi = getattr(connection, "driver_connection", None) or getattr(connection, "connection", None)
    if dbapi is not None and hasattr(dbapi, "executescript"):
        dbapi.executescript(sql)
        return
    for statement in (part.strip() for part in sql.split(";")):
        if statement and not statement.startswith("--"):
            bind.exec_driver_sql(statement)


def upgrade() -> None:
    """Apply baseline CodeGuard AI tables and indexes."""
    _run_script(SCHEMA)


def downgrade() -> None:
    """Drop baseline CodeGuard AI tables."""
    for table in ("checkpoints", "ai_settings", "guardian_events", "agent_steps", "verified_feedback",
                  "agent_runs", "validation_logs", "patches", "findings", "scans", "meta"):
        op.execute(f"DROP TABLE IF EXISTS {table}")
