"""Storage package."""

from backend.storage.database import Database, default_db_path

__all__ = ["Database", "default_db_path"]
