"""
CyberSentinel — SQLite Persistence Configuration

Validated configuration parameters for SQLite database connection,
journal mode, timeouts, and foreign key enforcement.
"""

from pydantic import BaseModel, Field, model_validator


class PersistenceConfig(BaseModel):
    """Configuration settings for SQLite database management.

    Attributes:
        db_path: Path to SQLite database file or ':memory:' for transient in-memory store.
        timeout: Connection timeout in seconds before raising sqlite3.OperationalError.
        journal_mode: SQLite journal mode (e.g. WAL for concurrent readers/writers, MEMORY for RAM DBs).
        synchronous: SQLite synchronous disk write mode (NORMAL, FULL, OFF).
        foreign_keys: Whether to enforce foreign key constraints (PRAGMA foreign_keys = ON).
        auto_init_schema: Whether to automatically run schema creation and version migrations on connect.
    """

    db_path: str = Field(default="data/cybersentinel.db")
    timeout: float = Field(default=30.0, ge=0.1, le=300.0)
    journal_mode: str = Field(default="WAL")
    synchronous: str = Field(default="NORMAL")
    foreign_keys: bool = True
    auto_init_schema: bool = True

    @model_validator(mode="after")
    def validate_settings(self) -> "PersistenceConfig":
        valid_journals = {"WAL", "DELETE", "TRUNCATE", "MEMORY", "OFF"}
        if self.journal_mode.upper() not in valid_journals:
            raise ValueError(
                f"Invalid journal_mode '{self.journal_mode}'. Must be one of {sorted(valid_journals)}"
            )
        valid_sync = {"NORMAL", "FULL", "OFF", "EXTRA"}
        if self.synchronous.upper() not in valid_sync:
            raise ValueError(
                f"Invalid synchronous mode '{self.synchronous}'. Must be one of {sorted(valid_sync)}"
            )
        return self

    @property
    def is_memory(self) -> bool:
        """Whether the configured database is an in-memory database."""
        return self.db_path == ":memory:" or self.db_path.startswith("file::memory:")

    @classmethod
    def in_memory(cls) -> "PersistenceConfig":
        """Factory for isolated in-memory test databases."""
        return cls(db_path=":memory:", journal_mode="MEMORY", synchronous="OFF")

    model_config = {"frozen": True}

