"""
CyberSentinel — SQLite Database Manager

Manages connection lifecycles, transaction contexts, PRAGMA settings,
foreign-key enforcement, and idempotent schema initialization.
"""

from contextlib import contextmanager
from pathlib import Path
import sqlite3
import threading
from typing import Generator

from app.persistence.config import PersistenceConfig
from app.persistence.errors import (
    DatabaseConnectionError,
    DatabaseInitializationError,
)
from app.persistence.schema import apply_migrations, get_current_schema_version


class DatabaseManager:
    """Manages SQLite connections, transactions, and schema lifecycles.

    Thread-safe and supports isolated file-based databases or shared in-memory stores.
    """

    def __init__(self, config: PersistenceConfig | None = None) -> None:
        self.config = config or PersistenceConfig()
        self._memory_conn: sqlite3.Connection | None = None
        self._closed: bool = False
        # Reentrant lock serializing shared in-memory connections/transactions across threads
        self._tx_lock = threading.RLock()
        self._init_lock = threading.RLock()

        if not self.config.is_memory:
            # Ensure parent directory exists for file databases
            db_file = Path(self.config.db_path)
            if db_file.parent and str(db_file.parent) != ".":
                db_file.parent.mkdir(parents=True, exist_ok=True)

        if self.config.auto_init_schema:
            self.initialize_schema()

    @property
    def is_closed(self) -> bool:
        return self._closed

    def _configure_connection(self, conn: sqlite3.Connection) -> None:
        """Apply required PRAGMA directives to a connection."""
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        try:
            # Timeout in milliseconds
            timeout_ms = int(self.config.timeout * 1000)
            cursor.execute(f"PRAGMA busy_timeout = {timeout_ms};")

            # Foreign key enforcement
            fk_state = "ON" if self.config.foreign_keys else "OFF"
            cursor.execute(f"PRAGMA foreign_keys = {fk_state};")

            # Journal mode & synchronous writes (not applicable to standard :memory: connections)
            if not self.config.is_memory:
                cursor.execute(f"PRAGMA journal_mode = {self.config.journal_mode.upper()};")
                cursor.execute(f"PRAGMA synchronous = {self.config.synchronous.upper()};")
        finally:
            cursor.close()

    def get_connection(self) -> sqlite3.Connection:
        """Get an active SQLite connection.

        For in-memory configurations, returns the persistent shared connection.
        For file databases, creates and configures a new connection.
        """
        if self.config.is_memory:
            with self._tx_lock:
                if self._closed:
                    raise DatabaseConnectionError(
                        "Cannot obtain connection: DatabaseManager has been closed."
                    )
                if self._memory_conn is None:
                    try:
                        conn = sqlite3.connect(
                            self.config.db_path,
                            timeout=self.config.timeout,
                            check_same_thread=False,
                        )
                        self._configure_connection(conn)
                        self._memory_conn = conn
                    except Exception as exc:
                        raise DatabaseConnectionError(
                            f"Failed to create in-memory database: {exc}"
                        ) from exc
                return self._memory_conn

        if self._closed:
            raise DatabaseConnectionError(
                "Cannot obtain connection: DatabaseManager has been closed."
            )

        try:
            conn = sqlite3.connect(
                self.config.db_path,
                timeout=self.config.timeout,
            )
            self._configure_connection(conn)
            return conn
        except Exception as exc:
            raise DatabaseConnectionError(
                f"Failed to connect to SQLite database at '{self.config.db_path}': {exc}"
            ) from exc

    @contextmanager
    def connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Context manager yielding a configured connection.

        Automatically closes ephemeral file connections on exit.
        Serializes access to shared in-memory connections via self._tx_lock.
        """
        if self.config.is_memory:
            with self._tx_lock:
                conn = self.get_connection()
                yield conn
            return

        conn = self.get_connection()
        try:
            yield conn
        finally:
            try:
                conn.close()
            except Exception:
                pass

    @contextmanager
    def transaction(
        self, conn: sqlite3.Connection | None = None
    ) -> Generator[sqlite3.Cursor, None, None]:
        """Context manager for executing operations within an atomic transaction.

        Uses BEGIN IMMEDIATE to serialize concurrent writers cleanly and avoid
        mid-transaction lock-upgrade failures. Commits on normal exit; rolls back
        on unhandled exceptions.
        """
        if conn is not None:
            if self.config.is_memory:
                with self._tx_lock:
                    if self._closed:
                        raise DatabaseConnectionError(
                            "Cannot start transaction: DatabaseManager has been closed."
                        )
                    cursor = conn.cursor()
                    try:
                        if not conn.in_transaction:
                            conn.execute("BEGIN IMMEDIATE")
                        yield cursor
                        conn.commit()
                    except Exception:
                        conn.rollback()
                        raise
                    finally:
                        cursor.close()
            else:
                cursor = conn.cursor()
                try:
                    if not conn.in_transaction:
                        conn.execute("BEGIN IMMEDIATE")
                    yield cursor
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    cursor.close()
        elif self.config.is_memory:
            with self._tx_lock:
                active_conn = self.get_connection()
                cursor = active_conn.cursor()
                try:
                    active_conn.execute("BEGIN IMMEDIATE")
                    yield cursor
                    active_conn.commit()
                except Exception:
                    active_conn.rollback()
                    raise
                finally:
                    cursor.close()
        else:
            with self.connection() as active_conn:
                cursor = active_conn.cursor()
                try:
                    active_conn.execute("BEGIN IMMEDIATE")
                    yield cursor
                    active_conn.commit()
                except Exception:
                    active_conn.rollback()
                    raise
                finally:
                    cursor.close()

    def initialize_schema(self) -> int:
        """Idempotently apply database schema and migrations.

        Returns:
            The current active schema version.
        """
        with self._init_lock:
            if self._closed:
                raise DatabaseInitializationError(
                    "Failed to initialize database schema: DatabaseManager has been closed."
                )
            try:
                with self.connection() as conn:
                    return apply_migrations(conn)
            except Exception as exc:
                raise DatabaseInitializationError(
                    f"Failed to initialize database schema: {exc}"
                ) from exc

    def get_schema_version(self) -> int:
        """Retrieve the current schema version from the database."""
        with self.connection() as conn:
            return get_current_schema_version(conn)

    def close(self) -> None:
        """Safely close and clean up active database connections."""
        with self._init_lock:
            with self._tx_lock:
                if self._closed:
                    return
                if self._memory_conn is not None:
                    try:
                        self._memory_conn.close()
                    except Exception:
                        pass
                    self._memory_conn = None
                self._closed = True

