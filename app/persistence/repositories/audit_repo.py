"""
CyberSentinel — Audit Repository

Persistence operations for append-only AuditRecord models.
Enforces strict append-only semantics: no update or delete operations are exposed.
"""

from datetime import datetime
import sqlite3

from app.common.enums import AuditAction
from app.models.audit import AuditRecord
from app.persistence.database import DatabaseManager
from app.persistence.errors import RecordConflictError
from app.persistence.repositories.base import BaseRepository


class AuditRepository(BaseRepository):
    """Repository for persisting and querying immutable AuditRecord objects."""

    def __init__(self, db: DatabaseManager) -> None:
        super().__init__(db)

    def _save_single(self, cursor: sqlite3.Cursor, record: AuditRecord) -> AuditRecord:
        """Append a single AuditRecord using an existing transaction cursor."""
        raw_payload = self._serialize(record)
        iso_timestamp = self._to_iso(record.timestamp)

        cursor.execute(
            "SELECT raw_payload FROM audit_records WHERE audit_id = ?",
            (record.audit_id,),
        )
        row = cursor.fetchone()
        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return self._deserialize(AuditRecord, existing_payload)
            raise RecordConflictError(
                f"AuditRecord with audit_id '{record.audit_id}' already exists with conflicting data."
            )

        cursor.execute(
            """
            INSERT INTO audit_records (
                audit_id, timestamp, actor_id, action,
                entity_type, entity_id, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.audit_id,
                iso_timestamp,
                record.actor_id,
                record.action.value,
                record.entity_type,
                record.entity_id,
                raw_payload,
            ),
        )
        return self._deserialize(AuditRecord, raw_payload)

    def save(
        self,
        record: AuditRecord,
        cursor: sqlite3.Cursor | None = None,
    ) -> AuditRecord:
        """Append an AuditRecord idempotently.

        Strict append-only guarantee: cannot be updated or deleted.
        When cursor is provided, participates in the caller's transaction without
        opening a new connection or committing independently.
        """
        if cursor is not None:
            return self._save_single(cursor, record)
        with self.db.transaction() as cur:
            return self._save_single(cur, record)

    def get_by_id(self, audit_id: str) -> AuditRecord | None:
        """Retrieve an audit record by ID."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT raw_payload FROM audit_records WHERE audit_id = ?",
                    (audit_id,),
                )
                row = cursor.fetchone()
                return self._deserialize(AuditRecord, row["raw_payload"]) if row else None
            finally:
                cursor.close()

    def list_records(
        self,
        actor_id: str | None = None,
        entity_id: str | None = None,
        action: AuditAction | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditRecord]:
        """Query audit log entries with optional filters in deterministic chronological order."""
        conditions: list[str] = []
        params: list[object] = []

        if actor_id:
            conditions.append("actor_id = ?")
            params.append(actor_id)
        if entity_id:
            conditions.append("entity_id = ?")
            params.append(entity_id)
        if action:
            conditions.append("action = ?")
            params.append(action.value)
        if start_time:
            conditions.append("timestamp >= ?")
            params.append(self._to_iso(start_time))
        if end_time:
            conditions.append("timestamp <= ?")
            params.append(self._to_iso(end_time))

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"""
            SELECT raw_payload FROM audit_records
            {where_clause}
            ORDER BY timestamp ASC, audit_id ASC
            LIMIT ? OFFSET ?
        """
        params.extend([max(1, limit), max(0, offset)])

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [self._deserialize(AuditRecord, r["raw_payload"]) for r in rows]
            finally:
                cursor.close()

    def count(self, actor_id: str | None = None) -> int:
        """Return total count of audit records."""
        conditions: list[str] = []
        params: list[object] = []
        if actor_id:
            conditions.append("actor_id = ?")
            params.append(actor_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT COUNT(*) FROM audit_records {where_clause}"

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                row = cursor.fetchone()
                return int(row[0]) if row else 0
            finally:
                cursor.close()

