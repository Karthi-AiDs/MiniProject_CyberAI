"""
CyberSentinel — Event Repository

Persistence operations for RuntimeEvent models, supporting atomic batching,
idempotent deduplication, and filtered deterministic queries.
"""

from datetime import datetime
import sqlite3

from app.common.enums import EventStatus
from app.models.event import RuntimeEvent
from app.persistence.database import DatabaseManager
from app.persistence.errors import RecordConflictError
from app.persistence.repositories.base import BaseRepository


class EventRepository(BaseRepository):
    """Repository for persisting and querying RuntimeEvent objects."""

    def __init__(self, db: DatabaseManager) -> None:
        super().__init__(db)

    def _save_single(
        self, cursor: sqlite3.Cursor, event: RuntimeEvent
    ) -> RuntimeEvent:
        """Internal helper to insert or idempotently verify an event using an active cursor."""
        raw_payload = self._serialize(event)
        iso_timestamp = self._to_iso(event.timestamp)

        cursor.execute(
            "SELECT raw_payload FROM runtime_events WHERE event_id = ?",
            (event.event_id,),
        )
        row = cursor.fetchone()

        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return self._deserialize(RuntimeEvent, existing_payload)
            raise RecordConflictError(
                f"RuntimeEvent with event_id '{event.event_id}' already exists with conflicting data."
            )

        cursor.execute(
            """
            INSERT INTO runtime_events (
                event_id, timestamp, source_id, target_id,
                source_type, target_type, action, permission,
                resource_id, status, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                iso_timestamp,
                event.source_id,
                event.target_id,
                event.source_type.value,
                event.target_type.value,
                event.action,
                event.permission,
                event.resource_id,
                event.status.value,
                raw_payload,
            ),
        )
        return self._deserialize(RuntimeEvent, raw_payload)

    def save(
        self, event: RuntimeEvent, cursor: sqlite3.Cursor | None = None
    ) -> RuntimeEvent:
        """Persist a single RuntimeEvent idempotently.

        Raises:
            RecordConflictError: If a conflicting record with the same event_id exists.
        """
        if cursor is not None:
            return self._save_single(cursor, event)
        with self.db.transaction() as cur:
            return self._save_single(cur, event)

    def save_batch(
        self, events: list[RuntimeEvent], cursor: sqlite3.Cursor | None = None
    ) -> list[RuntimeEvent]:
        """Persist a batch of RuntimeEvent objects atomically in a single transaction.

        If any insertion fails or internal conflict is detected, the entire batch rolls back.

        Raises:
            RecordConflictError: If internal or database-level conflicting records are detected.
        """
        if not events:
            return []

        # Check for internal duplicate conflicts within the batch
        seen_events: dict[str, RuntimeEvent] = {}
        unique_events: list[RuntimeEvent] = []

        for ev in events:
            if ev.event_id in seen_events:
                existing_ev = seen_events[ev.event_id]
                raw1 = self._serialize(existing_ev)
                raw2 = self._serialize(ev)
                if not self._payloads_match(raw1, raw2):
                    raise RecordConflictError(
                        f"Batch contains conflicting RuntimeEvents with identical event_id '{ev.event_id}'."
                    )
                # Duplicate is identical, omit from second insertion
                continue
            seen_events[ev.event_id] = ev
            unique_events.append(ev)

        if cursor is not None:
            return [self._save_single(cursor, ev) for ev in unique_events]
        with self.db.transaction() as cur:
            return [self._save_single(cur, ev) for ev in unique_events]

    def get_by_id(self, event_id: str) -> RuntimeEvent | None:
        """Retrieve a RuntimeEvent by its unique ID. Returns None if not found."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT raw_payload FROM runtime_events WHERE event_id = ?",
                    (event_id,),
                )
                row = cursor.fetchone()
                if not row:
                    return None
                return self._deserialize(RuntimeEvent, row["raw_payload"])
            finally:
                cursor.close()

    def list_events(
        self,
        source_id: str | None = None,
        target_id: str | None = None,
        action: str | None = None,
        status: EventStatus | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[RuntimeEvent]:
        """Query events with optional filtering, returned in deterministic order."""
        conditions: list[str] = []
        params: list[object] = []

        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)
        if target_id:
            conditions.append("target_id = ?")
            params.append(target_id)
        if action:
            conditions.append("action = ?")
            params.append(action)
        if status:
            conditions.append("status = ?")
            params.append(status.value)
        if start_time:
            conditions.append("timestamp >= ?")
            params.append(self._to_iso(start_time))
        if end_time:
            conditions.append("timestamp <= ?")
            params.append(self._to_iso(end_time))

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"""
            SELECT raw_payload FROM runtime_events
            {where_clause}
            ORDER BY timestamp ASC, event_id ASC
            LIMIT ? OFFSET ?
        """
        params.extend([max(1, limit), max(0, offset)])

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [
                    self._deserialize(RuntimeEvent, row["raw_payload"])
                    for row in rows
                ]
            finally:
                cursor.close()

    def count(self, source_id: str | None = None) -> int:
        """Return the total number of stored events matching the filter."""
        conditions: list[str] = []
        params: list[object] = []
        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT COUNT(*) FROM runtime_events {where_clause}"

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                row = cursor.fetchone()
                return int(row[0]) if row else 0
            finally:
                cursor.close()

