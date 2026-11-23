"""
CyberSentinel — Signal Repository

Persistence operations for SecuritySignal models, supporting atomic batching,
idempotent deduplication, and filtered deterministic queries.
"""

from datetime import datetime
import sqlite3

from app.common.enums import RiskLevel, SignalCategory
from app.models.signal import SecuritySignal
from app.persistence.database import DatabaseManager
from app.persistence.errors import RecordConflictError
from app.persistence.repositories.base import BaseRepository


class SignalRepository(BaseRepository):
    """Repository for persisting and querying SecuritySignal objects."""

    def __init__(self, db: DatabaseManager) -> None:
        super().__init__(db)

    def _extract_evidence_field(self, signal: SecuritySignal, field_name: str) -> str | None:
        val = signal.evidence.get(field_name)
        return str(val) if val is not None else None

    def _save_single(
        self, cursor: sqlite3.Cursor, signal: SecuritySignal
    ) -> SecuritySignal:
        """Internal helper to insert or idempotently verify a signal using an active cursor."""
        raw_payload = self._serialize(signal)
        iso_timestamp = self._to_iso(signal.timestamp)

        cursor.execute(
            "SELECT raw_payload FROM security_signals WHERE signal_id = ?",
            (signal.signal_id,),
        )
        row = cursor.fetchone()

        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return self._deserialize(SecuritySignal, existing_payload)
            raise RecordConflictError(
                f"SecuritySignal with signal_id '{signal.signal_id}' already exists with conflicting data."
            )

        event_id = self._extract_evidence_field(signal, "event_id")
        source_id = self._extract_evidence_field(signal, "source_id")
        target_id = self._extract_evidence_field(signal, "target_id")

        cursor.execute(
            """
            INSERT INTO security_signals (
                signal_id, rule_id, category, severity,
                score, description, timestamp, event_id,
                source_id, target_id, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                signal.signal_id,
                signal.rule_id,
                signal.category.value,
                signal.severity.value,
                signal.score,
                signal.description,
                iso_timestamp,
                event_id,
                source_id,
                target_id,
                raw_payload,
            ),
        )
        return self._deserialize(SecuritySignal, raw_payload)

    def save(
        self, signal: SecuritySignal, cursor: sqlite3.Cursor | None = None
    ) -> SecuritySignal:
        """Persist a single SecuritySignal idempotently.

        Raises:
            RecordConflictError: If a conflicting record with the same signal_id exists.
        """
        if cursor is not None:
            return self._save_single(cursor, signal)
        with self.db.transaction() as cur:
            return self._save_single(cur, signal)

    def save_batch(
        self, signals: list[SecuritySignal], cursor: sqlite3.Cursor | None = None
    ) -> list[SecuritySignal]:
        """Persist a batch of SecuritySignal objects atomically in a single transaction.

        If any insertion fails or internal conflict is detected, the entire batch rolls back.

        Raises:
            RecordConflictError: If internal or database-level conflicting records are detected.
        """
        if not signals:
            return []

        seen_signals: dict[str, SecuritySignal] = {}
        unique_signals: list[SecuritySignal] = []

        for sig in signals:
            if sig.signal_id in seen_signals:
                existing_sig = seen_signals[sig.signal_id]
                raw1 = self._serialize(existing_sig)
                raw2 = self._serialize(sig)
                if not self._payloads_match(raw1, raw2):
                    raise RecordConflictError(
                        f"Batch contains conflicting SecuritySignals with identical signal_id '{sig.signal_id}'."
                    )
                continue
            seen_signals[sig.signal_id] = sig
            unique_signals.append(sig)

        if cursor is not None:
            return [self._save_single(cursor, sig) for sig in unique_signals]
        with self.db.transaction() as cur:
            return [self._save_single(cur, sig) for sig in unique_signals]

    def get_by_id(self, signal_id: str) -> SecuritySignal | None:
        """Retrieve a SecuritySignal by its unique ID. Returns None if not found."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT raw_payload FROM security_signals WHERE signal_id = ?",
                    (signal_id,),
                )
                row = cursor.fetchone()
                if not row:
                    return None
                return self._deserialize(SecuritySignal, row["raw_payload"])
            finally:
                cursor.close()

    def list_signals(
        self,
        rule_id: str | None = None,
        category: SignalCategory | None = None,
        severity: RiskLevel | None = None,
        event_id: str | None = None,
        source_id: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[SecuritySignal]:
        """Query signals with optional filtering, returned in deterministic order."""
        conditions: list[str] = []
        params: list[object] = []

        if rule_id:
            conditions.append("rule_id = ?")
            params.append(rule_id)
        if category:
            conditions.append("category = ?")
            params.append(category.value)
        if severity:
            conditions.append("severity = ?")
            params.append(severity.value)
        if event_id:
            conditions.append("event_id = ?")
            params.append(event_id)
        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)
        if start_time:
            conditions.append("timestamp >= ?")
            params.append(self._to_iso(start_time))
        if end_time:
            conditions.append("timestamp <= ?")
            params.append(self._to_iso(end_time))

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"""
            SELECT raw_payload FROM security_signals
            {where_clause}
            ORDER BY timestamp ASC, signal_id ASC
            LIMIT ? OFFSET ?
        """
        params.extend([max(1, limit), max(0, offset)])

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [
                    self._deserialize(SecuritySignal, row["raw_payload"])
                    for row in rows
                ]
            finally:
                cursor.close()

    def count(self, rule_id: str | None = None) -> int:
        """Return the total number of stored signals matching the filter."""
        conditions: list[str] = []
        params: list[object] = []
        if rule_id:
            conditions.append("rule_id = ?")
            params.append(rule_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT COUNT(*) FROM security_signals {where_clause}"

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                row = cursor.fetchone()
                return int(row[0]) if row else 0
            finally:
                cursor.close()

