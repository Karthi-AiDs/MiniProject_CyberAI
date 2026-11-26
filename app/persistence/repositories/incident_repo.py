"""
CyberSentinel — Incident Repository

Persistence operations for Incident and CorrelatedIncident models, supporting
junction table mapping, status updates, and relationship queries.
"""

from datetime import datetime, timezone
import json
import sqlite3
from typing import cast

from app.common.enums import AuditAction, IncidentStatus, RiskLevel
from app.incidents.models import CorrelatedIncident
from app.models.audit import AuditRecord
from app.models.incident import Incident
from app.persistence.database import DatabaseManager
from app.persistence.errors import RecordConflictError, RecordNotFoundError
from app.persistence.repositories.audit_repo import AuditRepository
from app.persistence.repositories.base import BaseRepository


class IncidentRepository(BaseRepository):
    """Repository for persisting and querying Incident and CorrelatedIncident models."""

    def __init__(self, db: DatabaseManager) -> None:
        super().__init__(db)

    def _deserialize_incident(self, raw_json: str) -> CorrelatedIncident | Incident:
        """Dynamically reconstruct as CorrelatedIncident if enriched fields are present, else Incident."""
        try:
            data = json.loads(raw_json)
            if "timeline" in data or "signal_ids" in data or "first_seen" in data:
                return self._deserialize(CorrelatedIncident, raw_json)
            return self._deserialize(Incident, raw_json)
        except Exception:
            return self._deserialize(Incident, raw_json)

    def _save_single(
        self, cursor: sqlite3.Cursor, incident: Incident | CorrelatedIncident
    ) -> Incident | CorrelatedIncident:
        raw_payload = self._serialize(incident)
        created_iso = self._to_iso(incident.created_at)
        updated_iso = self._to_iso(incident.updated_at)

        # Correlated fields or fallback
        first_seen_iso = (
            self._to_iso(getattr(incident, "first_seen"))
            if hasattr(incident, "first_seen")
            else created_iso
        )
        last_seen_iso = (
            self._to_iso(getattr(incident, "last_seen"))
            if hasattr(incident, "last_seen")
            else updated_iso
        )
        risk_assessment_id = getattr(incident, "risk_assessment_id", None)

        cursor.execute(
            "SELECT raw_payload FROM incidents WHERE incident_id = ?",
            (incident.incident_id,),
        )
        row = cursor.fetchone()

        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return self._deserialize_incident(existing_payload)
            raise RecordConflictError(
                f"Incident with incident_id '{incident.incident_id}' already exists with conflicting data."
            )

        cursor.execute(
            """
            INSERT INTO incidents (
                incident_id, severity, status, source_id, target_id,
                risk_score, blast_radius_score, detection_reason,
                containment_status, first_seen, last_seen, created_at,
                updated_at, resolution, risk_assessment_id, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident.incident_id,
                incident.severity.value,
                incident.status.value,
                incident.source_id,
                incident.target_id,
                incident.risk_score,
                incident.blast_radius_score,
                incident.detection_reason,
                incident.containment_status,
                first_seen_iso,
                last_seen_iso,
                created_iso,
                updated_iso,
                incident.resolution,
                risk_assessment_id,
                raw_payload,
            ),
        )

        # Populate junction tables
        # 1. Signals
        sig_ids = set()
        if hasattr(incident, "signal_ids"):
            sig_ids.update(getattr(incident, "signal_ids"))
        if hasattr(incident, "signals"):
            for s in getattr(incident, "signals"):
                sig_ids.add(s.signal_id)

        for sig_id in sorted(sig_ids):
            cursor.execute(
                "INSERT OR IGNORE INTO incident_signals (incident_id, signal_id) VALUES (?, ?)",
                (incident.incident_id, sig_id),
            )

        # 2. Events
        ev_ids = set(incident.event_ids)
        for ev_id in sorted(ev_ids):
            cursor.execute(
                "INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)",
                (incident.incident_id, ev_id),
            )

        # 3. Containment recommendation references
        rec_refs = set()
        if hasattr(incident, "containment_recommendation_ids"):
            rec_refs.update(getattr(incident, "containment_recommendation_ids"))
        for rec_ref in sorted(rec_refs):
            cursor.execute(
                "INSERT OR IGNORE INTO incident_containment_refs (incident_id, recommendation_ref) VALUES (?, ?)",
                (incident.incident_id, rec_ref),
            )

        return self._deserialize_incident(raw_payload)

    def save(
        self,
        incident: Incident | CorrelatedIncident,
        cursor: sqlite3.Cursor | None = None,
    ) -> Incident | CorrelatedIncident:
        """Persist an Incident or CorrelatedIncident idempotently.

        Raises:
            RecordConflictError: If a conflicting record with the same incident_id exists.
        """
        if cursor is not None:
            return self._save_single(cursor, incident)
        with self.db.transaction() as cur:
            return self._save_single(cur, incident)

    def save_batch(
        self,
        incidents: list[Incident | CorrelatedIncident],
        cursor: sqlite3.Cursor | None = None,
    ) -> list[Incident | CorrelatedIncident]:
        """Persist a batch of incidents atomically in a single transaction.

        If any insertion fails or conflict is detected, the entire batch rolls back.
        """
        if not incidents:
            return []

        seen_incidents: dict[str, Incident | CorrelatedIncident] = {}
        unique_incidents: list[Incident | CorrelatedIncident] = []

        for inc in incidents:
            if inc.incident_id in seen_incidents:
                existing_inc = seen_incidents[inc.incident_id]
                raw1 = self._serialize(existing_inc)
                raw2 = self._serialize(inc)
                if not self._payloads_match(raw1, raw2):
                    raise RecordConflictError(
                        f"Batch contains conflicting Incidents with identical incident_id '{inc.incident_id}'."
                    )
                continue
            seen_incidents[inc.incident_id] = inc
            unique_incidents.append(inc)

        if cursor is not None:
            return [self._save_single(cursor, inc) for inc in unique_incidents]
        with self.db.transaction() as cur:
            return [self._save_single(cur, inc) for inc in unique_incidents]

    def get_by_id(self, incident_id: str) -> Incident | CorrelatedIncident | None:
        """Retrieve an incident by ID. Reconstructs CorrelatedIncident or Incident."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT raw_payload FROM incidents WHERE incident_id = ?",
                    (incident_id,),
                )
                row = cursor.fetchone()
                if not row:
                    return None
                return self._deserialize_incident(row["raw_payload"])
            finally:
                cursor.close()

    def update_status(
        self,
        incident_id: str,
        status: IncidentStatus,
        resolution: str | None = None,
        *,
        actor_origin: str = "system:incident-repository",
        audit_metadata: dict[str, str] | None = None,
    ) -> Incident | CorrelatedIncident:
        """Update an existing incident's lifecycle status and resolution atomically with audit.

        No-op updates (unchanged status and unchanged resolution) return the existing
        incident without mutating updated_at or appending a misleading audit record.

        Raises:
            RecordNotFoundError: If the incident does not exist.
        """
        with self.db.transaction() as cursor:
            cursor.execute(
                "SELECT raw_payload FROM incidents WHERE incident_id = ?",
                (incident_id,),
            )
            row = cursor.fetchone()
            if not row:
                raise RecordNotFoundError(
                    f"Cannot update non-existent incident '{incident_id}'."
                )

            current_obj = self._deserialize_incident(row["raw_payload"])
            effective_resolution = (
                resolution if resolution is not None else current_obj.resolution
            )

            # Explicit no-op idempotence: do not mutate updated_at or emit fake transition audit
            if (
                current_obj.status == status
                and effective_resolution == current_obj.resolution
            ):
                return current_obj

            now_dt = datetime.now(timezone.utc)
            now_iso = self._to_iso(now_dt)

            before_state = {
                "status": current_obj.status.value,
                "resolution": current_obj.resolution,
                "updated_at": self._to_iso(current_obj.updated_at),
            }
            after_state = {
                "status": status.value,
                "resolution": effective_resolution,
                "updated_at": now_iso,
            }

            # Update model dictionary and reserialize + validate before writing
            data = json.loads(row["raw_payload"])
            data["status"] = status.value
            if resolution is not None:
                data["resolution"] = resolution
            data["updated_at"] = now_iso

            updated_raw = json.dumps(data, sort_keys=True)
            updated_obj = self._deserialize_incident(updated_raw)

            cursor.execute(
                """
                UPDATE incidents
                SET status = ?, resolution = COALESCE(?, resolution), updated_at = ?, raw_payload = ?
                WHERE incident_id = ?
                """,
                (status.value, resolution, now_iso, updated_raw, incident_id),
            )

            meta: dict[str, str] = {
                "event_type": "incident_lifecycle_transition",
                "origin": actor_origin,
            }
            if audit_metadata:
                meta.update(audit_metadata)

            audit_record = AuditRecord(
                timestamp=now_dt,
                actor_id=actor_origin,
                action=AuditAction.INCIDENT_UPDATED,
                entity_type="incident",
                entity_id=incident_id,
                before=before_state,
                after=after_state,
                metadata=meta,
            )
            AuditRepository(self.db).save(audit_record, cursor=cursor)

            return updated_obj

    def list_incidents(
        self,
        status: IncidentStatus | None = None,
        severity: RiskLevel | None = None,
        source_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Incident | CorrelatedIncident]:
        """Query incidents with optional filtering, returned in deterministic order."""
        conditions: list[str] = []
        params: list[object] = []

        if status:
            conditions.append("status = ?")
            params.append(status.value)
        if severity:
            conditions.append("severity = ?")
            params.append(severity.value)
        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"""
            SELECT raw_payload FROM incidents
            {where_clause}
            ORDER BY created_at DESC, incident_id ASC
            LIMIT ? OFFSET ?
        """
        params.extend([max(1, limit), max(0, offset)])

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [
                    self._deserialize_incident(row["raw_payload"])
                    for row in rows
                ]
            finally:
                cursor.close()

    def list_by_signal_id(self, signal_id: str) -> list[Incident | CorrelatedIncident]:
        """Find all incidents associated with a specific SecuritySignal ID."""
        query = """
            SELECT i.raw_payload
            FROM incidents i
            JOIN incident_signals s ON i.incident_id = s.incident_id
            WHERE s.signal_id = ?
            ORDER BY i.created_at DESC, i.incident_id ASC
        """
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, (signal_id,))
                rows = cursor.fetchall()
                return [
                    self._deserialize_incident(row["raw_payload"])
                    for row in rows
                ]
            finally:
                cursor.close()

    def list_by_event_id(self, event_id: str) -> list[Incident | CorrelatedIncident]:
        """Find all incidents associated with a specific RuntimeEvent ID."""
        query = """
            SELECT i.raw_payload
            FROM incidents i
            JOIN incident_events e ON i.incident_id = e.incident_id
            WHERE e.event_id = ?
            ORDER BY i.created_at DESC, i.incident_id ASC
        """
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, (event_id,))
                rows = cursor.fetchall()
                return [
                    self._deserialize_incident(row["raw_payload"])
                    for row in rows
                ]
            finally:
                cursor.close()

    def count(self, status: IncidentStatus | None = None) -> int:
        """Return the total number of stored incidents matching the status filter."""
        conditions: list[str] = []
        params: list[object] = []
        if status:
            conditions.append("status = ?")
            params.append(status.value)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT COUNT(*) FROM incidents {where_clause}"

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                row = cursor.fetchone()
                return int(row[0]) if row else 0
            finally:
                cursor.close()

