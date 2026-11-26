"""
CyberSentinel — Analysis Result Repository

Persistence operations for Phase 8 (Attack Propagation), Phase 9 (Risk Assessment),
Phase 10 (Blast Radius), and Phase 11 (Selective Containment) results.
"""

from datetime import datetime, timezone
import hashlib
import json
import sqlite3
from uuid import uuid4

from app.blast_radius.models import BlastRadiusResult
from app.common.enums import RiskLevel
from app.containment.models import ContainmentPlan
from app.models.attack_path import AttackPath
from app.models.blast_radius import BlastRadius
from app.models.risk import RiskAssessment
from app.persistence.database import DatabaseManager
from app.persistence.errors import DeserializationError, RecordConflictError
from app.persistence.repositories.base import BaseRepository
from app.propagation.models import PropagationResult
from app.risk.models import RiskAssessmentResult


class AnalysisResultRepository(BaseRepository):
    """Repository for persisting and retrieving cross-phase analytical findings."""

    def __init__(self, db: DatabaseManager) -> None:
        super().__init__(db)

    # ─────────────────────────────────────────────────────────────────────────
    # Phase 8: Attack Paths
    # ─────────────────────────────────────────────────────────────────────────

    def _save_attack_path_single(
        self, cursor: sqlite3.Cursor, path: AttackPath
    ) -> AttackPath:
        raw_payload = self._serialize(path)

        cursor.execute(
            "SELECT raw_payload FROM attack_paths WHERE path_id = ?",
            (path.path_id,),
        )
        row = cursor.fetchone()
        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return self._deserialize(AttackPath, existing_payload)
            raise RecordConflictError(
                f"AttackPath with path_id '{path.path_id}' already exists with conflicting data."
            )

        cursor.execute(
            """
            INSERT INTO attack_paths (path_id, source_id, target_id, depth, risk, raw_payload)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (path.path_id, path.source_id, path.target_id, path.depth, path.risk, raw_payload),
        )
        return self._deserialize(AttackPath, raw_payload)

    def save_attack_path(
        self, path: AttackPath, cursor: sqlite3.Cursor | None = None
    ) -> AttackPath:
        """Persist a single AttackPath idempotently."""
        if cursor is not None:
            return self._save_attack_path_single(cursor, path)
        with self.db.transaction() as cur:
            return self._save_attack_path_single(cur, path)

    def save_attack_paths(
        self, paths: list[AttackPath], cursor: sqlite3.Cursor | None = None
    ) -> list[AttackPath]:
        """Persist a list of AttackPath objects atomically."""
        if not paths:
            return []

        seen: dict[str, AttackPath] = {}
        unique: list[AttackPath] = []
        for p in paths:
            if p.path_id in seen:
                r1 = self._serialize(seen[p.path_id])
                r2 = self._serialize(p)
                if not self._payloads_match(r1, r2):
                    raise RecordConflictError(
                        f"Batch contains conflicting AttackPaths with identical path_id '{p.path_id}'."
                    )
                continue
            seen[p.path_id] = p
            unique.append(p)

        if cursor is not None:
            return [self._save_attack_path_single(cursor, p) for p in unique]
        with self.db.transaction() as cur:
            return [self._save_attack_path_single(cur, p) for p in unique]

    def get_attack_path(self, path_id: str) -> AttackPath | None:
        """Retrieve an AttackPath by ID."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT raw_payload FROM attack_paths WHERE path_id = ?",
                    (path_id,),
                )
                row = cursor.fetchone()
                return self._deserialize(AttackPath, row["raw_payload"]) if row else None
            finally:
                cursor.close()

    def list_attack_paths(
        self,
        source_id: str | None = None,
        target_id: str | None = None,
        limit: int = 100,
    ) -> list[AttackPath]:
        """Query stored attack paths."""
        conditions: list[str] = []
        params: list[object] = []
        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)
        if target_id:
            conditions.append("target_id = ?")
            params.append(target_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT raw_payload FROM attack_paths {where_clause} ORDER BY risk DESC, depth ASC LIMIT ?"
        params.append(max(1, limit))

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [self._deserialize(AttackPath, r["raw_payload"]) for r in rows]
            finally:
                cursor.close()

    # ─────────────────────────────────────────────────────────────────────────
    # Phase 8: Propagation Results
    # ─────────────────────────────────────────────────────────────────────────

    def _generate_propagation_id(self, result: PropagationResult) -> str:
        """Derive a stable deterministic ID for a PropagationResult if not specified."""
        key = f"{result.source_id}:{result.target_id}:{result.mode.value}:{result.signal_id}:{result.event_id}:{len(result.paths)}"
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
        return f"prop-{digest}"

    def _save_propagation_single(
        self,
        cursor: sqlite3.Cursor,
        result: PropagationResult,
        result_id: str | None = None,
    ) -> str:
        stable_id = result_id or self._generate_propagation_id(result)
        raw_payload = self._serialize(result)
        now_iso = datetime.now(timezone.utc).isoformat()

        cursor.execute(
            "SELECT raw_payload FROM propagation_results WHERE result_id = ?",
            (stable_id,),
        )
        row = cursor.fetchone()
        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return stable_id
            raise RecordConflictError(
                f"PropagationResult with result_id '{stable_id}' already exists with conflicting data."
            )

        cursor.execute(
            """
            INSERT INTO propagation_results (
                result_id, source_id, target_id, mode,
                max_depth, signal_id, event_id, created_at, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                stable_id,
                result.source_id,
                result.target_id,
                result.mode.value,
                result.max_depth,
                result.signal_id,
                result.event_id,
                now_iso,
                raw_payload,
            ),
        )
        return stable_id

    def save_propagation(
        self,
        result: PropagationResult,
        result_id: str | None = None,
        cursor: sqlite3.Cursor | None = None,
    ) -> str:
        """Persist a PropagationResult idempotently and return its stable result_id."""
        if cursor is not None:
            return self._save_propagation_single(cursor, result, result_id)
        with self.db.transaction() as cur:
            return self._save_propagation_single(cur, result, result_id)

    def get_propagation(self, result_id: str) -> PropagationResult | None:
        """Retrieve a PropagationResult by its result_id."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT raw_payload FROM propagation_results WHERE result_id = ?",
                    (result_id,),
                )
                row = cursor.fetchone()
                return self._deserialize(PropagationResult, row["raw_payload"]) if row else None
            finally:
                cursor.close()

    def list_propagations(
        self, source_id: str | None = None, limit: int = 100
    ) -> list[tuple[str, PropagationResult]]:
        """List propagation results matching source_id, returned with their result IDs."""
        conditions: list[str] = []
        params: list[object] = []
        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT result_id, raw_payload FROM propagation_results {where_clause} ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, limit))

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [
                    (r["result_id"], self._deserialize(PropagationResult, r["raw_payload"]))
                    for r in rows
                ]
            finally:
                cursor.close()

    # ─────────────────────────────────────────────────────────────────────────
    # Phase 9: Risk Assessments
    # ─────────────────────────────────────────────────────────────────────────

    def _deserialize_risk(self, raw_json: str) -> RiskAssessmentResult | RiskAssessment:
        data = json.loads(raw_json)
        if "assessment_id" in data or "factors" in data or "explanation" in data:
            return self._deserialize(RiskAssessmentResult, raw_json)
        return self._deserialize(RiskAssessment, raw_json)

    def _save_risk_assessment_single(
        self,
        cursor: sqlite3.Cursor,
        risk: RiskAssessmentResult | RiskAssessment,
        assessment_id: str | None = None,
    ) -> str:
        stable_id = (
            assessment_id
            or getattr(risk, "assessment_id", None)
            or f"risk-{uuid4().hex[:12]}"
        )
        source_id = getattr(risk, "source_id", None)
        timestamp_dt = getattr(risk, "timestamp", datetime.now(timezone.utc))
        iso_timestamp = self._to_iso(timestamp_dt)
        raw_payload = self._serialize(risk)

        cursor.execute(
            "SELECT raw_payload FROM risk_assessments WHERE assessment_id = ?",
            (stable_id,),
        )
        row = cursor.fetchone()
        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return stable_id
            raise RecordConflictError(
                f"RiskAssessment with assessment_id '{stable_id}' already exists with conflicting data."
            )

        cursor.execute(
            """
            INSERT INTO risk_assessments (
                assessment_id, source_id, risk_score, risk_level, timestamp, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                stable_id,
                source_id,
                risk.risk_score,
                risk.risk_level.value,
                iso_timestamp,
                raw_payload,
            ),
        )
        return stable_id

    def save_risk_assessment(
        self,
        risk: RiskAssessmentResult | RiskAssessment,
        assessment_id: str | None = None,
        cursor: sqlite3.Cursor | None = None,
    ) -> str:
        """Persist a RiskAssessment or RiskAssessmentResult idempotently."""
        if cursor is not None:
            return self._save_risk_assessment_single(cursor, risk, assessment_id)
        with self.db.transaction() as cur:
            return self._save_risk_assessment_single(cur, risk, assessment_id)

    def get_risk_assessment(
        self, assessment_id: str
    ) -> RiskAssessmentResult | RiskAssessment | None:
        """Retrieve a RiskAssessment by ID."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT raw_payload FROM risk_assessments WHERE assessment_id = ?",
                    (assessment_id,),
                )
                row = cursor.fetchone()
                return self._deserialize_risk(row["raw_payload"]) if row else None
            finally:
                cursor.close()

    def list_risk_assessments(
        self,
        source_id: str | None = None,
        risk_level: RiskLevel | None = None,
        limit: int = 100,
    ) -> list[tuple[str, RiskAssessmentResult | RiskAssessment]]:
        """List risk assessments matching filters."""
        conditions: list[str] = []
        params: list[object] = []
        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)
        if risk_level:
            conditions.append("risk_level = ?")
            params.append(risk_level.value)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT assessment_id, raw_payload FROM risk_assessments {where_clause} ORDER BY timestamp DESC LIMIT ?"
        params.append(max(1, limit))

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [
                    (r["assessment_id"], self._deserialize_risk(r["raw_payload"]))
                    for r in rows
                ]
            finally:
                cursor.close()

    # ─────────────────────────────────────────────────────────────────────────
    # Phase 10: Blast Radius Results
    # ─────────────────────────────────────────────────────────────────────────

    def _deserialize_blast(self, raw_json: str) -> BlastRadiusResult | BlastRadius:
        data = json.loads(raw_json)
        if "analysis_id" in data or "affected_count" in data or "affected_by_type" in data:
            return self._deserialize(BlastRadiusResult, raw_json)
        return self._deserialize(BlastRadius, raw_json)

    def _save_blast_radius_single(
        self,
        cursor: sqlite3.Cursor,
        blast: BlastRadiusResult | BlastRadius,
        analysis_id: str | None = None,
    ) -> str:
        stable_id = (
            analysis_id
            or getattr(blast, "analysis_id", None)
            or f"blast-{uuid4().hex[:12]}"
        )
        source_id = getattr(blast, "source_id", "")
        mode_val = getattr(blast, "mode", "POTENTIAL")
        mode_str = getattr(mode_val, "value", str(mode_val))
        affected_count = getattr(blast, "affected_count", len(blast.affected_nodes))
        sensitive_count = getattr(blast, "sensitive_target_count", len(blast.affected_resources))
        timestamp_dt = getattr(blast, "timestamp", datetime.now(timezone.utc))
        iso_timestamp = self._to_iso(timestamp_dt)
        raw_payload = self._serialize(blast)

        cursor.execute(
            "SELECT raw_payload FROM blast_radius_results WHERE analysis_id = ?",
            (stable_id,),
        )
        row = cursor.fetchone()
        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return stable_id
            raise RecordConflictError(
                f"BlastRadius with analysis_id '{stable_id}' already exists with conflicting data."
            )

        cursor.execute(
            """
            INSERT INTO blast_radius_results (
                analysis_id, source_id, mode, score,
                affected_count, sensitive_target_count, timestamp, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                stable_id,
                source_id,
                mode_str,
                blast.score,
                affected_count,
                sensitive_count,
                iso_timestamp,
                raw_payload,
            ),
        )
        return stable_id

    def save_blast_radius(
        self,
        blast: BlastRadiusResult | BlastRadius,
        analysis_id: str | None = None,
        cursor: sqlite3.Cursor | None = None,
    ) -> str:
        """Persist a BlastRadius or BlastRadiusResult idempotently."""
        if cursor is not None:
            return self._save_blast_radius_single(cursor, blast, analysis_id)
        with self.db.transaction() as cur:
            return self._save_blast_radius_single(cur, blast, analysis_id)

    def get_blast_radius(
        self, analysis_id: str
    ) -> BlastRadiusResult | BlastRadius | None:
        """Retrieve a BlastRadius result by analysis_id."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT raw_payload FROM blast_radius_results WHERE analysis_id = ?",
                    (analysis_id,),
                )
                row = cursor.fetchone()
                return self._deserialize_blast(row["raw_payload"]) if row else None
            finally:
                cursor.close()

    def list_blast_radius(
        self, source_id: str | None = None, limit: int = 100
    ) -> list[tuple[str, BlastRadiusResult | BlastRadius]]:
        """List blast radius analyses matching source_id."""
        conditions: list[str] = []
        params: list[object] = []
        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT analysis_id, raw_payload FROM blast_radius_results {where_clause} ORDER BY timestamp DESC LIMIT ?"
        params.append(max(1, limit))

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [
                    (r["analysis_id"], self._deserialize_blast(r["raw_payload"]))
                    for r in rows
                ]
            finally:
                cursor.close()

    # ─────────────────────────────────────────────────────────────────────────
    # Phase 11: Containment Plans (Advisory Only)
    # ─────────────────────────────────────────────────────────────────────────

    def _validate_and_deserialize_containment_row(
        self, row: sqlite3.Row
    ) -> ContainmentPlan:
        """Deserialize a stored containment_plans row without concealing corruption."""
        if row["requires_approval"] != 1 or row["is_executed"] != 0:
            raise DeserializationError(
                "Stored ContainmentPlan violates advisory-only invariant in indexed columns."
            )
        loaded = self._deserialize(ContainmentPlan, row["raw_payload"])
        if loaded.is_executed is not False or loaded.requires_approval is not True:
            raise DeserializationError(
                "Stored ContainmentPlan violates advisory-only invariant in payload."
            )
        return loaded

    def _save_containment_plan_single(
        self, cursor: sqlite3.Cursor, plan: ContainmentPlan
    ) -> ContainmentPlan:
        # Ensure strict advisory guarantees (use identity checks to reject non-bool truthy/falsy tampering)
        if plan.is_executed is not False:
            raise ValueError(
                "Containment plans cannot be persisted as executed. CyberSentinel is recommendation-only."
            )
        if plan.requires_approval is not True:
            raise ValueError(
                "Containment plans must require approval. CyberSentinel is recommendation-only."
            )

        raw_payload = self._serialize(plan)
        iso_timestamp = self._to_iso(plan.timestamp)
        primary_action_str = (
            getattr(plan.primary_action, "value", str(plan.primary_action))
            if plan.primary_action is not None
            else None
        )

        cursor.execute(
            "SELECT requires_approval, is_executed, raw_payload FROM containment_plans WHERE plan_id = ?",
            (plan.plan_id,),
        )
        row = cursor.fetchone()
        if row:
            existing_payload = row["raw_payload"]
            if self._payloads_match(existing_payload, raw_payload):
                return self._validate_and_deserialize_containment_row(row)
            raise RecordConflictError(
                f"ContainmentPlan with plan_id '{plan.plan_id}' already exists with conflicting data."
            )

        cursor.execute(
            """
            INSERT INTO containment_plans (
                plan_id, source_id, status, primary_action,
                total_recommendations, projected_risk_reduction,
                requires_approval, is_executed, timestamp, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan.plan_id,
                plan.source_id,
                plan.status,
                primary_action_str,
                plan.total_recommendations,
                plan.projected_risk_reduction,
                1,  # requires_approval always True
                0,  # is_executed always False
                iso_timestamp,
                raw_payload,
            ),
        )
        return self._deserialize(ContainmentPlan, raw_payload)

    def save_containment_plan(
        self, plan: ContainmentPlan, cursor: sqlite3.Cursor | None = None
    ) -> ContainmentPlan:
        """Persist a ContainmentPlan idempotently.

        STRICT SAFETY ENFORCEMENT:
        Containment is advisory only. is_executed is guaranteed to be False,
        and requires_approval is guaranteed to be True.
        """
        if cursor is not None:
            return self._save_containment_plan_single(cursor, plan)
        with self.db.transaction() as cur:
            return self._save_containment_plan_single(cur, plan)

    def get_containment_plan(self, plan_id: str) -> ContainmentPlan | None:
        """Retrieve a ContainmentPlan by plan_id. Rejects corrupted/unsafe stored rows."""
        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT requires_approval, is_executed, raw_payload FROM containment_plans WHERE plan_id = ?",
                    (plan_id,),
                )
                row = cursor.fetchone()
                if not row:
                    return None
                return self._validate_and_deserialize_containment_row(row)
            finally:
                cursor.close()

    def list_containment_plans(
        self,
        source_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[ContainmentPlan]:
        """List containment plans matching filters. Rejects corrupted/unsafe stored rows."""
        conditions: list[str] = []
        params: list[object] = []
        if source_id:
            conditions.append("source_id = ?")
            params.append(source_id)
        if status:
            conditions.append("status = ?")
            params.append(status)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = (
            f"SELECT requires_approval, is_executed, raw_payload "
            f"FROM containment_plans {where_clause} ORDER BY timestamp DESC LIMIT ?"
        )
        params.append(max(1, limit))

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [
                    self._validate_and_deserialize_containment_row(r) for r in rows
                ]
            finally:
                cursor.close()
