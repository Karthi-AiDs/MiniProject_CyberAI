"""Persistence repository for persisted advisory containment approval decisions."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from app.common.enums import ApprovalStatus, AuditAction
from app.models.audit import AuditRecord
from app.persistence.database import DatabaseManager
from app.persistence.repositories.audit_repo import AuditRepository
from app.persistence.repositories.base import BaseRepository


class ContainmentApprovalDecision(BaseModel):
    """Persisted operator approval or rejection for an advisory containment plan."""

    decision_id: str = Field(default_factory=lambda: f"dec-{uuid4().hex[:12]}")
    scenario_id: str
    plan_id: str | None = None
    action_summary: str
    approval_status: ApprovalStatus
    decided_by: str
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    note: str = ""
    requires_approval: Literal[True] = True
    is_executed: Literal[False] = False

    model_config = {"frozen": True}


class ContainmentApprovalRepository(BaseRepository):
    """Repository for recording and listing containment approval decisions atomically with audit logs."""

    def __init__(self, db: DatabaseManager) -> None:
        super().__init__(db)

    def record_decision(
        self,
        *,
        scenario_id: str,
        action_summary: str,
        approval_status: ApprovalStatus,
        decided_by: str,
        plan_id: str | None = None,
        note: str = "",
        decision_id: str | None = None,
    ) -> ContainmentApprovalDecision:
        if approval_status not in (ApprovalStatus.APPROVED, ApprovalStatus.REJECTED):
            raise ValueError("Decision status must be APPROVED or REJECTED.")

        now_dt = datetime.now(timezone.utc)
        now_iso = self._to_iso(now_dt)
        record = ContainmentApprovalDecision(
            decision_id=decision_id or f"dec-{uuid4().hex[:12]}",
            scenario_id=scenario_id,
            plan_id=plan_id,
            action_summary=action_summary,
            approval_status=approval_status,
            decided_by=decided_by,
            decided_at=now_dt,
            note=note,
            requires_approval=True,
            is_executed=False,
        )

        audit_action = (
            AuditAction.CONTAINMENT_APPROVED
            if approval_status == ApprovalStatus.APPROVED
            else AuditAction.CONTAINMENT_REJECTED
        )
        audit_record = AuditRecord(
            timestamp=now_dt,
            actor_id=decided_by,
            action=audit_action,
            entity_type="containment_decision",
            entity_id=record.decision_id,
            before={"approval_status": ApprovalStatus.PENDING.value},
            after={
                "scenario_id": scenario_id,
                "plan_id": plan_id,
                "action_summary": action_summary,
                "approval_status": approval_status.value,
                "note": note,
                "requires_approval": True,
                "is_executed": False,
            },
            metadata={
                "event_type": "containment_approval_decision",
                "scenario_id": scenario_id,
            },
        )

        with self.db.transaction() as cursor:
            cursor.execute(
                """
                INSERT INTO containment_approval_decisions (
                    decision_id, scenario_id, plan_id, action_summary,
                    approval_status, decided_by, decided_at, note,
                    requires_approval, is_executed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0)
                """,
                (
                    record.decision_id,
                    record.scenario_id,
                    record.plan_id,
                    record.action_summary,
                    record.approval_status.value,
                    record.decided_by,
                    now_iso,
                    record.note,
                ),
            )
            AuditRepository(self.db).save(audit_record, cursor=cursor)

        return record

    def list_decisions(
        self,
        scenario_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[ContainmentApprovalDecision]:
        conditions: list[str] = []
        params: list[object] = []
        if scenario_id:
            conditions.append("scenario_id = ?")
            params.append(scenario_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"""
            SELECT decision_id, scenario_id, plan_id, action_summary,
                   approval_status, decided_by, decided_at, note,
                   requires_approval, is_executed
            FROM containment_approval_decisions
            {where_clause}
            ORDER BY decided_at DESC, decision_id DESC
            LIMIT ? OFFSET ?
        """
        params.extend([max(1, limit), max(0, offset)])

        with self.db.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                rows = cursor.fetchall()
                results: list[ContainmentApprovalDecision] = []
                for row in rows:
                    if row["requires_approval"] != 1 or row["is_executed"] != 0:
                        raise ValueError(
                            f"Corrupted containment approval row '{row['decision_id']}' violates advisory-only invariant."
                        )
                    results.append(
                        ContainmentApprovalDecision(
                            decision_id=row["decision_id"],
                            scenario_id=row["scenario_id"],
                            plan_id=row["plan_id"],
                            action_summary=row["action_summary"],
                            approval_status=ApprovalStatus(row["approval_status"]),
                            decided_by=row["decided_by"],
                            decided_at=datetime.fromisoformat(row["decided_at"]),
                            note=row["note"],
                            requires_approval=True,
                            is_executed=False,
                        )
                    )
                return results
            finally:
                cursor.close()
