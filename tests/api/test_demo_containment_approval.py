"""Tests for operator-authenticated containment approval persistence and endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
import sqlite3
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from app.common.enums import AuditAction
from app.containment.models import ContainmentPlan
from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.audit_repo import AuditRepository
from app.persistence.repositories.containment_approval_repo import (
    ContainmentApprovalRepository,
)
from app.persistence.schema import SCHEMA_V1_STATEMENTS


class TestDemoContainmentApprovalRBAC:
    def test_missing_and_invalid_credentials_return_401(
        self, anon_client: TestClient
    ) -> None:
        payload = {
            "scenario_id": "SCENARIO_6",
            "plan_id": "plan-1",
            "action_summary": "ISOLATE_AGENT: isolate agent-research",
            "decision": "APPROVED",
            "note": "Approved for containment.",
        }
        assert anon_client.post("/api/v1/demo/containment/decision", json=payload).status_code == 401
        assert anon_client.get("/api/v1/demo/containment/decisions").status_code == 401

        bad_headers = {"X-API-Key": "invalid-operator-key-9999"}
        assert (
            anon_client.post(
                "/api/v1/demo/containment/decision", json=payload, headers=bad_headers
            ).status_code
            == 401
        )
        assert (
            anon_client.get("/api/v1/demo/containment/decisions", headers=bad_headers).status_code
            == 401
        )

    def test_reader_key_rejected_with_403_on_both_endpoints(
        self, reader_client: TestClient
    ) -> None:
        payload = {
            "scenario_id": "SCENARIO_6",
            "plan_id": "plan-1",
            "action_summary": "ISOLATE_AGENT: isolate agent-research",
            "decision": "APPROVED",
            "note": "Attempted by reader",
        }
        assert reader_client.post("/api/v1/demo/containment/decision", json=payload).status_code == 403
        assert reader_client.get("/api/v1/demo/containment/decisions").status_code == 403


class TestDemoContainmentApprovalPersistence:
    def test_operator_approval_and_rejection_persist_atomically_with_audit(
        self,
        client: TestClient,
        api_db: DatabaseManager,
        audit_repo: AuditRepository,
    ) -> None:
        approve_res = client.post(
            "/api/v1/demo/containment/decision",
            json={
                "scenario_id": "SCENARIO_6",
                "plan_id": "plan-s6-001",
                "action_summary": "ISOLATE_AGENT: isolate agent-research",
                "decision": "APPROVED",
                "note": "Verified multi-hop propagation risk.",
            },
        )
        assert approve_res.status_code == 201
        approved = approve_res.json()
        assert approved["approval_status"] == "APPROVED"
        assert approved["requires_approval"] is True
        assert approved["is_executed"] is False
        assert approved["decided_by"].startswith("api-key:operator:")
        assert approved["note"] == "Verified multi-hop propagation risk."

        reject_res = client.post(
            "/api/v1/demo/containment/decision",
            json={
                "scenario_id": "SCENARIO_1",
                "plan_id": "plan-s1-001",
                "action_summary": "BLOCK_EDGE: block cross-domain edge",
                "decision": "REJECTED",
                "note": "False positive review requested.",
            },
        )
        assert reject_res.status_code == 201
        rejected = reject_res.json()
        assert rejected["approval_status"] == "REJECTED"
        assert rejected["requires_approval"] is True
        assert rejected["is_executed"] is False

        list_res = client.get("/api/v1/demo/containment/decisions")
        assert list_res.status_code == 200
        body = list_res.json()
        assert body["total"] == 2
        assert {d["decision_id"] for d in body["decisions"]} == {
            approved["decision_id"],
            rejected["decision_id"],
        }
        for d in body["decisions"]:
            assert d["requires_approval"] is True
            assert d["is_executed"] is False

        filtered_res = client.get(
            "/api/v1/demo/containment/decisions",
            params={"scenario_id": "SCENARIO_6"},
        )
        assert filtered_res.status_code == 200
        assert filtered_res.json()["total"] == 1
        assert filtered_res.json()["decisions"][0]["decision_id"] == approved["decision_id"]

        approved_audit = audit_repo.list_records(entity_id=approved["decision_id"])
        assert len(approved_audit) == 1
        assert approved_audit[0].action == AuditAction.CONTAINMENT_APPROVED
        assert approved_audit[0].actor_id == approved["decided_by"]
        assert approved_audit[0].after["is_executed"] is False

        rejected_audit = audit_repo.list_records(entity_id=rejected["decision_id"])
        assert len(rejected_audit) == 1
        assert rejected_audit[0].action == AuditAction.CONTAINMENT_REJECTED
        assert rejected_audit[0].after["is_executed"] is False

    def test_audit_failure_rolls_back_approval_decision_atomically(
        self,
        client: TestClient,
        api_db: DatabaseManager,
    ) -> None:
        with patch.object(AuditRepository, "save", side_effect=RuntimeError("forced audit error")):
            with pytest.raises(RuntimeError, match="forced audit error"):
                client.post(
                    "/api/v1/demo/containment/decision",
                    json={
                        "scenario_id": "SCENARIO_6",
                        "plan_id": "plan-rollback",
                        "action_summary": "ISOLATE_AGENT: rollback check",
                        "decision": "APPROVED",
                        "note": "Should roll back",
                    },
                )

        assert ContainmentApprovalRepository(api_db).list_decisions() == []

    def test_extra_fields_and_unknown_scenario_rejected(
        self, client: TestClient
    ) -> None:
        tamper_res = client.post(
            "/api/v1/demo/containment/decision",
            json={
                "scenario_id": "SCENARIO_6",
                "action_summary": "ISOLATE_AGENT",
                "decision": "APPROVED",
                "is_executed": True,
            },
        )
        assert tamper_res.status_code == 422

        unknown_res = client.post(
            "/api/v1/demo/containment/decision",
            json={
                "scenario_id": "UNKNOWN_SCENARIO",
                "action_summary": "ISOLATE_AGENT",
                "decision": "APPROVED",
            },
        )
        assert unknown_res.status_code == 404

    def test_sqlite_check_constraints_enforce_advisory_only_invariants(
        self, api_db: DatabaseManager
    ) -> None:
        with api_db.connection() as conn:
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO containment_approval_decisions (
                        decision_id, scenario_id, plan_id, action_summary,
                        approval_status, decided_by, decided_at, note,
                        requires_approval, is_executed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("bad-exec", "SCENARIO_6", "p1", "act", "APPROVED", "op", "2027-01-01T00:00:00Z", "", 1, 1),
                )
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO containment_approval_decisions (
                        decision_id, scenario_id, plan_id, action_summary,
                        approval_status, decided_by, decided_at, note,
                        requires_approval, is_executed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("bad-req", "SCENARIO_6", "p1", "act", "APPROVED", "op", "2027-01-01T00:00:00Z", "", 0, 0),
                )
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO containment_approval_decisions (
                        decision_id, scenario_id, plan_id, action_summary,
                        approval_status, decided_by, decided_at, note,
                        requires_approval, is_executed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("bad-stat", "SCENARIO_6", "p1", "act", "EXECUTED", "op", "2027-01-01T00:00:00Z", "", 1, 0),
                )

    def test_v2_to_v3_migration_preserves_existing_data_and_adds_decisions_table(
        self, tmp_path
    ) -> None:
        db_file = tmp_path / "v2_upgrade.db"
        v2_stmts = [
            s
            for s in SCHEMA_V1_STATEMENTS
            if "containment_approval_decisions" not in s and "idx_approval_decisions" not in s
        ]
        conn = sqlite3.connect(str(db_file))
        try:
            for stmt in v2_stmts:
                conn.execute(stmt)
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
                (1, now_iso, "V1"),
            )
            conn.execute(
                "INSERT INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
                (2, now_iso, "V2"),
            )
            plan = ContainmentPlan(
                plan_id="plan-v2-preserved",
                source_id="agent-research",
                requires_approval=True,
                is_executed=False,
            )
            conn.execute(
                """
                INSERT INTO containment_plans (
                    plan_id, source_id, status, primary_action, total_recommendations,
                    projected_risk_reduction, requires_approval, is_executed, timestamp, raw_payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plan.plan_id,
                    plan.source_id,
                    plan.status,
                    None,
                    0,
                    0.0,
                    1,
                    0,
                    now_iso,
                    plan.model_dump_json(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        db = DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="DELETE"))
        try:
            assert db.get_schema_version() == 3
            loaded_plan = AnalysisResultRepository(db).get_containment_plan("plan-v2-preserved")
            assert loaded_plan is not None
            assert loaded_plan.is_executed is False
            assert ContainmentApprovalRepository(db).list_decisions() == []
        finally:
            db.close()
