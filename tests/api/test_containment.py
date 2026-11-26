"""
CyberSentinel — Selective Containment API Tests
"""

from fastapi.testclient import TestClient

from app.common.enums import ContainmentAction
from app.containment.models import ContainmentPlan, ProposedContainmentAction
from app.persistence.repositories.analysis_repo import AnalysisResultRepository


def test_list_containment_plans(client: TestClient, analysis_repo: AnalysisResultRepository):
    """GET /api/v1/containment lists advisory plans with strict is_executed=False guarantees."""
    plan = ContainmentPlan(
        plan_id="plan-api-01",
        source_id="agent-research",
        status="RECOMMENDED",
        primary_action=ContainmentAction.BLOCK_EDGE,
        total_recommendations=1,
        projected_risk_reduction=55.0,
        recommendations=[
            ProposedContainmentAction(
                action=ContainmentAction.BLOCK_EDGE,
                target_id="rel-query",
                reason="Block anomalous delegation",
                target_type="RELATIONSHIP",
            )
        ],
        requires_approval=True,
        is_executed=False,
    )
    analysis_repo.save_containment_plan(plan)

    response = client.get("/api/v1/containment")
    assert response.status_code == 200
    plans = response.json()
    assert len(plans) == 1
    assert plans[0]["plan_id"] == "plan-api-01"
    # Strict safety invariants
    assert plans[0]["is_executed"] is False
    assert plans[0]["requires_approval"] is True


def test_get_containment_plan_by_id(client: TestClient, analysis_repo: AnalysisResultRepository):
    """GET /api/v1/containment/{plan_id} retrieves plan with invariant verification."""
    plan = ContainmentPlan(
        plan_id="plan-api-02",
        source_id="agent-finance",
        requires_approval=True,
        is_executed=False,
    )
    analysis_repo.save_containment_plan(plan)

    response = client.get("/api/v1/containment/plan-api-02")
    assert response.status_code == 200
    data = response.json()
    assert data["plan_id"] == "plan-api-02"
    assert data["is_executed"] is False
    assert data["requires_approval"] is True


def test_get_containment_plan_not_found(client: TestClient):
    """GET /api/v1/containment/{plan_id} returns 404 for missing plan."""
    response = client.get("/api/v1/containment/missing-plan")
    assert response.status_code == 404


def test_no_containment_execution_endpoint_exists(client: TestClient):
    """Verify that no action execution route exists; containment is strictly advisory-only."""
    # Attempting to POST to execution route must return 404 or 405
    res1 = client.post("/api/v1/containment/plan-api-01/execute")
    assert res1.status_code in (404, 405)

    res2 = client.post("/api/v1/containment/execute")
    assert res2.status_code in (404, 405)


def test_corrupted_stored_containment_plan_rejected_by_api(
    client: TestClient, analysis_repo: AnalysisResultRepository
):
    """Corrupted DB containment rows must fail predictably (500) without leaking SQL or returning unsafe data."""
    plan = ContainmentPlan(
        plan_id="plan-api-corrupt",
        source_id="agent-research",
        requires_approval=True,
        is_executed=False,
    )
    analysis_repo.save_containment_plan(plan)

    # Tamper with raw_payload in SQLite (bypassing V2 CHECK via PRAGMA) to test readback defense-in-depth
    import json

    with analysis_repo.db.transaction() as cur:
        cur.execute("PRAGMA ignore_check_constraints = ON;")
        cur.execute(
            "SELECT raw_payload FROM containment_plans WHERE plan_id = ?",
            ("plan-api-corrupt",),
        )
        payload = json.loads(cur.fetchone()["raw_payload"])
        payload["is_executed"] = True
        cur.execute(
            "UPDATE containment_plans SET raw_payload = ? WHERE plan_id = ?",
            (json.dumps(payload), "plan-api-corrupt"),
        )
        cur.execute("PRAGMA ignore_check_constraints = OFF;")

    res_get = client.get("/api/v1/containment/plan-api-corrupt")
    assert res_get.status_code == 500
    body = res_get.json()
    assert body["error"] == "InternalSerializationError"
    assert "SELECT" not in body["detail"]
    assert "Traceback" not in body["detail"]

    res_list = client.get("/api/v1/containment")
    assert res_list.status_code == 500
    assert res_list.json()["error"] == "InternalSerializationError"
