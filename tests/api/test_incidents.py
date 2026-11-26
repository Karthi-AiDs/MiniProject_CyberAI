"""
CyberSentinel — Incident API Tests
"""

from datetime import datetime, timezone
from fastapi.testclient import TestClient

from app.common.enums import IncidentStatus, RiskLevel
from app.incidents.models import CorrelatedIncident, TimelineEntry
from app.models.incident import Incident
from app.persistence.repositories.incident_repo import IncidentRepository


def test_get_base_incident(client: TestClient, incident_repo: IncidentRepository):
    """GET /api/v1/incidents/{incident_id} retrieves standard Incident model."""
    inc = Incident(
        incident_id="inc-base-100",
        severity=RiskLevel.MEDIUM,
        status=IncidentStatus.OPEN,
        source_id="agent-orch",
        event_ids=["ev-10"],
        risk_score=45.0,
    )
    incident_repo.save(inc)

    response = client.get("/api/v1/incidents/inc-base-100")
    assert response.status_code == 200
    data = response.json()
    assert data["incident_id"] == "inc-base-100"
    assert data["severity"] == "MEDIUM"
    assert data["status"] == "OPEN"
    assert data["risk_score"] == 45.0


def test_get_correlated_incident(client: TestClient, incident_repo: IncidentRepository):
    """GET /api/v1/incidents/{incident_id} preserves enriched CorrelatedIncident fields and timeline."""
    t1 = datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 11, 2, 10, 3, 0, tzinfo=timezone.utc)

    corr = CorrelatedIncident(
        incident_id="inc-corr-100",
        severity=RiskLevel.CRITICAL,
        status=IncidentStatus.INVESTIGATING,
        source_id="agent-finance",
        first_seen=t1,
        last_seen=t2,
        signal_ids=["sig-1", "sig-2"],
        event_ids=["ev-1"],
        source_ids=["agent-finance"],
        correlation_reasons=["Shared source agent across 5m window"],
        timeline=[
            TimelineEntry(
                timestamp=t1,
                entry_type="EVENT",
                entry_id="ev-1",
                source_id="agent-finance",
                target_id="tool-db",
                description="DB queried",
            ),
            TimelineEntry(
                timestamp=t2,
                entry_type="SIGNAL",
                entry_id="sig-1",
                source_id="agent-finance",
                target_id="tool-db",
                description="DET-001 anomaly",
            ),
        ],
        containment_recommendation_ids=["rel-finance-db"],
    )
    incident_repo.save(corr)

    response = client.get("/api/v1/incidents/inc-corr-100")
    assert response.status_code == 200
    data = response.json()
    assert data["incident_id"] == "inc-corr-100"
    assert data["severity"] == "CRITICAL"
    assert len(data["timeline"]) == 2
    assert data["timeline"][0]["entry_type"] == "EVENT"
    assert data["timeline"][1]["entry_type"] == "SIGNAL"
    assert data["signal_ids"] == ["sig-1", "sig-2"]
    assert data["containment_recommendation_ids"] == ["rel-finance-db"]


def test_get_incident_not_found(client: TestClient):
    """GET /api/v1/incidents/{incident_id} returns 404 for unknown incident."""
    response = client.get("/api/v1/incidents/inc-missing")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


def test_update_incident_status_success(client: TestClient, incident_repo: IncidentRepository):
    """PATCH /api/v1/incidents/{incident_id}/status updates lifecycle status and resolution."""
    inc = Incident(
        incident_id="inc-patch-1",
        severity=RiskLevel.HIGH,
        status=IncidentStatus.OPEN,
        source_id="agent-1",
    )
    incident_repo.save(inc)

    patch_payload = {
        "status": "RESOLVED",
        "resolution": "Threat mitigated via simulated edge restriction.",
    }
    response = client.patch("/api/v1/incidents/inc-patch-1/status", json=patch_payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "RESOLVED"
    assert data["resolution"] == "Threat mitigated via simulated edge restriction."

    # Verify update persisted
    get_res = client.get("/api/v1/incidents/inc-patch-1")
    assert get_res.json()["status"] == "RESOLVED"


def test_update_incident_status_missing(client: TestClient):
    """PATCH /api/v1/incidents/{incident_id}/status returns 404 when incident does not exist."""
    patch_payload = {"status": "RESOLVED"}
    response = client.patch("/api/v1/incidents/inc-unknown/status", json=patch_payload)
    assert response.status_code == 404


def test_update_incident_status_invalid_payload(client: TestClient, incident_repo: IncidentRepository):
    """PATCH /api/v1/incidents/{incident_id}/status returns 422 for empty or invalid status."""
    inc = Incident(
        incident_id="inc-patch-inv",
        severity=RiskLevel.LOW,
        status=IncidentStatus.OPEN,
        source_id="agent-1",
    )
    incident_repo.save(inc)

    # Empty payload
    res_empty = client.patch("/api/v1/incidents/inc-patch-inv/status", json={})
    assert res_empty.status_code == 422

    # Invalid status value
    res_invalid = client.patch(
        "/api/v1/incidents/inc-patch-inv/status", json={"status": "INVALID_STATUS_VALUE"}
    )
    assert res_invalid.status_code == 422


def test_patch_incident_status_appends_queryable_audit_record(
    client: TestClient, incident_repo: IncidentRepository
):
    """PATCH /api/v1/incidents/{id}/status atomically records an audit entry readable via /api/v1/audit."""
    inc = Incident(
        incident_id="inc-api-audit-1",
        severity=RiskLevel.HIGH,
        status=IncidentStatus.OPEN,
        source_id="agent-research",
    )
    incident_repo.save(inc)

    # Missing/invalid PATCH attempts must not create audit entries
    assert client.patch("/api/v1/incidents/inc-does-not-exist/status", json={"status": "RESOLVED"}).status_code == 404
    assert client.patch("/api/v1/incidents/inc-api-audit-1/status", json={"status": "BOGUS"}).status_code == 422
    assert client.get("/api/v1/audit?entity_id=inc-api-audit-1").json() == []

    # Valid PATCH creates one INCIDENT_UPDATED audit record with honest unauthenticated origin
    res = client.patch(
        "/api/v1/incidents/inc-api-audit-1/status",
        json={"status": "RESOLVED", "resolution": "Verified containment recommendation."},
    )
    assert res.status_code == 200

    audit_res = client.get("/api/v1/audit?entity_id=inc-api-audit-1")
    assert audit_res.status_code == 200
    records = audit_res.json()
    assert len(records) == 1
    assert records[0]["action"] == "INCIDENT_UPDATED"
    assert records[0]["entity_type"] == "incident"
    assert records[0]["entity_id"] == "inc-api-audit-1"
    from tests.api.conftest import TEST_OPERATOR_KEY

    assert records[0]["actor_id"].startswith("api-key:operator:")
    assert TEST_OPERATOR_KEY not in records[0]["actor_id"]
    assert records[0]["before"]["status"] == "OPEN"
    assert records[0]["after"]["status"] == "RESOLVED"
