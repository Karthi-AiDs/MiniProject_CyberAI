"""
CyberSentinel — Audit Trail API Tests
"""

from fastapi.testclient import TestClient

from app.common.enums import AuditAction
from app.models.audit import AuditRecord
from app.persistence.repositories.audit_repo import AuditRepository


def test_list_audit_records(client: TestClient, audit_repo: AuditRepository):
    """GET /api/v1/audit lists append-only audit records."""
    rec = AuditRecord(
        audit_id="audit-api-1",
        actor_id="admin-sec",
        action=AuditAction.CONTAINMENT_RECOMMENDED,
        entity_type="PLAN",
        entity_id="plan-01",
    )
    audit_repo.save(rec)

    response = client.get("/api/v1/audit")
    assert response.status_code == 200
    records = response.json()
    assert len(records) == 1
    assert records[0]["audit_id"] == "audit-api-1"
    assert records[0]["actor_id"] == "admin-sec"


def test_get_audit_record_by_id(client: TestClient, audit_repo: AuditRepository):
    """GET /api/v1/audit/{audit_id} retrieves single audit log entry."""
    rec = AuditRecord(
        audit_id="audit-api-2",
        actor_id="agent-orch",
        action=AuditAction.ACCESS_DENIED,
        entity_type="RELATIONSHIP",
        entity_id="rel-unauth",
    )
    audit_repo.save(rec)

    response = client.get("/api/v1/audit/audit-api-2")
    assert response.status_code == 200
    data = response.json()
    assert data["audit_id"] == "audit-api-2"
    assert data["action"] == "ACCESS_DENIED"


def test_get_audit_record_not_found(client: TestClient):
    """GET /api/v1/audit/{audit_id} returns 404 when audit record does not exist."""
    response = client.get("/api/v1/audit/audit-missing")
    assert response.status_code == 404


def test_audit_records_read_only(client: TestClient):
    """Verify audit endpoints are strictly read-only: no modification or deletion allowed."""
    assert client.post("/api/v1/audit", json={}).status_code in (404, 405)
    assert client.put("/api/v1/audit/audit-api-1", json={}).status_code in (404, 405)
    assert client.delete("/api/v1/audit/audit-api-1").status_code in (404, 405)
