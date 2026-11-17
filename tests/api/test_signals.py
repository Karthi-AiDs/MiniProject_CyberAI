"""
CyberSentinel — Security Signals API Tests
"""

from fastapi.testclient import TestClient
from app.common.enums import RiskLevel, SignalCategory
from app.models.signal import SecuritySignal
from app.persistence.repositories.signal_repo import SignalRepository


def test_list_signals_empty(client: TestClient):
    """GET /api/v1/signals returns empty list when no signals are stored."""
    response = client.get("/api/v1/signals")
    assert response.status_code == 200
    assert response.json() == []


def test_get_signal_by_id(client: TestClient, signal_repo: SignalRepository):
    """GET /api/v1/signals/{signal_id} retrieves a single signal."""
    signal = SecuritySignal(
        signal_id="sig-api-001",
        rule_id="DET-001",
        category=SignalCategory.UNAUTHORIZED_ACCESS,
        severity=RiskLevel.HIGH,
        score=78.0,
        description="Unauthorized cross-boundary call",
        evidence={"event_id": "ev-01"},
    )
    signal_repo.save(signal)

    response = client.get("/api/v1/signals/sig-api-001")
    assert response.status_code == 200
    data = response.json()
    assert data["signal_id"] == "sig-api-001"
    assert data["rule_id"] == "DET-001"
    assert data["severity"] == "HIGH"
    assert data["score"] == 78.0


def test_get_signal_not_found(client: TestClient):
    """GET /api/v1/signals/{signal_id} returns 404 for missing signals."""
    response = client.get("/api/v1/signals/sig-nonexistent")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


def test_list_signals_filtering(client: TestClient, signal_repo: SignalRepository):
    """GET /api/v1/signals filters by rule_id, severity, and category."""
    s1 = SecuritySignal(
        signal_id="sig-f-1",
        rule_id="DET-001",
        category=SignalCategory.UNAUTHORIZED_ACCESS,
        severity=RiskLevel.HIGH,
        score=85.0,
        description="sig1",
    )
    s2 = SecuritySignal(
        signal_id="sig-f-2",
        rule_id="DET-002",
        category=SignalCategory.UNEXPECTED_TOOL,
        severity=RiskLevel.MEDIUM,
        score=55.0,
        description="sig2",
    )
    signal_repo.save_batch([s1, s2])

    res_rule = client.get("/api/v1/signals?rule_id=DET-001")
    assert res_rule.status_code == 200
    assert len(res_rule.json()) == 1
    assert res_rule.json()[0]["signal_id"] == "sig-f-1"

    res_sev = client.get("/api/v1/signals?severity=MEDIUM")
    assert res_sev.status_code == 200
    assert len(res_sev.json()) == 1
    assert res_sev.json()[0]["signal_id"] == "sig-f-2"
