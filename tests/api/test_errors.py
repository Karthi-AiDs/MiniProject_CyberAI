"""
CyberSentinel — Error Handling API Tests
"""

from fastapi.testclient import TestClient

from app.common.enums import NodeType
from app.models.event import RuntimeEvent
from app.persistence.repositories.event_repo import EventRepository


def test_conflict_error_mapping(client: TestClient, event_repo: EventRepository):
    """Saving conflicting records triggers RecordConflictError mapped to HTTP 409."""
    event = RuntimeEvent(
        event_id="ev-err-conflict",
        source_id="agent-1",
        target_id="tool-1",
        source_type=NodeType.AGENT,
        target_type=NodeType.TOOL,
        action="action_A",
    )
    event_repo.save(event)

    # Attempt to post duplicate event_id with conflicting payload
    conflicting_payload = {
        "event_id": "ev-err-conflict",
        "source_id": "agent-1",
        "target_id": "tool-1",
        "source_type": "AGENT",
        "target_type": "TOOL",
        "action": "CONFLICTING_ACTION_B",
    }
    response = client.post("/api/v1/events", json=conflicting_payload)
    assert response.status_code == 409
    data = response.json()
    assert data["error"] == "Conflict"
    assert "already exists with conflicting data" in data["detail"]


def test_not_found_error_mapping(client: TestClient):
    """Lookups for non-existent items trigger RecordNotFoundError mapped to HTTP 404."""
    response = client.get("/api/v1/events/unknown-ev-id")
    assert response.status_code == 404
    data = response.json()
    assert data["error"] == "NotFound"
    assert "not found" in data["detail"].lower()


def test_validation_error_mapping(client: TestClient):
    """Pydantic validation errors return HTTP 422 with validation breakdown."""
    # Invalid node_type
    bad_payload = {
        "source_id": "agent-1",
        "target_id": "tool-1",
        "source_type": "INVALID_NODE_TYPE",
        "target_type": "TOOL",
        "action": "act",
    }
    response = client.post("/api/v1/events", json=bad_payload)
    assert response.status_code == 422


def test_unregistered_endpoint_404(client: TestClient):
    """Requests to nonexistent paths return HTTP 404."""
    response = client.get("/api/v1/nonexistent/resource")
    assert response.status_code == 404
