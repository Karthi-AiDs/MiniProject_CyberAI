"""
CyberSentinel — Runtime Events API Tests
"""

from fastapi.testclient import TestClient
from app.common.enums import EventStatus, NodeType
from app.models.event import RuntimeEvent
from app.persistence.repositories.event_repo import EventRepository


def test_create_event_success(client: TestClient):
    """POST /api/v1/events creates a runtime event and returns HTTP 201."""
    payload = {
        "source_id": "agent-research",
        "target_id": "tool-query",
        "source_type": "AGENT",
        "target_type": "TOOL",
        "action": "query_database",
        "parameters": {"query": "SELECT count(*) FROM papers"},
        "context": {"task": "literature-review"},
    }
    response = client.post("/api/v1/events", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert "event_id" in data
    assert data["source_id"] == "agent-research"
    assert data["target_id"] == "tool-query"
    assert data["action"] == "query_database"
    assert data["status"] == "PENDING"


def test_get_event_by_id(client: TestClient, event_repo: EventRepository):
    """GET /api/v1/events/{event_id} retrieves a single event."""
    event = RuntimeEvent(
        event_id="ev-api-001",
        source_id="agent-finance",
        target_id="tool-calc",
        source_type=NodeType.AGENT,
        target_type=NodeType.TOOL,
        action="calculate",
        status=EventStatus.ALLOWED,
    )
    event_repo.save(event)

    response = client.get("/api/v1/events/ev-api-001")
    assert response.status_code == 200
    data = response.json()
    assert data["event_id"] == "ev-api-001"
    assert data["source_id"] == "agent-finance"
    assert data["status"] == "ALLOWED"


def test_get_event_not_found(client: TestClient):
    """GET /api/v1/events/{event_id} returns 404 for unknown event IDs."""
    response = client.get("/api/v1/events/non-existent-id")
    assert response.status_code == 404
    data = response.json()
    assert "not found" in data["detail"].lower()


def test_create_events_batch_success(client: TestClient):
    """POST /api/v1/events/batch saves multiple events atomically."""
    batch_payload = [
        {
            "event_id": "ev-b-1",
            "source_id": "agent-1",
            "target_id": "tool-1",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "call_1",
        },
        {
            "event_id": "ev-b-2",
            "source_id": "agent-2",
            "target_id": "tool-2",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "call_2",
        },
    ]
    response = client.post("/api/v1/events/batch", json=batch_payload)
    assert response.status_code == 201
    data = response.json()
    assert len(data) == 2
    assert {e["event_id"] for e in data} == {"ev-b-1", "ev-b-2"}


def test_create_events_batch_conflict_rollback(client: TestClient, event_repo: EventRepository):
    """Batch containing conflicting existing ID rolls back all items and returns HTTP 409."""
    existing = RuntimeEvent(
        event_id="ev-conflict-pre",
        source_id="agent-existing",
        target_id="tool-existing",
        source_type=NodeType.AGENT,
        target_type=NodeType.TOOL,
        action="original_action",
    )
    event_repo.save(existing)

    batch_payload = [
        {
            "event_id": "ev-b-new",
            "source_id": "agent-new",
            "target_id": "tool-new",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "new_action",
        },
        {
            "event_id": "ev-conflict-pre",
            "source_id": "agent-existing",
            "target_id": "tool-existing",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "DIFFERENT_CONFLICTING_ACTION",
        },
    ]
    response = client.post("/api/v1/events/batch", json=batch_payload)
    assert response.status_code == 409
    assert "already exists with conflicting data" in response.json()["detail"]

    # Verify atomic rollback: ev-b-new must not exist in DB
    get_res = client.get("/api/v1/events/ev-b-new")
    assert get_res.status_code == 404


def test_list_events_pagination_and_bounds(client: TestClient, event_repo: EventRepository):
    """GET /api/v1/events supports pagination and enforces 1..100 limit bounds."""
    for i in range(15):
        event_repo.save(
            RuntimeEvent(
                event_id=f"ev-p-{i:02d}",
                source_id="agent-orch",
                target_id="tool-1",
                source_type=NodeType.AGENT,
                target_type=NodeType.TOOL,
                action="step",
            )
        )

    # Valid pagination
    res1 = client.get("/api/v1/events?limit=5&offset=0")
    assert res1.status_code == 200
    assert len(res1.json()) == 5

    res2 = client.get("/api/v1/events?limit=5&offset=5")
    assert res2.status_code == 200
    assert len(res2.json()) == 5
    assert res1.json()[0]["event_id"] != res2.json()[0]["event_id"]

    # Bound violations return 422
    assert client.get("/api/v1/events?limit=0").status_code == 422
    assert client.get("/api/v1/events?limit=101").status_code == 422
    assert client.get("/api/v1/events?offset=-1").status_code == 422


def test_list_events_filtering(client: TestClient, event_repo: EventRepository):
    """GET /api/v1/events filter by source_id, status, and action."""
    e1 = RuntimeEvent(
        event_id="ev-f-1",
        source_id="agent-filter-1",
        target_id="tool-1",
        source_type=NodeType.AGENT,
        target_type=NodeType.TOOL,
        action="search",
        status=EventStatus.ALLOWED,
    )
    e2 = RuntimeEvent(
        event_id="ev-f-2",
        source_id="agent-filter-2",
        target_id="tool-2",
        source_type=NodeType.AGENT,
        target_type=NodeType.TOOL,
        action="execute",
        status=EventStatus.DENIED,
    )
    event_repo.save_batch([e1, e2])

    res_src = client.get("/api/v1/events?source_id=agent-filter-1")
    assert res_src.status_code == 200
    assert len(res_src.json()) == 1
    assert res_src.json()[0]["event_id"] == "ev-f-1"

    res_stat = client.get("/api/v1/events?status=DENIED")
    assert res_stat.status_code == 200
    assert len(res_stat.json()) == 1
    assert res_stat.json()[0]["event_id"] == "ev-f-2"
