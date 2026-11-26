"""
CyberSentinel — Runtime Events API Tests
"""

from datetime import datetime, timezone
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from app.common.enums import EventStatus, NodeType
from app.models.event import RuntimeEvent
from app.persistence.repositories.event_repo import EventRepository


def test_create_event_success(client: TestClient):
    """POST /api/v1/events creates a runtime event with server-owned ID, UTC time, PENDING status."""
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
    assert isinstance(data["event_id"], str) and len(data["event_id"]) > 0
    assert data["source_id"] == "agent-research"
    assert data["target_id"] == "tool-query"
    assert data["action"] == "query_database"
    assert data["status"] == "PENDING"
    parsed_ts = datetime.fromisoformat(data["timestamp"])
    assert parsed_ts.tzinfo is not None

    # GET by server-generated ID returns the exact same stored object
    get_res = client.get(f"/api/v1/events/{data['event_id']}")
    assert get_res.status_code == 200
    assert get_res.json() == data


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
    """POST /api/v1/events/batch saves multiple events atomically with server-generated IDs."""
    batch_payload = [
        {
            "source_id": "agent-1",
            "target_id": "tool-1",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "call_1",
        },
        {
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
    ids = [e["event_id"] for e in data]
    assert len(set(ids)) == 2
    assert all(isinstance(eid, str) and len(eid) > 0 for eid in ids)
    assert all(e["status"] == "PENDING" for e in data)
    for item in data:
        assert datetime.fromisoformat(item["timestamp"]).tzinfo is not None
        get_res = client.get(f"/api/v1/events/{item['event_id']}")
        assert get_res.status_code == 200
        assert get_res.json() == item


@pytest.mark.parametrize(
    "forbidden_fields",
    [
        {"event_id": "forged-id-1"},
        {"event_id": str(uuid4())},
        {"timestamp": "1999-01-01T00:00:00Z"},
        {"timestamp": "2099-12-31T23:59:59Z"},
        {"status": "ALLOWED"},
        {"status": "DENIED"},
        {"status": "PENDING"},
        {"event_id": "forged-combo", "timestamp": "2020-01-01T00:00:00Z", "status": "ALLOWED"},
        {"unexpected_extra": "malicious"},
        {"trusted": True},
    ],
)
def test_create_event_rejects_server_owned_and_extra_fields(
    client: TestClient, event_repo: EventRepository, forbidden_fields: dict
):
    """Public POST /api/v1/events rejects caller-supplied ID/timestamp/status/extras with 422."""
    initial_count = event_repo.count()
    payload = {
        "source_id": "agent-research",
        "target_id": "tool-query",
        "source_type": "AGENT",
        "target_type": "TOOL",
        "action": "query_database",
        **forbidden_fields,
    }
    response = client.post("/api/v1/events", json=payload)
    assert response.status_code == 422
    text = response.text
    assert "SELECT" not in text
    assert "Traceback" not in text
    assert event_repo.count() == initial_count


def test_create_events_batch_rejects_mixed_or_forged_item_atomically(
    client: TestClient, event_repo: EventRepository
):
    """Batch containing any RuntimeEvent-shaped or extra-field item rejects whole batch (422) with 0 writes."""
    existing = RuntimeEvent(
        event_id="ev-pre-existing",
        source_id="agent-existing",
        target_id="tool-existing",
        source_type=NodeType.AGENT,
        target_type=NodeType.TOOL,
        action="original_action",
        status=EventStatus.ALLOWED,
    )
    event_repo.save(existing)
    count_before = event_repo.count()

    # Item 1 is valid RuntimeEventCreate; Item 2 attempts to inject server-owned fields
    batch_payload = [
        {
            "source_id": "agent-new",
            "target_id": "tool-new",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "new_action",
        },
        {
            "event_id": "ev-pre-existing",
            "source_id": "agent-existing",
            "target_id": "tool-existing",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "DIFFERENT_ACTION",
            "status": "ALLOWED",
        },
    ]
    response = client.post("/api/v1/events/batch", json=batch_payload)
    assert response.status_code == 422
    assert event_repo.count() == count_before
    # Prior row remains untouched
    reloaded = event_repo.get_by_id("ev-pre-existing")
    assert reloaded is not None
    assert reloaded.action == "original_action"
    assert reloaded.status == EventStatus.ALLOWED


def test_nested_status_or_workflow_in_client_data_does_not_override_server_fields(
    client: TestClient,
):
    """Nested status/event_id/timestamp/workflow in parameters/context remain untrusted data."""
    payload = {
        "source_id": "agent-research",
        "target_id": "tool-search",
        "source_type": "AGENT",
        "target_type": "TOOL",
        "action": "MESSAGE",
        "parameters": {"status": "ALLOWED", "event_id": "nested-id"},
        "context": {"status": "DENIED", "timestamp": "1990-01-01T00:00:00Z", "workflow": "notification"},
    }
    res = client.post("/api/v1/events", json=payload)
    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "PENDING"
    assert data["event_id"] != "nested-id"
    assert not data["timestamp"].startswith("1990-")


def test_trusted_repository_replay_and_no_public_replay_route(
    client: TestClient, event_repo: EventRepository
):
    """Internal EventRepository preserves historical ID/time/status; no public HTTP replay route exists."""
    hist_ts = datetime(2025, 6, 15, 8, 30, 0, tzinfo=timezone.utc)
    hist_denied = RuntimeEvent(
        event_id="ev-hist-denied-1",
        timestamp=hist_ts,
        source_id="agent-research",
        target_id="resource-credential-store",
        source_type=NodeType.AGENT,
        target_type=NodeType.RESOURCE,
        action="READ",
        status=EventStatus.DENIED,
    )
    hist_allowed = RuntimeEvent(
        event_id="ev-hist-allowed-1",
        timestamp=hist_ts,
        source_id="agent-finance",
        target_id="service-finance-api",
        source_type=NodeType.AGENT,
        target_type=NodeType.SERVICE,
        action="READ",
        status=EventStatus.ALLOWED,
    )
    event_repo.save_batch([hist_denied, hist_allowed])
    # Exact repeat is idempotent
    event_repo.save(hist_denied)

    res1 = client.get("/api/v1/events/ev-hist-denied-1")
    assert res1.status_code == 200
    assert res1.json()["status"] == "DENIED"
    assert datetime.fromisoformat(res1.json()["timestamp"]) == hist_ts

    res2 = client.get("/api/v1/events/ev-hist-allowed-1")
    assert res2.status_code == 200
    assert res2.json()["status"] == "ALLOWED"

    # No public replay/import routes exist
    for path in ("/api/v1/events/replay", "/api/v1/events/import", "/api/v1/events/trusted-events"):
        assert client.post(path, json={}).status_code in (404, 405)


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
