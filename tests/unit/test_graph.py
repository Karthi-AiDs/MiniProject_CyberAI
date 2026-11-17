"""
CyberSentinel — Phase 4 Dynamic Security Graph Engine Tests

Tests cover:
- Node operations: add, get, update, remove, list, duplicate rejection
- Configured relationship operations: add, enable/disable, remove, query
- Observed interaction operations: event ingestion, idempotency, validation
- Graph queries: neighbors, edges_between, filtering
- Snapshots: JSON-serializable, deterministic, statistics
- Validation: structural consistency checks
- Integration: bootstrap from Phase 2, replay Phase 3, consumer subscription
- No security classification occurs
"""

import json
import pytest
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from app.common.enums import (
    NodeType, NodeStatus, AgentType, AgentStatus,
    RelationshipType, EdgeKind, EventStatus,
)
from app.common.errors import (
    EntityNotFoundError, DuplicateEntityError, GraphError,
)
from app.models.agent import Agent
from app.models.tool import Tool
from app.models.service import Service
from app.models.resource import Resource
from app.models.relationship import Relationship
from app.models.event import RuntimeEvent
from app.graph.engine import SecurityGraph, _relationship_key, _event_key
from app.graph.builder import GraphBuilder
from app.monitoring.monitor import RuntimeMonitor
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID,
    SEARCH_TOOL_ID, ANALYSIS_TOOL_ID, ADMIN_TOOL_ID, DATABASE_TOOL_ID,
    KNOWLEDGE_API_ID, FINANCE_API_ID, NOTIFICATION_ID,
    KNOWLEDGE_DB_ID, FINANCIAL_DB_ID, CREDENTIAL_STORE_ID,
    REL_PLANNER_RESEARCH_ID, REL_PLANNER_ANALYSIS_ID, REL_PLANNER_FINANCE_ID,
    REL_RESEARCH_SEARCH_ID, REL_SEARCH_KNOWLEDGE_API_ID,
    REL_KNOWLEDGE_API_DB_ID, REL_ANALYSIS_TOOL_ID,
    REL_FINANCE_API_REL_ID, REL_FINANCE_API_DB_ID,
)


# ── Helpers ──────────────────────────────────────

def _make_agent(id="test-agent", name="Test Agent", trust_score=50):
    return Agent(id=id, name=name, type=AgentType.DATA_AGENT, trust_score=trust_score)

def _make_tool(id="test-tool", name="Test Tool", sensitivity=30):
    return Tool(id=id, name=name, tool_type="general", sensitivity=sensitivity)

def _make_service(id="test-service", name="Test Service", sensitivity=20):
    return Service(id=id, name=name, service_type="api", sensitivity=sensitivity)

def _make_resource(id="test-resource", name="Test Resource", sensitivity=50):
    return Resource(id=id, name=name, resource_type="database", sensitivity=sensitivity)

def _make_relationship(id="test-rel", source="a", target="b"):
    return Relationship(
        id=id, source_id=source, target_id=target,
        relationship_type=RelationshipType.COMMUNICATES_WITH,
        permissions=["READ"], risk=10.0, enabled=True,
    )

def _make_event(
    event_id=None, source_id="a", target_id="b",
    source_type=NodeType.AGENT, target_type=NodeType.AGENT,
    action="MESSAGE", timestamp=None,
):
    return RuntimeEvent(
        event_id=event_id if event_id is not None else str(uuid4()),
        timestamp=timestamp or datetime(2026, 1, 1, tzinfo=timezone.utc),
        source_id=source_id, target_id=target_id,
        source_type=source_type, target_type=target_type,
        action=action, status=EventStatus.PENDING,
    )


# ═══════════════════════════════════════════════════
# NODE OPERATION TESTS
# ═══════════════════════════════════════════════════

class TestNodeOperations:

    def test_add_agent_node(self):
        g = SecurityGraph()
        agent = _make_agent()
        g.add_node(agent)
        assert g.has_node("test-agent")
        assert g.node_count == 1

    def test_add_tool_node(self):
        g = SecurityGraph()
        g.add_node(_make_tool())
        attrs = g.get_node("test-tool")
        assert attrs["node_type"] == NodeType.TOOL
        assert attrs["sensitivity"] == 30

    def test_add_service_node(self):
        g = SecurityGraph()
        g.add_node(_make_service())
        attrs = g.get_node("test-service")
        assert attrs["node_type"] == NodeType.SERVICE

    def test_add_resource_node(self):
        g = SecurityGraph()
        g.add_node(_make_resource())
        attrs = g.get_node("test-resource")
        assert attrs["node_type"] == NodeType.RESOURCE
        assert attrs["sensitivity"] == 50

    def test_get_node_attributes(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a1", name="Agent One", trust_score=85))
        attrs = g.get_node("a1")
        assert attrs["node_id"] == "a1"
        assert attrs["name"] == "Agent One"
        assert attrs["trust_score"] == 85
        assert attrs["node_type"] == NodeType.AGENT
        assert attrs["status"] == "ACTIVE"

    def test_get_nonexistent_node_raises(self):
        g = SecurityGraph()
        with pytest.raises(EntityNotFoundError):
            g.get_node("nonexistent")

    def test_duplicate_node_rejected(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="dup"))
        with pytest.raises(DuplicateEntityError):
            g.add_node(_make_agent(id="dup"))

    def test_update_node(self):
        g = SecurityGraph()
        agent = _make_agent(id="a1", trust_score=50)
        g.add_node(agent)
        updated = _make_agent(id="a1", trust_score=90)
        g.update_node(updated)
        assert g.get_node("a1")["trust_score"] == 90

    def test_update_nonexistent_raises(self):
        g = SecurityGraph()
        with pytest.raises(EntityNotFoundError):
            g.update_node(_make_agent(id="missing"))

    def test_update_node_type_change_rejected(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="x"))
        with pytest.raises(GraphError):
            g.update_node(_make_tool(id="x"))

    def test_remove_node(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.remove_node("a")
        assert not g.has_node("a")
        assert g.node_count == 0

    def test_remove_nonexistent_raises(self):
        g = SecurityGraph()
        with pytest.raises(EntityNotFoundError):
            g.remove_node("missing")

    def test_remove_node_removes_edges(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.remove_node("a")
        assert g.edge_count == 0

    def test_list_nodes_all(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a1"))
        g.add_node(_make_tool(id="t1"))
        assert len(g.list_nodes()) == 2

    def test_list_nodes_filtered(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a1"))
        g.add_node(_make_agent(id="a2"))
        g.add_node(_make_tool(id="t1"))
        agents = g.list_nodes(node_type=NodeType.AGENT)
        assert len(agents) == 2
        assert all(n["node_type"] == NodeType.AGENT for n in agents)

    def test_list_nodes_empty(self):
        g = SecurityGraph()
        assert g.list_nodes() == []


# ═══════════════════════════════════════════════════
# CONFIGURED RELATIONSHIP TESTS
# ═══════════════════════════════════════════════════

class TestConfiguredRelationships:

    def test_add_relationship(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_tool(id="b"))
        rel = _make_relationship(id="r1", source="a", target="b")
        g.add_configured_relationship(rel)
        assert g.has_configured_relationship("r1")
        assert g.edge_count == 1

    def test_relationship_preserves_attributes(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        rel = Relationship(
            id="r1", source_id="a", target_id="b",
            relationship_type=RelationshipType.DELEGATES_TO,
            permissions=["DELEGATE", "MESSAGE"], risk=15.0, enabled=True,
        )
        g.add_configured_relationship(rel)
        rels = g.get_configured_relationships(source_id="a")
        assert len(rels) == 1
        r = rels[0]
        assert r["relationship_id"] == "r1"
        assert r["relationship_type"] == "DELEGATES_TO"
        assert r["permissions"] == ["DELEGATE", "MESSAGE"]
        assert r["risk"] == 15.0
        assert r["enabled"] is True
        assert r["edge_kind"] == EdgeKind.CONFIGURED_RELATIONSHIP

    def test_relationship_missing_source_rejected(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="b"))
        with pytest.raises(EntityNotFoundError):
            g.add_configured_relationship(_make_relationship(source="missing", target="b"))

    def test_relationship_missing_target_rejected(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        with pytest.raises(EntityNotFoundError):
            g.add_configured_relationship(_make_relationship(source="a", target="missing"))

    def test_duplicate_relationship_rejected(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        rel = _make_relationship(id="r1", source="a", target="b")
        g.add_configured_relationship(rel)
        with pytest.raises(DuplicateEntityError):
            g.add_configured_relationship(rel)

    def test_enable_relationship(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        rel = Relationship(
            id="r1", source_id="a", target_id="b",
            relationship_type=RelationshipType.COMMUNICATES_WITH,
            enabled=False,
        )
        g.add_configured_relationship(rel)
        rels = g.get_configured_relationships(source_id="a")
        assert rels[0]["enabled"] is False
        g.enable_configured_relationship("r1")
        rels = g.get_configured_relationships(source_id="a")
        assert rels[0]["enabled"] is True

    def test_disable_relationship(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.disable_configured_relationship("r1")
        rels = g.get_configured_relationships(source_id="a")
        assert rels[0]["enabled"] is False

    def test_enable_nonexistent_raises(self):
        g = SecurityGraph()
        with pytest.raises(GraphError):
            g.enable_configured_relationship("missing")

    def test_remove_relationship(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.remove_configured_relationship("r1")
        assert not g.has_configured_relationship("r1")
        assert g.edge_count == 0

    def test_remove_nonexistent_relationship_raises(self):
        g = SecurityGraph()
        with pytest.raises(GraphError):
            g.remove_configured_relationship("missing")

    def test_remove_relationship_preserves_observed_events(self):
        """Removing a configured relationship must NOT remove observed events."""
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        event = _make_event(event_id="e1", source_id="a", target_id="b")
        g.observe_event(event)
        assert g.edge_count == 2
        g.remove_configured_relationship("r1")
        assert g.edge_count == 1
        assert g.has_observed_interaction("e1")
        assert not g.has_configured_relationship("r1")

    def test_update_relationship(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        rel = _make_relationship(id="r1", source="a", target="b")
        g.add_configured_relationship(rel)
        rel_updated = Relationship(
            id="r1", source_id="a", target_id="b",
            relationship_type=RelationshipType.DELEGATES_TO,
            permissions=["DELEGATE"], risk=50.0, enabled=False,
        )
        g.update_configured_relationship(rel_updated)
        rels = g.get_configured_relationships(source_id="a")
        assert rels[0]["relationship_type"] == "DELEGATES_TO"
        assert rels[0]["risk"] == 50.0
        assert rels[0]["enabled"] is False

    def test_get_relationships_filtered_by_source(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_node(_make_agent(id="c"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.add_configured_relationship(_make_relationship(id="r2", source="a", target="c"))
        g.add_configured_relationship(_make_relationship(id="r3", source="b", target="c"))
        rels = g.get_configured_relationships(source_id="a")
        assert len(rels) == 2

    def test_get_relationships_filtered_by_target(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_node(_make_agent(id="c"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="c"))
        g.add_configured_relationship(_make_relationship(id="r2", source="b", target="c"))
        rels = g.get_configured_relationships(target_id="c")
        assert len(rels) == 2

    def test_configured_separate_from_observed(self):
        """Configured relationships and observed interactions are distinct."""
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.observe_event(_make_event(event_id="e1", source_id="a", target_id="b"))
        assert g.edge_count == 2
        assert len(g.get_configured_relationships()) == 1
        assert len(g.get_observed_interactions()) == 1


# ═══════════════════════════════════════════════════
# OBSERVED INTERACTION TESTS
# ═══════════════════════════════════════════════════

class TestObservedInteractions:

    def test_observe_valid_event(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        event = _make_event(event_id="e1", source_id="a", target_id="b")
        g.observe_event(event)
        assert g.has_observed_interaction("e1")

    def test_observe_preserves_metadata(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_tool(id="b"))
        ts = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
        event = RuntimeEvent(
            event_id="e1", timestamp=ts,
            source_id="a", target_id="b",
            source_type=NodeType.AGENT, target_type=NodeType.TOOL,
            action="INVOKE", permission="EXECUTE",
            resource_id="res-1", status=EventStatus.PENDING,
        )
        g.observe_event(event)
        interactions = g.get_observed_interactions(source_id="a")
        assert len(interactions) == 1
        i = interactions[0]
        assert i["event_id"] == "e1"
        assert i["action"] == "INVOKE"
        assert i["permission"] == "EXECUTE"
        assert i["resource_id"] == "res-1"
        assert i["status"] == "PENDING"
        assert i["timestamp"] == ts.isoformat()

    def test_observe_missing_source_raises(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="b"))
        with pytest.raises(EntityNotFoundError):
            g.observe_event(_make_event(source_id="missing", target_id="b"))

    def test_observe_missing_target_raises(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        with pytest.raises(EntityNotFoundError):
            g.observe_event(_make_event(source_id="a", target_id="missing"))

    def test_observe_source_type_mismatch_raises(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        event = _make_event(
            source_id="a", target_id="b",
            source_type=NodeType.TOOL,  # Wrong — it's an AGENT
        )
        with pytest.raises(GraphError, match="mismatch"):
            g.observe_event(event)

    def test_observe_target_type_mismatch_raises(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_tool(id="b"))
        event = _make_event(
            source_id="a", target_id="b",
            source_type=NodeType.AGENT, target_type=NodeType.SERVICE,
        )
        with pytest.raises(GraphError, match="mismatch"):
            g.observe_event(event)

    def test_invalid_event_no_partial_mutation(self):
        """A rejected event must not partially modify the graph."""
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        initial_edges = g.edge_count
        with pytest.raises(EntityNotFoundError):
            g.observe_event(_make_event(source_id="a", target_id="missing"))
        assert g.edge_count == initial_edges

    def test_duplicate_event_idempotent(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        event = _make_event(event_id="e1", source_id="a", target_id="b")
        g.observe_event(event)
        g.observe_event(event)  # same event again
        assert g.edge_count == 1  # no duplicate

    def test_pending_status_preserved(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        event = _make_event(event_id="e1", source_id="a", target_id="b")
        g.observe_event(event)
        interactions = g.get_observed_interactions()
        assert interactions[0]["status"] == "PENDING"

    def test_timestamps_preserved(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        ts = datetime(2026, 3, 15, 10, 30, 0, tzinfo=timezone.utc)
        event = _make_event(event_id="e1", source_id="a", target_id="b", timestamp=ts)
        g.observe_event(event)
        interactions = g.get_observed_interactions()
        assert interactions[0]["timestamp"] == ts.isoformat()

    def test_get_observed_filtered_by_source(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_node(_make_agent(id="c"))
        g.observe_event(_make_event(event_id="e1", source_id="a", target_id="b"))
        g.observe_event(_make_event(event_id="e2", source_id="a", target_id="c"))
        g.observe_event(_make_event(event_id="e3", source_id="b", target_id="c"))
        results = g.get_observed_interactions(source_id="a")
        assert len(results) == 2

    def test_get_observed_filtered_by_target(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_node(_make_agent(id="c"))
        g.observe_event(_make_event(event_id="e1", source_id="a", target_id="c"))
        g.observe_event(_make_event(event_id="e2", source_id="b", target_id="c"))
        results = g.get_observed_interactions(target_id="c")
        assert len(results) == 2


# ═══════════════════════════════════════════════════
# GRAPH QUERY TESTS
# ═══════════════════════════════════════════════════

class TestGraphQueries:

    def test_get_neighbors_out(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_node(_make_agent(id="c"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.add_configured_relationship(_make_relationship(id="r2", source="a", target="c"))
        neighbors = g.get_neighbors("a", direction="out")
        assert sorted(neighbors) == ["b", "c"]

    def test_get_neighbors_in(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_node(_make_agent(id="c"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="c"))
        g.add_configured_relationship(_make_relationship(id="r2", source="b", target="c"))
        neighbors = g.get_neighbors("c", direction="in")
        assert sorted(neighbors) == ["a", "b"]

    def test_get_neighbors_both(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_node(_make_agent(id="c"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.add_configured_relationship(_make_relationship(id="r2", source="c", target="b"))
        neighbors = g.get_neighbors("b", direction="both")
        assert sorted(neighbors) == ["a", "c"]

    def test_get_neighbors_filtered_by_edge_kind(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_node(_make_agent(id="c"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.observe_event(_make_event(event_id="e1", source_id="a", target_id="c"))
        # Only configured neighbors
        n_conf = g.get_neighbors("a", edge_kind=EdgeKind.CONFIGURED_RELATIONSHIP)
        assert n_conf == ["b"]
        # Only observed neighbors
        n_obs = g.get_neighbors("a", edge_kind=EdgeKind.OBSERVED_INTERACTION)
        assert n_obs == ["c"]

    def test_get_neighbors_nonexistent_raises(self):
        g = SecurityGraph()
        with pytest.raises(EntityNotFoundError):
            g.get_neighbors("missing")

    def test_get_edges_between(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.observe_event(_make_event(event_id="e1", source_id="a", target_id="b"))
        edges = g.get_edges_between("a", "b")
        assert len(edges) == 2

    def test_get_edges_between_filtered(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.observe_event(_make_event(event_id="e1", source_id="a", target_id="b"))
        conf = g.get_edges_between("a", "b", edge_kind=EdgeKind.CONFIGURED_RELATIONSHIP)
        obs = g.get_edges_between("a", "b", edge_kind=EdgeKind.OBSERVED_INTERACTION)
        assert len(conf) == 1
        assert len(obs) == 1

    def test_get_edges_between_nonexistent(self):
        g = SecurityGraph()
        assert g.get_edges_between("x", "y") == []

    def test_edge_count(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.observe_event(_make_event(event_id="e1", source_id="a", target_id="b"))
        assert g.edge_count == 2


# ═══════════════════════════════════════════════════
# SNAPSHOT TESTS
# ═══════════════════════════════════════════════════

class TestSnapshots:

    def test_snapshot_is_json_serializable(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_tool(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.observe_event(_make_event(
            event_id="e1", source_id="a", target_id="b",
            source_type=NodeType.AGENT, target_type=NodeType.TOOL,
        ))
        snapshot = g.get_graph_snapshot()
        # This will raise if not serializable
        serialized = json.dumps(snapshot)
        assert isinstance(serialized, str)

    def test_snapshot_contains_nodes(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_tool(id="b"))
        snapshot = g.get_graph_snapshot()
        assert len(snapshot["nodes"]) == 2

    def test_snapshot_contains_edges(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        snapshot = g.get_graph_snapshot()
        assert len(snapshot["edges"]) == 1

    def test_snapshot_statistics(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_tool(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.observe_event(_make_event(
            event_id="e1", source_id="a", target_id="b",
            source_type=NodeType.AGENT, target_type=NodeType.TOOL,
        ))
        snapshot = g.get_graph_snapshot()
        stats = snapshot["statistics"]
        assert stats["total_nodes"] == 2
        assert stats["total_edges"] == 2
        assert stats["node_types"]["AGENT"] == 1
        assert stats["node_types"]["TOOL"] == 1
        assert stats["edge_kinds"]["CONFIGURED_RELATIONSHIP"] == 1
        assert stats["edge_kinds"]["OBSERVED_INTERACTION"] == 1

    def test_snapshot_deterministic_ordering(self):
        """Two snapshots of the same graph must be identical."""
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        s1 = json.dumps(g.get_graph_snapshot(), sort_keys=True)
        s2 = json.dumps(g.get_graph_snapshot(), sort_keys=True)
        assert s1 == s2

    def test_empty_snapshot(self):
        g = SecurityGraph()
        snapshot = g.get_graph_snapshot()
        assert snapshot["nodes"] == []
        assert snapshot["edges"] == []
        assert snapshot["statistics"]["total_nodes"] == 0
        assert snapshot["statistics"]["total_edges"] == 0


# ═══════════════════════════════════════════════════
# VALIDATION TESTS
# ═══════════════════════════════════════════════════

class TestValidation:

    def test_valid_graph_no_issues(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        issues = g.validate_graph()
        assert issues == []

    def test_empty_graph_valid(self):
        g = SecurityGraph()
        issues = g.validate_graph()
        assert issues == []

    def test_full_environment_graph_valid(self):
        """Graph built from Phase 2 environment should be structurally valid."""
        env = build_default_environment()
        builder = GraphBuilder(env)
        builder.build()
        issues = builder.graph.validate_graph()
        assert issues == []


# ═══════════════════════════════════════════════════
# RESET TESTS
# ═══════════════════════════════════════════════════

class TestReset:

    def test_reset_clears_graph(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.add_node(_make_agent(id="b"))
        g.add_configured_relationship(_make_relationship(id="r1", source="a", target="b"))
        g.reset()
        assert g.node_count == 0
        assert g.edge_count == 0

    def test_reset_allows_rebuild(self):
        g = SecurityGraph()
        g.add_node(_make_agent(id="a"))
        g.reset()
        g.add_node(_make_agent(id="a"))  # should not raise
        assert g.node_count == 1


# ═══════════════════════════════════════════════════
# EDGE KEY TESTS
# ═══════════════════════════════════════════════════

class TestEdgeKeys:

    def test_relationship_key_format(self):
        assert _relationship_key("r1") == "relationship:r1"

    def test_event_key_format(self):
        assert _event_key("e1") == "event:e1"

    def test_keys_are_distinct(self):
        assert _relationship_key("x") != _event_key("x")


# ═══════════════════════════════════════════════════
# INTEGRATION — BOOTSTRAP FROM PHASE 2
# ═══════════════════════════════════════════════════

class TestBootstrapFromEnvironment:
    """Test building the graph from the Phase 2 simulation environment."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    @pytest.fixture
    def graph(self, env):
        builder = GraphBuilder(env)
        builder.build()
        return builder.graph

    # ── Node Verification ────────────────────────

    def test_all_agents_present(self, graph):
        for aid in [PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID]:
            assert graph.has_node(aid)
            assert graph.get_node(aid)["node_type"] == NodeType.AGENT

    def test_all_tools_present(self, graph):
        for tid in [SEARCH_TOOL_ID, ANALYSIS_TOOL_ID, ADMIN_TOOL_ID, DATABASE_TOOL_ID]:
            assert graph.has_node(tid)
            assert graph.get_node(tid)["node_type"] == NodeType.TOOL

    def test_all_services_present(self, graph):
        for sid in [KNOWLEDGE_API_ID, FINANCE_API_ID, NOTIFICATION_ID]:
            assert graph.has_node(sid)
            assert graph.get_node(sid)["node_type"] == NodeType.SERVICE

    def test_all_resources_present(self, graph):
        for rid in [KNOWLEDGE_DB_ID, FINANCIAL_DB_ID, CREDENTIAL_STORE_ID]:
            assert graph.has_node(rid)
            assert graph.get_node(rid)["node_type"] == NodeType.RESOURCE

    def test_total_node_count(self, graph):
        # 4 agents + 4 tools + 3 services + 3 resources = 14
        assert graph.node_count == 14

    # ── Relationship Verification ────────────────

    def test_nine_configured_relationships(self, graph):
        rels = graph.get_configured_relationships()
        assert len(rels) == 9

    def test_all_relationship_ids_present(self, graph):
        expected_ids = [
            REL_PLANNER_RESEARCH_ID, REL_PLANNER_ANALYSIS_ID, REL_PLANNER_FINANCE_ID,
            REL_RESEARCH_SEARCH_ID, REL_SEARCH_KNOWLEDGE_API_ID,
            REL_KNOWLEDGE_API_DB_ID, REL_ANALYSIS_TOOL_ID,
            REL_FINANCE_API_REL_ID, REL_FINANCE_API_DB_ID,
        ]
        for rid in expected_ids:
            assert graph.has_configured_relationship(rid), f"Missing relationship {rid}"

    def test_planner_delegates_to_research(self, graph):
        edges = graph.get_edges_between(
            PLANNER_ID, RESEARCH_ID,
            edge_kind=EdgeKind.CONFIGURED_RELATIONSHIP,
        )
        assert len(edges) == 1
        assert edges[0]["relationship_type"] == "DELEGATES_TO"

    def test_no_observed_events_at_bootstrap(self, graph):
        """Before running a scenario, no observed interactions exist."""
        interactions = graph.get_observed_interactions()
        assert len(interactions) == 0

    def test_graph_structurally_valid(self, graph):
        issues = graph.validate_graph()
        assert issues == []

    def test_snapshot_serializable(self, graph):
        snapshot = graph.get_graph_snapshot()
        json.dumps(snapshot)  # must not raise


# ═══════════════════════════════════════════════════
# INTEGRATION — REPLAY PHASE 3 EVENTS
# ═══════════════════════════════════════════════════

class TestReplayPhase3Events:
    """Test replaying existing Phase 3 events into the graph."""

    @pytest.fixture
    def setup(self):
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        events = monitor.run_scenario("NORMAL_OPERATION")
        builder = GraphBuilder(env, monitor)
        builder.build()
        return builder, monitor, events

    def test_fifteen_observed_interactions(self, setup):
        builder, _, _ = setup
        interactions = builder.graph.get_observed_interactions()
        assert len(interactions) == 15

    def test_event_ids_match(self, setup):
        builder, _, events = setup
        for event in events:
            assert builder.graph.has_observed_interaction(event.event_id)

    def test_configured_relationships_preserved(self, setup):
        builder, _, _ = setup
        rels = builder.graph.get_configured_relationships()
        assert len(rels) == 9

    def test_total_edge_count(self, setup):
        builder, _, _ = setup
        # 9 configured + 15 observed = 24
        assert builder.graph.edge_count == 24


# ═══════════════════════════════════════════════════
# INTEGRATION — CONSUMER SUBSCRIPTION
# ═══════════════════════════════════════════════════

class TestConsumerSubscription:
    """Test that the graph updates automatically via consumer interface."""

    def test_new_events_appear_in_graph(self):
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)
        builder.build()

        # No observed interactions yet
        assert len(builder.graph.get_observed_interactions()) == 0

        # Run scenario — events flow through monitor → consumer → graph
        monitor.run_scenario("NORMAL_OPERATION")

        # Graph should now have all 15 observed interactions
        assert len(builder.graph.get_observed_interactions()) == 15

    def test_events_do_not_create_configured_relationships(self):
        """Observed events must NOT automatically create configured relationships."""
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)
        builder.build()
        rels_before = len(builder.graph.get_configured_relationships())
        monitor.run_scenario("NORMAL_OPERATION")
        rels_after = len(builder.graph.get_configured_relationships())
        assert rels_before == rels_after  # No new configured relationships

    def test_consumer_idempotent_on_rebuild(self):
        """Rebuilding must not create duplicate event edges."""
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)
        builder.build()
        monitor.run_scenario("NORMAL_OPERATION")
        edges1 = builder.graph.edge_count
        builder.rebuild()
        edges2 = builder.graph.edge_count
        assert edges1 == edges2


# ═══════════════════════════════════════════════════
# INTEGRATION — DETERMINISTIC BEHAVIOR
# ═══════════════════════════════════════════════════

class TestDeterministicBehavior:

    def test_rebuild_produces_same_snapshot(self):
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)
        builder.build()
        monitor.run_scenario("NORMAL_OPERATION")
        s1 = json.dumps(builder.graph.get_graph_snapshot(), sort_keys=True)
        builder.rebuild()
        s2 = json.dumps(builder.graph.get_graph_snapshot(), sort_keys=True)
        assert s1 == s2

    def test_independent_builds_produce_equivalent_graphs(self):
        """Two independent build pipelines produce structurally identical graphs."""
        env1 = build_default_environment()
        m1 = RuntimeMonitor(env1)
        b1 = GraphBuilder(env1, m1)
        b1.build()
        m1.run_scenario("NORMAL_OPERATION")

        env2 = build_default_environment()
        m2 = RuntimeMonitor(env2)
        b2 = GraphBuilder(env2, m2)
        b2.build()
        m2.run_scenario("NORMAL_OPERATION")

        snap1 = b1.graph.get_graph_snapshot()
        snap2 = b2.graph.get_graph_snapshot()
        assert snap1["statistics"] == snap2["statistics"]
        assert len(snap1["nodes"]) == len(snap2["nodes"])
        assert len(snap1["edges"]) == len(snap2["edges"])


# ═══════════════════════════════════════════════════
# NO SECURITY CLASSIFICATION
# ═══════════════════════════════════════════════════

class TestNoSecurityClassification:

    def test_graph_does_not_change_event_status(self):
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)
        builder.build()
        monitor.run_scenario("NORMAL_OPERATION")
        for event in monitor.event_store.get_all():
            assert event.status == EventStatus.PENDING

    def test_observed_edges_have_pending_status(self):
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)
        builder.build()
        monitor.run_scenario("NORMAL_OPERATION")
        for interaction in builder.graph.get_observed_interactions():
            assert interaction["status"] == "PENDING"

    def test_no_risk_on_graph_nodes(self):
        """Graph does not add risk_score to nodes (that's the Risk Engine's job)."""
        env = build_default_environment()
        builder = GraphBuilder(env)
        builder.build()
        for node in builder.graph.list_nodes():
            assert "risk_score" not in node

    def test_no_threat_classification(self):
        """Graph does not classify events as malicious."""
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)
        builder.build()
        monitor.run_scenario("NORMAL_OPERATION")
        for interaction in builder.graph.get_observed_interactions():
            assert "is_malicious" not in interaction
            assert "threat_level" not in interaction
