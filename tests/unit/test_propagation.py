"""
CyberSentinel — Unit and Integration Tests for Phase 8 (Attack Propagation Analysis)

Tests cover:
- PropagationConfig defaults and validation
- Source and target validation
- Directed path discovery (direct, multi-hop, cycles, parallel edges)
- Edge-kind separation (POTENTIAL vs OBSERVED)
- Propagation depth calculation (edge-count convention)
- Sensitive target discovery and classification
- Bounded traversal (max_depth, max_paths, truncation)
- Affected subgraph extraction (read-only)
- Traceability and integration with SecuritySignal and RuntimeEvent
- Immutability and state integrity
"""

import pytest
from datetime import datetime, timezone
import networkx as nx

from app.common.enums import (
    NodeType,
    EdgeKind,
    RiskLevel,
    SignalCategory,
    RelationshipType,
    AgentType,
    AgentStatus,
)
from app.common.errors import EntityNotFoundError, ValidationError
from app.models.agent import Agent
from app.models.relationship import Relationship
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID,
    SEARCH_TOOL_ID, ANALYSIS_TOOL_ID, ADMIN_TOOL_ID,
    KNOWLEDGE_API_ID, FINANCE_API_ID, NOTIFICATION_ID,
    KNOWLEDGE_DB_ID, FINANCIAL_DB_ID, CREDENTIAL_STORE_ID,
)
from app.graph.builder import GraphBuilder
from app.graph.engine import SecurityGraph
from app.propagation.config import PropagationConfig, PropagationMode
from app.propagation.models import PropagationRequest, PropagationResult
from app.propagation.engine import PropagationEngine


# ─────────────────────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def default_env():
    """Default simulation environment."""
    return build_default_environment()


@pytest.fixture
def default_graph(default_env):
    """Dynamic security graph populated with default topology."""
    return GraphBuilder(default_env).build()


@pytest.fixture
def propagation_engine(default_graph):
    """PropagationEngine wired to default graph."""
    return PropagationEngine(graph=default_graph)


# ─────────────────────────────────────────────────────────────────────────────
# 1. Configuration & Input Validation Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPropagationConfigAndValidation:
    def test_default_config_values(self):
        config = PropagationConfig()
        assert config.max_depth == 5
        assert config.max_paths == 50
        assert config.sensitive_threshold == 80
        assert config.default_mode == PropagationMode.POTENTIAL

    def test_unknown_source_raises_entity_not_found(self, propagation_engine):
        with pytest.raises(EntityNotFoundError) as exc_info:
            propagation_engine.find_reachable_nodes("nonexistent-node")
        assert "nonexistent-node" in str(exc_info.value)

    def test_unknown_target_raises_entity_not_found(self, propagation_engine):
        with pytest.raises(EntityNotFoundError) as exc_info:
            propagation_engine.find_attack_paths(PLANNER_ID, target_id="nonexistent-target")
        assert "nonexistent-target" in str(exc_info.value)

    def test_invalid_max_depth_raises_validation_error(self, propagation_engine):
        with pytest.raises(ValidationError):
            propagation_engine.find_reachable_nodes(PLANNER_ID, max_depth=0)
        with pytest.raises(ValidationError):
            propagation_engine.find_reachable_nodes(PLANNER_ID, max_depth=-1)

    def test_invalid_max_paths_raises_validation_error(self, propagation_engine):
        with pytest.raises(ValidationError):
            propagation_engine.find_attack_paths(PLANNER_ID, max_paths=0)

    def test_source_equals_target(self, propagation_engine):
        paths, is_truncated = propagation_engine.find_attack_paths(PLANNER_ID, target_id=PLANNER_ID)
        assert paths == []
        assert is_truncated is False

        depth = propagation_engine.calculate_propagation_depth(PLANNER_ID, target_id=PLANNER_ID)
        assert depth == 0


# ─────────────────────────────────────────────────────────────────────────────
# 2. Directed Path Discovery & Topology Traversal
# ─────────────────────────────────────────────────────────────────────────────

class TestDirectedPathDiscovery:
    def test_direct_path_discovery(self, propagation_engine):
        """Planner -> Research Agent is a direct 1-hop configured relationship."""
        paths, is_truncated = propagation_engine.find_attack_paths(
            source_id=PLANNER_ID,
            target_id=RESEARCH_ID,
            mode=PropagationMode.POTENTIAL,
        )
        assert len(paths) == 1
        path = paths[0]
        assert path.source_id == PLANNER_ID
        assert path.target_id == RESEARCH_ID
        assert path.nodes == [PLANNER_ID, RESEARCH_ID]
        assert path.edges == ["relationship:rel-planner-research"]
        assert path.depth == 1
        assert path.risk == 0.0
        assert is_truncated is False

    def test_multi_hop_path_discovery(self, propagation_engine):
        """Research Agent -> Search Tool -> Knowledge API -> Knowledge DB (3 hops)."""
        paths, is_truncated = propagation_engine.find_attack_paths(
            source_id=RESEARCH_ID,
            target_id=KNOWLEDGE_DB_ID,
            mode=PropagationMode.POTENTIAL,
        )
        assert len(paths) == 1
        path = paths[0]
        assert path.nodes == [RESEARCH_ID, SEARCH_TOOL_ID, KNOWLEDGE_API_ID, KNOWLEDGE_DB_ID]
        assert path.edges == [
            "relationship:rel-research-search",
            "relationship:rel-search-knowledge-api",
            "relationship:rel-knowledge-api-db",
        ]
        assert path.depth == 3
        assert is_truncated is False

    def test_reverse_direction_has_no_path(self, propagation_engine):
        """Relationships are strictly directed: Knowledge DB -> Research Agent must return no path."""
        paths, _ = propagation_engine.find_attack_paths(
            source_id=KNOWLEDGE_DB_ID,
            target_id=RESEARCH_ID,
            mode=PropagationMode.POTENTIAL,
        )
        assert paths == []

    def test_unreachable_node_returns_empty_paths(self, propagation_engine):
        """Research Agent has no configured relationship path to Financial DB."""
        paths, _ = propagation_engine.find_attack_paths(
            source_id=RESEARCH_ID,
            target_id=FINANCIAL_DB_ID,
            mode=PropagationMode.POTENTIAL,
        )
        assert paths == []

    def test_isolated_node_has_no_paths_or_reachable_nodes(self, propagation_engine):
        """Credential Store has no configured incoming or outgoing edges."""
        reachable = propagation_engine.find_reachable_nodes(CREDENTIAL_STORE_ID)
        assert reachable == []

        paths, _ = propagation_engine.find_attack_paths(CREDENTIAL_STORE_ID)
        assert paths == []

    def test_disabled_relationship_not_traversed_in_potential_mode(self, default_graph):
        """Disabled relationships must be ignored in potential mode."""
        default_graph.disable_configured_relationship("rel-research-search")
        engine = PropagationEngine(graph=default_graph)

        paths, _ = engine.find_attack_paths(
            source_id=RESEARCH_ID,
            target_id=KNOWLEDGE_DB_ID,
            mode=PropagationMode.POTENTIAL,
        )
        assert paths == []
        reachable = engine.find_reachable_nodes(RESEARCH_ID, mode=PropagationMode.POTENTIAL)
        assert SEARCH_TOOL_ID not in reachable

    def test_cycle_handling_terminates_without_repeating_nodes(self):
        """Graphs with cycles must terminate cleanly without infinite recursion."""
        graph = SecurityGraph()
        agent_a = Agent(id="node-a", name="Node A", type=AgentType.ORCHESTRATOR, status=AgentStatus.ACTIVE)
        agent_b = Agent(id="node-b", name="Node B", type=AgentType.RESEARCH_AGENT, status=AgentStatus.ACTIVE)
        graph.add_node(agent_a)
        graph.add_node(agent_b)

        # Create cycle A -> B -> A
        rel_ab = Relationship(id="rel-ab", source_id="node-a", target_id="node-b", relationship_type=RelationshipType.COMMUNICATES_WITH)
        rel_ba = Relationship(id="rel-ba", source_id="node-b", target_id="node-a", relationship_type=RelationshipType.COMMUNICATES_WITH)
        graph.add_configured_relationship(rel_ab)
        graph.add_configured_relationship(rel_ba)

        engine = PropagationEngine(graph=graph)
        paths, is_truncated = engine.find_attack_paths("node-a")

        # Must discover simple path A -> B, but not repeat A -> B -> A
        assert len(paths) == 1
        assert paths[0].nodes == ["node-a", "node-b"]
        assert is_truncated is False

    def test_parallel_edges_between_same_node_pair(self):
        """Multiple distinct configured relationships between same node pair are preserved."""
        graph = SecurityGraph()
        agent_a = Agent(id="node-a", name="Node A", type=AgentType.ORCHESTRATOR, status=AgentStatus.ACTIVE)
        agent_b = Agent(id="node-b", name="Node B", type=AgentType.RESEARCH_AGENT, status=AgentStatus.ACTIVE)
        graph.add_node(agent_a)
        graph.add_node(agent_b)

        rel1 = Relationship(id="rel-1", source_id="node-a", target_id="node-b", relationship_type=RelationshipType.DELEGATES_TO)
        rel2 = Relationship(id="rel-2", source_id="node-a", target_id="node-b", relationship_type=RelationshipType.COMMUNICATES_WITH)
        graph.add_configured_relationship(rel1)
        graph.add_configured_relationship(rel2)

        engine = PropagationEngine(graph=graph)
        paths, _ = engine.find_attack_paths("node-a", target_id="node-b")

        # Two distinct edge routes between node-a and node-b
        assert len(paths) == 2
        edge_keys = [p.edges[0] for p in paths]
        assert "relationship:rel-1" in edge_keys
        assert "relationship:rel-2" in edge_keys


# ─────────────────────────────────────────────────────────────────────────────
# 3. Edge-Kind Separation: Mode A (POTENTIAL) vs Mode B (OBSERVED)
# ─────────────────────────────────────────────────────────────────────────────

class TestEdgeKindSeparation:
    def test_potential_mode_ignores_observed_edges(self, default_graph):
        """Observed interaction edges must NOT be traversed in POTENTIAL mode."""
        engine = PropagationEngine(graph=default_graph)

        # Observe an unauthorized interaction: Research Agent -> Admin Tool
        event = RuntimeEvent(
            event_id="evt-unauthorized-1",
            source_id=RESEARCH_ID,
            target_id=ADMIN_TOOL_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        default_graph.observe_event(event)

        # Potential mode: Admin Tool must NOT be reachable
        potential_reachable = engine.find_reachable_nodes(RESEARCH_ID, mode=PropagationMode.POTENTIAL)
        assert ADMIN_TOOL_ID not in potential_reachable

        potential_paths, _ = engine.find_attack_paths(
            RESEARCH_ID, target_id=ADMIN_TOOL_ID, mode=PropagationMode.POTENTIAL
        )
        assert potential_paths == []

    def test_observed_mode_traverses_only_observed_edges(self, default_graph):
        """OBSERVED mode must traverse only OBSERVED_INTERACTION edges."""
        engine = PropagationEngine(graph=default_graph)

        # Record events: Research Agent -> Search Tool -> Admin Tool
        evt1 = RuntimeEvent(
            event_id="evt-1",
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        evt2 = RuntimeEvent(
            event_id="evt-2",
            source_id=SEARCH_TOOL_ID,
            target_id=ADMIN_TOOL_ID,
            source_type=NodeType.TOOL,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        default_graph.observe_event(evt1)
        default_graph.observe_event(evt2)

        observed_paths, _ = engine.find_attack_paths(
            RESEARCH_ID, target_id=ADMIN_TOOL_ID, mode=PropagationMode.OBSERVED
        )
        assert len(observed_paths) == 1
        path = observed_paths[0]
        assert path.nodes == [RESEARCH_ID, SEARCH_TOOL_ID, ADMIN_TOOL_ID]
        assert path.edges == ["event:evt-1", "event:evt-2"]
        assert path.depth == 2

        # Knowledge API was not observed, so should not be reachable in OBSERVED mode
        observed_reachable = engine.find_reachable_nodes(RESEARCH_ID, mode=PropagationMode.OBSERVED)
        assert KNOWLEDGE_API_ID not in observed_reachable

    def test_distinct_edge_keys_preserved(self, default_graph):
        """Ensures relationship:<id> and event:<id> keys are accurately captured."""
        engine = PropagationEngine(graph=default_graph)
        evt = RuntimeEvent(
            event_id="evt-planner-res",
            source_id=PLANNER_ID,
            target_id=RESEARCH_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
            action="MESSAGE",
        )
        default_graph.observe_event(evt)

        pot_paths, _ = engine.find_attack_paths(PLANNER_ID, target_id=RESEARCH_ID, mode=PropagationMode.POTENTIAL)
        obs_paths, _ = engine.find_attack_paths(PLANNER_ID, target_id=RESEARCH_ID, mode=PropagationMode.OBSERVED)

        assert pot_paths[0].edges[0].startswith("relationship:")
        assert obs_paths[0].edges[0].startswith("event:")


# ─────────────────────────────────────────────────────────────────────────────
# 4. Propagation Depth Calculation
# ─────────────────────────────────────────────────────────────────────────────

class TestPropagationDepth:
    def test_direct_depth_is_one(self, propagation_engine):
        depth = propagation_engine.calculate_propagation_depth(PLANNER_ID, target_id=RESEARCH_ID)
        assert depth == 1

    def test_multi_hop_depth_equals_edge_count(self, propagation_engine):
        depth = propagation_engine.calculate_propagation_depth(RESEARCH_ID, target_id=KNOWLEDGE_DB_ID)
        assert depth == 3

    def test_maximum_reachable_depth_when_target_none(self, propagation_engine):
        """From Planner, longest pipeline reaches Knowledge DB at depth 4."""
        max_depth = propagation_engine.calculate_propagation_depth(PLANNER_ID, target_id=None)
        assert max_depth == 4

    def test_unreachable_target_depth_is_zero(self, propagation_engine):
        depth = propagation_engine.calculate_propagation_depth(RESEARCH_ID, target_id=FINANCIAL_DB_ID)
        assert depth == 0


# ─────────────────────────────────────────────────────────────────────────────
# 5. Sensitive Targets Discovery
# ─────────────────────────────────────────────────────────────────────────────

class TestSensitiveTargets:
    def test_sensitive_targets_discovered_from_planner(self, propagation_engine):
        """From Planner, Finance API (80) and Financial DB (95) are reachable sensitive targets."""
        sensitive = propagation_engine.find_sensitive_targets(PLANNER_ID)
        target_ids = [s["node_id"] for s in sensitive]
        assert FINANCIAL_DB_ID in target_ids
        assert FINANCE_API_ID in target_ids
        # Sorted by sensitivity descending (95 before 80)
        assert target_ids[0] == FINANCIAL_DB_ID
        assert target_ids[1] == FINANCE_API_ID

    def test_sensitive_targets_discovered_from_finance(self, propagation_engine):
        """From Finance Agent, Finance API (depth 1) and Financial DB (depth 2) are reachable."""
        sensitive = propagation_engine.find_sensitive_targets(FINANCE_ID)
        assert len(sensitive) == 2
        assert sensitive[0]["node_id"] == FINANCIAL_DB_ID
        assert sensitive[0]["sensitivity"] == 95
        assert sensitive[0]["shortest_depth"] == 2

    def test_no_sensitive_targets_reachable_from_research(self, propagation_engine):
        """Research Agent's pipeline only reaches Search Tool (20), Knowledge API (40), DB (30) < 80."""
        sensitive = propagation_engine.find_sensitive_targets(RESEARCH_ID)
        assert len(sensitive) == 0

    def test_attack_path_annotates_sensitive_targets(self, propagation_engine):
        """AttackPath model must list sensitive targets encountered along the path."""
        paths, _ = propagation_engine.find_attack_paths(PLANNER_ID, target_id=FINANCIAL_DB_ID)
        assert len(paths) == 1
        path = paths[0]
        assert FINANCIAL_DB_ID in path.sensitive_targets
        assert FINANCE_API_ID in path.sensitive_targets


# ─────────────────────────────────────────────────────────────────────────────
# 6. Bounded Traversal & Truncation
# ─────────────────────────────────────────────────────────────────────────────

class TestBoundedTraversal:
    def test_max_depth_enforced(self, propagation_engine):
        """Restricting max_depth to 2 stops traversal before Knowledge DB (depth 3 from Research)."""
        reachable = propagation_engine.find_reachable_nodes(RESEARCH_ID, max_depth=2)
        assert SEARCH_TOOL_ID in reachable
        assert KNOWLEDGE_API_ID in reachable
        assert KNOWLEDGE_DB_ID not in reachable

    def test_max_paths_enforced_with_truncation_flag(self, propagation_engine):
        """Setting max_paths to 2 limits returned paths and sets is_truncated True."""
        paths, is_truncated = propagation_engine.find_attack_paths(
            source_id=PLANNER_ID,
            target_id=None,
            max_paths=2,
        )
        assert len(paths) == 2
        assert is_truncated is True

    def test_deterministic_path_ordering(self, propagation_engine):
        """Multiple runs must return paths in identical deterministic order."""
        paths1, _ = propagation_engine.find_attack_paths(PLANNER_ID)
        paths2, _ = propagation_engine.find_attack_paths(PLANNER_ID)

        assert len(paths1) == len(paths2)
        for p1, p2 in zip(paths1, paths2):
            assert p1.depth == p2.depth
            assert p1.target_id == p2.target_id
            assert p1.nodes == p2.nodes
            assert p1.edges == p2.edges


# ─────────────────────────────────────────────────────────────────────────────
# 7. Affected Subgraph Identification
# ─────────────────────────────────────────────────────────────────────────────

class TestAffectedSubgraph:
    def test_identify_affected_subgraph_from_finance(self, propagation_engine):
        subgraph = propagation_engine.identify_affected_subgraph(FINANCE_ID)
        assert subgraph["source_id"] == FINANCE_ID
        assert subgraph["mode"] == "POTENTIAL"

        node_ids = [n["node_id"] for n in subgraph["nodes"]]
        assert set(node_ids) == {FINANCE_ID, FINANCE_API_ID, FINANCIAL_DB_ID}

        edge_keys = [e["key"] for e in subgraph["edges"]]
        assert "relationship:rel-finance-finance-api" in edge_keys
        assert "relationship:rel-finance-api-financial-db" in edge_keys

        assert subgraph["statistics"]["total_nodes"] == 3
        assert subgraph["statistics"]["total_edges"] == 2
        assert subgraph["statistics"]["max_depth"] == 2


# ─────────────────────────────────────────────────────────────────────────────
# 8. High-Level Propagation Analysis & Integration
# ─────────────────────────────────────────────────────────────────────────────

class TestPropagationAnalysisIntegration:
    def test_analyze_full_request(self, propagation_engine):
        req = PropagationRequest(
            source_id=PLANNER_ID,
            target_id=FINANCIAL_DB_ID,
            mode=PropagationMode.POTENTIAL,
        )
        result = propagation_engine.analyze(req)

        assert isinstance(result, PropagationResult)
        assert result.source_id == PLANNER_ID
        assert result.target_id == FINANCIAL_DB_ID
        assert len(result.paths) == 1
        assert result.max_depth == 3
        assert FINANCIAL_DB_ID in result.sensitive_targets
        assert result.is_truncated is False

    def test_analyze_signal_convenience(self, propagation_engine):
        """Trigger propagation analysis from a SecuritySignal."""
        signal = SecuritySignal(
            signal_id="sig-test-001",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Unauthorized attempt",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID},
        )

        result = propagation_engine.analyze_signal(signal)
        assert result.source_id == FINANCE_ID
        assert result.signal_id == "sig-test-001"
        assert result.evidence["originating_signal"]["rule_id"] == "DET-001"
        assert FINANCIAL_DB_ID in result.sensitive_targets

    def test_analyze_event_convenience(self, propagation_engine):
        """Trigger propagation analysis from a RuntimeEvent."""
        event = RuntimeEvent(
            event_id="evt-test-002",
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )

        result = propagation_engine.analyze_event(event)
        assert result.source_id == RESEARCH_ID
        assert result.event_id == "evt-test-002"
        assert KNOWLEDGE_DB_ID in result.reachable_nodes

    def test_serialization_to_dict_and_json(self, propagation_engine):
        """Ensure PropagationResult model serializes completely without errors."""
        req = PropagationRequest(source_id=FINANCE_ID)
        result = propagation_engine.analyze(req)
        dumped = result.model_dump(mode="json")
        assert dumped["source_id"] == FINANCE_ID
        assert dumped["mode"] == "POTENTIAL"
        assert isinstance(dumped["paths"], list)


# ─────────────────────────────────────────────────────────────────────────────
# 9. Immutability & Read-Only Guarantees
# ─────────────────────────────────────────────────────────────────────────────

class TestPropagationImmutability:
    def test_propagation_does_not_mutate_graph_or_environment(self, default_graph):
        initial_node_count = default_graph.node_count
        initial_edge_count = default_graph.edge_count
        initial_nodes = sorted(list(default_graph.nx_graph.nodes()))
        initial_edges = sorted(list(default_graph.nx_graph.edges(keys=True)))

        engine = PropagationEngine(graph=default_graph)
        _ = engine.analyze(PropagationRequest(source_id=PLANNER_ID))
        _ = engine.find_attack_paths(RESEARCH_ID)
        _ = engine.identify_affected_subgraph(FINANCE_ID)

        # Graph topology must remain 100% identical
        assert default_graph.node_count == initial_node_count
        assert default_graph.edge_count == initial_edge_count
        assert sorted(list(default_graph.nx_graph.nodes())) == initial_nodes
        assert sorted(list(default_graph.nx_graph.edges(keys=True))) == initial_edges
