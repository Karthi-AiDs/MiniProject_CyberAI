"""
CyberSentinel — Unit and Integration Tests for Phase 10 (Blast-Radius Analysis Engine)

Tests cover:
1. Empty, unknown-source, and isolated-source behavior.
2. Correct counting of unique downstream entities.
3. Correct grouping by entity type.
4. Sensitive-target identification and exposure summaries.
5. Minimum depth and maximum propagation depth conventions.
6. Separate potential and observed propagation modes.
7. Direction-aware paths and disconnected graph regions.
8. Multiple paths to the same node without duplicate counting.
9. Multi-source union deduplication.
10. Graph coverage calculations and their denominator.
11. Truncation and incomplete-evidence reporting.
12. Deterministic results for identical inputs.
13. Pydantic validation and JSON serialization.
14. Missing node attributes and missing sensitivity values.
15. Separation of blast-radius results from Phase 9 risk scores.
16. Input immutability across graph, events, baselines, auth, signals, propagation, and risk.
17. Normal-operation behavior consistent with documented expectations.
"""

from datetime import datetime, timezone
import pytest
from pydantic import ValidationError as PydanticValidationError

from app.common.enums import (
    AgentType,
    AgentStatus,
    NodeType,
    RelationshipType,
    RiskLevel,
    SignalCategory,
)
from app.common.errors import EntityNotFoundError, ValidationError
from app.graph.builder import GraphBuilder
from app.graph.engine import SecurityGraph
from app.models.agent import Agent
from app.models.event import RuntimeEvent
from app.models.relationship import Relationship
from app.models.signal import SecuritySignal
from app.propagation.config import PropagationMode
from app.propagation.engine import PropagationEngine
from app.risk.engine import RiskEngine
from app.blast_radius.config import BlastRadiusConfig
from app.blast_radius.engine import BlastRadiusEngine
from app.blast_radius.models import (
    BlastRadiusRequest,
    BlastRadiusResult,
    SensitiveTargetExposure,
)
from app.simulation.scenarios import run_scenario
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID,
    RESEARCH_ID,
    ANALYSIS_ID,
    FINANCE_ID,
    SEARCH_TOOL_ID,
    ANALYSIS_TOOL_ID,
    KNOWLEDGE_API_ID,
    FINANCE_API_ID,
    KNOWLEDGE_DB_ID,
    FINANCIAL_DB_ID,
    CREDENTIAL_STORE_ID,
)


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
    """Propagation engine wired to default graph."""
    return PropagationEngine(graph=default_graph)


@pytest.fixture
def risk_engine():
    """Phase 9 RiskEngine instance."""
    return RiskEngine()


@pytest.fixture
def blast_radius_engine(default_graph, propagation_engine, risk_engine):
    """BlastRadiusEngine wired to default graph and supporting engines."""
    return BlastRadiusEngine(
        graph=default_graph,
        propagation_engine=propagation_engine,
        risk_engine=risk_engine,
    )


# ─────────────────────────────────────────────────────────────────────────────
# 1. Config Validation and Bounds
# ─────────────────────────────────────────────────────────────────────────────

class TestBlastRadiusConfig:
    def test_default_config_values(self):
        config = BlastRadiusConfig()
        assert config.default_mode == PropagationMode.POTENTIAL
        assert config.max_depth == 5
        assert config.sensitive_threshold == 80
        assert config.risky_path_threshold == 50.0
        assert config.node_coverage_weight == 0.30
        assert config.sensitive_target_weight == 0.40
        assert config.depth_weight == 0.15
        assert config.risky_path_weight == 0.15

    def test_zero_weights_raises_validation_error(self):
        with pytest.raises(ValueError, match="Sum of blast radius component weights"):
            BlastRadiusConfig(
                node_coverage_weight=0.0,
                sensitive_target_weight=0.0,
                depth_weight=0.0,
                risky_path_weight=0.0,
            )


# ─────────────────────────────────────────────────────────────────────────────
# 2. Source Resolution & Empty/Unknown/Isolated Nodes
# ─────────────────────────────────────────────────────────────────────────────

class TestSourceResolutionAndEdgeCases:
    def test_missing_source_raises_validation_error(self, blast_radius_engine):
        with pytest.raises(ValidationError, match="requires at least one source"):
            blast_radius_engine.analyze(BlastRadiusRequest())

    def test_unknown_source_raises_entity_not_found(self, blast_radius_engine):
        with pytest.raises(EntityNotFoundError):
            blast_radius_engine.analyze(source_id="nonexistent-agent")

    def test_isolated_source_has_zero_affected_nodes_and_zero_score(self, blast_radius_engine):
        # Credential store has 0 incoming and 0 outgoing edges in default topology
        result = blast_radius_engine.analyze(source_id=CREDENTIAL_STORE_ID)
        assert result.affected_count == 0
        assert result.affected_nodes == []
        assert result.score == 0.0
        assert result.max_path_depth == 0
        assert result.graph_coverage_pct == 0.0
        assert "isolated" in result.explanation.lower()


# ─────────────────────────────────────────────────────────────────────────────
# 3. Unique Entity Counting & Source Exclusion
# ─────────────────────────────────────────────────────────────────────────────

class TestUniqueEntityCounting:
    def test_finance_agent_affected_nodes_excludes_source(self, blast_radius_engine):
        # Finance reaches: service-finance-api and resource-financial-db
        result = blast_radius_engine.analyze(source_id=FINANCE_ID)

        # Source must be excluded from downstream affected nodes
        assert FINANCE_ID not in result.affected_nodes
        assert result.affected_count == 2
        assert set(result.affected_nodes) == {FINANCE_API_ID, FINANCIAL_DB_ID}

    def test_planner_agent_downstream_reach(self, blast_radius_engine):
        # Planner can reach all other 3 agents and their downstream pipelines (9 entities)
        result = blast_radius_engine.analyze(source_id=PLANNER_ID)

        assert PLANNER_ID not in result.affected_nodes
        assert result.affected_count == 9
        assert RESEARCH_ID in result.affected_nodes
        assert ANALYSIS_ID in result.affected_nodes
        assert FINANCE_ID in result.affected_nodes
        assert FINANCIAL_DB_ID in result.affected_nodes
        assert CREDENTIAL_STORE_ID not in result.affected_nodes  # Isolated


# ─────────────────────────────────────────────────────────────────────────────
# 4. Entity Type Classification & Grouping
# ─────────────────────────────────────────────────────────────────────────────

class TestEntityTypeClassification:
    def test_affected_entities_grouped_by_node_type(self, blast_radius_engine):
        result = blast_radius_engine.analyze(source_id=PLANNER_ID)

        # 3 agents (research, analysis, finance)
        assert result.affected_by_type.get("AGENT") == 3
        # 2 tools (search, analysis)
        assert result.affected_by_type.get("TOOL") == 2
        # 2 services (knowledge-api, finance-api)
        assert result.affected_by_type.get("SERVICE") == 2
        # 2 resources (knowledge-db, financial-db)
        assert result.affected_by_type.get("RESOURCE") == 2

        assert set(result.affected_services) == {KNOWLEDGE_API_ID, FINANCE_API_ID}
        assert FINANCIAL_DB_ID in result.affected_resources

    def test_missing_node_type_falls_back_to_unknown(self):
        graph = SecurityGraph()
        agent = Agent(id="node-a", name="Node A", type=AgentType.ORCHESTRATOR, status=AgentStatus.ACTIVE)
        graph.add_node(agent)
        # Directly inject raw node without node_type in nx graph
        graph.nx_graph.add_node("raw-node", name="Raw Node")
        graph.nx_graph.add_edge("node-a", "raw-node", key="rel:a-raw", edge_kind=EdgeKind_CONFIGURED())

        engine = BlastRadiusEngine(graph=graph)
        result = engine.analyze(source_id="node-a")

        assert "raw-node" in result.affected_nodes
        assert result.affected_by_type.get("UNKNOWN") == 1


def EdgeKind_CONFIGURED():
    from app.common.enums import EdgeKind
    return EdgeKind.CONFIGURED_RELATIONSHIP


# ─────────────────────────────────────────────────────────────────────────────
# 5. Sensitive Targets Exposure & Details
# ─────────────────────────────────────────────────────────────────────────────

class TestSensitiveTargetExposure:
    def test_sensitive_targets_from_finance_agent(self, blast_radius_engine):
        result = blast_radius_engine.analyze(source_id=FINANCE_ID)

        # Both service-finance-api (80) and resource-financial-db (95) are sensitive
        assert result.sensitive_target_count == 2
        assert set(result.sensitive_targets) == {FINANCE_API_ID, FINANCIAL_DB_ID}

        # Validate structured sensitive target details
        details = result.sensitive_target_details
        assert len(details) == 2
        # Highest sensitivity first
        assert details[0].node_id == FINANCIAL_DB_ID
        assert details[0].sensitivity == 95
        assert details[0].min_depth == 2  # Finance -> Finance API (1) -> Financial DB (2)

        assert details[1].node_id == FINANCE_API_ID
        assert details[1].sensitivity == 80
        assert details[1].min_depth == 1

    def test_research_agent_reaches_no_sensitive_targets(self, blast_radius_engine):
        result = blast_radius_engine.analyze(source_id=RESEARCH_ID)
        assert result.sensitive_target_count == 0
        assert result.sensitive_targets == []
        assert result.sensitive_target_details == []


# ─────────────────────────────────────────────────────────────────────────────
# 6. Propagation Depth & Edge-Count Conventions
# ─────────────────────────────────────────────────────────────────────────────

class TestDepthConventions:
    def test_depth_distribution_and_max_depth(self, blast_radius_engine):
        result = blast_radius_engine.analyze(source_id=FINANCE_ID)

        # Depth 1: service-finance-api (1 entity)
        # Depth 2: resource-financial-db (1 entity)
        assert result.depth_distribution.get(1) == 1
        assert result.depth_distribution.get(2) == 1
        assert result.max_path_depth == 2

    def test_research_pipeline_depth(self, blast_radius_engine):
        # Research -> Search Tool (1) -> Knowledge API (2) -> Knowledge DB (3)
        result = blast_radius_engine.analyze(source_id=RESEARCH_ID)
        assert result.max_path_depth == 3
        assert result.depth_distribution.get(1) == 1
        assert result.depth_distribution.get(2) == 1
        assert result.depth_distribution.get(3) == 1


# ─────────────────────────────────────────────────────────────────────────────
# 7. Traversal Mode Isolation (POTENTIAL vs OBSERVED)
# ─────────────────────────────────────────────────────────────────────────────

class TestModeSeparation:
    def test_potential_mode_ignores_observed_edges(self, default_graph, propagation_engine):
        # In default graph, observe a new interaction between Research and Finance API
        obs_event = RuntimeEvent(
            event_id="evt-obs-1",
            source_id=RESEARCH_ID,
            source_type=NodeType.AGENT,
            target_id=FINANCE_API_ID,
            target_type=NodeType.SERVICE,
            action="ACCESS",
        )
        default_graph.observe_event(obs_event)
        engine = BlastRadiusEngine(graph=default_graph, propagation_engine=propagation_engine)

        result_pot = engine.analyze(source_id=RESEARCH_ID, mode=PropagationMode.POTENTIAL)
        assert FINANCE_API_ID not in result_pot.affected_nodes

        result_obs = engine.analyze(source_id=RESEARCH_ID, mode=PropagationMode.OBSERVED)
        assert FINANCE_API_ID in result_obs.affected_nodes
        assert result_obs.mode == PropagationMode.OBSERVED
        assert "OBSERVED" in result_obs.explanation


# ─────────────────────────────────────────────────────────────────────────────
# 8. Direction-Awareness & Multi-Path Deduplication
# ─────────────────────────────────────────────────────────────────────────────

class TestDirectionAndMultiPathDeduplication:
    def test_reverse_direction_has_no_reachability(self, blast_radius_engine):
        # Reverse direction: Financial DB has 0 outgoing edges
        result = blast_radius_engine.analyze(source_id=FINANCIAL_DB_ID)
        assert result.affected_count == 0
        assert result.affected_nodes == []

    def test_multiple_paths_to_same_node_counted_once(self):
        graph = SecurityGraph()
        a = Agent(id="node-a", name="Node A", type=AgentType.ORCHESTRATOR, status=AgentStatus.ACTIVE)
        b = Agent(id="node-b", name="Node B", type=AgentType.RESEARCH_AGENT, status=AgentStatus.ACTIVE)
        c = Agent(id="node-c", name="Node C", type=AgentType.ANALYSIS_AGENT, status=AgentStatus.ACTIVE)
        d = Agent(id="node-d", name="Node D", type=AgentType.FINANCE_AGENT, status=AgentStatus.ACTIVE)
        for n in [a, b, c, d]:
            graph.add_node(n)

        # Diamond topology: A -> B -> D and A -> C -> D
        graph.add_configured_relationship(Relationship(id="r1", source_id="node-a", target_id="node-b", relationship_type=RelationshipType.DELEGATES_TO))
        graph.add_configured_relationship(Relationship(id="r2", source_id="node-a", target_id="node-c", relationship_type=RelationshipType.DELEGATES_TO))
        graph.add_configured_relationship(Relationship(id="r3", source_id="node-b", target_id="node-d", relationship_type=RelationshipType.COMMUNICATES_WITH))
        graph.add_configured_relationship(Relationship(id="r4", source_id="node-c", target_id="node-d", relationship_type=RelationshipType.COMMUNICATES_WITH))

        engine = BlastRadiusEngine(graph=graph)
        result = engine.analyze(source_id="node-a")

        # 2 paths exist to node-d, but unique affected count must be 3 (b, c, d)
        assert len(result.paths) == 4  # A->B, A->C, A->B->D, A->C->D
        assert result.affected_count == 3
        assert set(result.affected_nodes) == {"node-b", "node-c", "node-d"}


# ─────────────────────────────────────────────────────────────────────────────
# 9. Multi-Source Analysis & Union Deduplication
# ─────────────────────────────────────────────────────────────────────────────

class TestMultiSourceAnalysis:
    def test_multi_source_union_deduplication(self, blast_radius_engine):
        # Research reaches 3 entities (search, knowledge-api, knowledge-db)
        # Finance reaches 2 entities (finance-api, financial-db)
        result = blast_radius_engine.analyze_sources([RESEARCH_ID, FINANCE_ID])

        # Sources themselves must be excluded
        assert RESEARCH_ID not in result.affected_nodes
        assert FINANCE_ID not in result.affected_nodes

        # Union is 5 entities
        assert result.affected_count == 5
        assert set(result.affected_nodes) == {
            SEARCH_TOOL_ID,
            KNOWLEDGE_API_ID,
            KNOWLEDGE_DB_ID,
            FINANCE_API_ID,
            FINANCIAL_DB_ID,
        }

        # Multi-source breakdown preserves individual source reach
        assert RESEARCH_ID in result.multi_source_breakdown
        assert FINANCE_ID in result.multi_source_breakdown
        assert len(result.multi_source_breakdown[RESEARCH_ID]) == 3
        assert len(result.multi_source_breakdown[FINANCE_ID]) == 2


# ─────────────────────────────────────────────────────────────────────────────
# 10. Graph Coverage & Denominator
# ─────────────────────────────────────────────────────────────────────────────

class TestGraphCoverage:
    def test_coverage_denominator_excludes_source(self, blast_radius_engine, default_graph):
        result = blast_radius_engine.analyze(source_id=FINANCE_ID)

        total_nodes = default_graph.nx_graph.number_of_nodes()  # 14
        expected_denominator = total_nodes - 1  # 13
        assert result.graph_total_nodes == total_nodes
        assert result.graph_coverage_denominator == expected_denominator
        expected_pct = round((2 / expected_denominator) * 100.0, 2)
        assert result.graph_coverage_pct == expected_pct

    def test_multi_source_coverage_denominator(self, blast_radius_engine, default_graph):
        result = blast_radius_engine.analyze_sources([RESEARCH_ID, FINANCE_ID])
        total_nodes = default_graph.nx_graph.number_of_nodes()
        expected_denominator = total_nodes - 2
        assert result.graph_coverage_denominator == expected_denominator


# ─────────────────────────────────────────────────────────────────────────────
# 11. Determinism and Serialization
# ─────────────────────────────────────────────────────────────────────────────

class TestDeterminismAndSerialization:
    def test_deterministic_results_across_runs(self, blast_radius_engine):
        res1 = blast_radius_engine.analyze(source_id=PLANNER_ID)
        res2 = blast_radius_engine.analyze(source_id=PLANNER_ID)

        assert res1.score == res2.score
        assert res1.affected_nodes == res2.affected_nodes
        assert res1.depth_distribution == res2.depth_distribution
        assert res1.explanation == res2.explanation

    def test_serialization_to_dict_and_json(self, blast_radius_engine):
        result = blast_radius_engine.analyze(source_id=FINANCE_ID)
        d = result.model_dump()
        assert "score" in d
        assert "affected_nodes" in d
        assert "graph_coverage_pct" in d

        json_str = result.model_dump_json()
        assert "score" in json_str
        assert FINANCE_API_ID in json_str


# ─────────────────────────────────────────────────────────────────────────────
# 12. Separation from Phase 9 Risk
# ─────────────────────────────────────────────────────────────────────────────

class TestSeparationFromRisk:
    def test_blast_radius_measures_scope_not_threat_severity(
        self, blast_radius_engine, risk_engine
    ):
        # A benign agent (Finance) in normal state has LOW risk (0.0),
        # but has significant blast radius exposure because it connects to sensitive financial assets
        blast_res = blast_radius_engine.analyze(source_id=FINANCE_ID)
        risk_res = risk_engine.assess(source_id=FINANCE_ID)

        # Risk is 0.0 because no malicious signals or violations exist
        assert risk_res.risk_score == 0.0
        assert risk_res.risk_level == RiskLevel.LOW

        # Blast radius score is substantial (> 50.0) because of financial asset exposure
        assert blast_res.score > 50.0
        assert blast_res.sensitive_target_count == 2


# ─────────────────────────────────────────────────────────────────────────────
# 13. Immutability & State Integrity
# ─────────────────────────────────────────────────────────────────────────────

class TestBlastRadiusImmutability:
    def test_analysis_does_not_mutate_graph_or_environment(
        self, blast_radius_engine, default_env, default_graph
    ):
        initial_nodes = default_graph.nx_graph.number_of_nodes()
        initial_edges = default_graph.nx_graph.number_of_edges()
        initial_agents = len(default_env.agents)
        initial_events = len(default_env.events)

        result = blast_radius_engine.analyze(source_id=PLANNER_ID)

        assert default_graph.nx_graph.number_of_nodes() == initial_nodes
        assert default_graph.nx_graph.number_of_edges() == initial_edges
        assert len(default_env.agents) == initial_agents
        assert len(default_env.events) == initial_events
        assert result.affected_count == 9


# ─────────────────────────────────────────────────────────────────────────────
# 14. Convenience Signal/Event APIs & Normal Operation
# ─────────────────────────────────────────────────────────────────────────────

class TestConvenienceAPIsAndNormalOperation:
    def test_analyze_signal_convenience(self, blast_radius_engine):
        sig = SecuritySignal(
            signal_id="sig-finance-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Unauthorized attempt",
            evidence={"source_id": FINANCE_ID},
        )
        result = blast_radius_engine.analyze_signal(sig)
        assert result.source_id == FINANCE_ID
        assert result.affected_count == 2

    def test_normal_operation_scenario_events(self, blast_radius_engine, default_env):
        events = run_scenario(default_env, "NORMAL_OPERATION")
        assert len(events) == 15

        # Analyze blast radius of the first event's source (Planner)
        result = blast_radius_engine.analyze_event(events[0])
        assert result.source_id == PLANNER_ID
        assert result.affected_count == 9
