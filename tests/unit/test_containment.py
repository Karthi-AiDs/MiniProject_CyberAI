"""
CyberSentinel — Unit and Integration Tests for Phase 11 (Selective Containment Engine)

Tests cover:
1. Valid requests and invalid input handling.
2. Deterministic recommendations and ordering.
3. Missing or incomplete evidence handling.
4. Synthesis of detection, authorization, propagation, risk, and blast-radius results.
5. Narrow relationship-level restrictions versus broader candidate restrictions.
6. Preservation of legitimate connectivity where the graph evidence allows it.
7. Sensitive-target exposure and projected reachability reduction.
8. Duplicate signals or paths not causing unjustified recommendation inflation.
9. Multiple candidate recommendations and configured action limits.
10. Explicit handling of unsupported or unknown action types / validation errors in config.
11. Clear evidence traceability and human-readable rationales.
12. Correct separation of risk, blast radius, and projected containment effects.
13. Deterministic JSON-serializable output.
14. Zero mutation of all original inputs across graph, environment, and evidence.
15. Strict safety boundary: no execution or application of proposed actions (is_executed=False).
16. Unknown source, isolated source, and insufficient-evidence cases.
17. Normal-operation scenarios that do not produce unjustified aggressive restrictions.
18. Regression compatibility with all existing phases.
"""

from datetime import datetime, timezone
import pytest
from pydantic import ValidationError

from app.common.enums import (
    AuthDecision,
    ContainmentAction,
    RiskLevel,
    SignalCategory,
)
from app.common.errors import EntityNotFoundError
from app.containment.config import ContainmentConfig
from app.containment.engine import ContainmentEngine
from app.containment.models import (
    ContainmentPlan,
    ContainmentRequest,
    ProposedContainmentAction,
)
from app.graph.builder import GraphBuilder
from app.models.authorization import AuthorizationResult
from app.models.event import RuntimeEvent
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.config import PropagationMode
from app.propagation.engine import PropagationEngine
from app.propagation.models import PropagationRequest
from app.risk.engine import RiskEngine
from app.blast_radius.engine import BlastRadiusEngine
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
    """RiskEngine instance."""
    return RiskEngine()


@pytest.fixture
def blast_radius_engine(default_graph, propagation_engine, risk_engine):
    """BlastRadiusEngine wired to default graph and supporting engines."""
    return BlastRadiusEngine(
        graph=default_graph,
        propagation_engine=propagation_engine,
        risk_engine=risk_engine,
    )


@pytest.fixture
def containment_engine(default_graph, propagation_engine, risk_engine, blast_radius_engine):
    """ContainmentEngine wired to default graph and supporting analysis engines."""
    return ContainmentEngine(
        graph=default_graph,
        propagation_engine=propagation_engine,
        risk_engine=risk_engine,
        blast_engine=blast_radius_engine,
    )


# ─────────────────────────────────────────────────────────────────────────────
# 1. Config Validation and Bounds
# ─────────────────────────────────────────────────────────────────────────────

class TestContainmentConfig:
    def test_default_config_values(self):
        config = ContainmentConfig()
        assert config.max_recommendations == 5
        assert config.prefer_relationship_restrictions is True
        assert config.min_risk_for_action == 30.0
        assert config.block_edge_risk_threshold == 60.0
        assert config.isolate_agent_risk_threshold == 80.0
        assert config.require_approval is True
        assert config.risk_reduction_weight == 0.45
        assert config.exposure_reduction_weight == 0.35
        assert config.collateral_preservation_weight == 0.20

    def test_invalid_weights_sum_raises_validation_error(self):
        with pytest.raises(ValueError, match="Sum of containment prioritization weights must equal 1.0"):
            ContainmentConfig(
                risk_reduction_weight=0.50,
                exposure_reduction_weight=0.50,
                collateral_preservation_weight=0.50,
            )

    def test_invalid_threshold_order_raises_validation_error(self):
        with pytest.raises(ValueError, match="Containment thresholds must satisfy"):
            ContainmentConfig(
                min_risk_for_action=70.0,
                block_edge_risk_threshold=50.0,
                isolate_agent_risk_threshold=80.0,
            )


# ─────────────────────────────────────────────────────────────────────────────
# 2. Source Resolution & Edge Cases (Empty, Unknown, Isolated)
# ─────────────────────────────────────────────────────────────────────────────

class TestSourceResolutionAndEdgeCases:
    def test_missing_source_yields_insufficient_evidence(self, containment_engine):
        plan = containment_engine.recommend(ContainmentRequest())
        assert plan.status == "INSUFFICIENT_EVIDENCE"
        assert plan.primary_action == ContainmentAction.MONITOR
        assert plan.total_recommendations == 0
        assert "insufficient evidence" in plan.summary.lower()

    def test_unknown_source_raises_entity_not_found(self, containment_engine):
        with pytest.raises(EntityNotFoundError):
            containment_engine.recommend(source_id="nonexistent-agent")

    def test_isolated_source_produces_no_action_required_monitor(self, containment_engine):
        plan = containment_engine.recommend(source_id=CREDENTIAL_STORE_ID)
        assert plan.status == "NO_ACTION_REQUIRED"
        assert plan.primary_action == ContainmentAction.MONITOR
        assert plan.total_recommendations == 1
        assert plan.recommendations[0].action == ContainmentAction.MONITOR
        assert "isolated" in plan.summary.lower()
        assert plan.projected_risk_reduction == 0.0


# ─────────────────────────────────────────────────────────────────────────────
# 3. Normal Operation and Low-Risk Handling
# ─────────────────────────────────────────────────────────────────────────────

class TestNormalOperationAndLowRisk:
    def test_normal_operation_produces_no_disruptive_actions(self, containment_engine, default_env):
        events = run_scenario(default_env, "NORMAL_OPERATION")
        assert len(events) == 15

        # Under normal operation without signals, risk is 0.0
        plan = containment_engine.recommend(source_id=PLANNER_ID)
        assert plan.status == "NO_ACTION_REQUIRED"
        assert plan.primary_action == ContainmentAction.MONITOR
        assert plan.total_recommendations == 1
        assert plan.disrupted_nodes == []
        assert plan.disrupted_relationships == []
        # All downstream reachable nodes are preserved without disruption
        assert len(plan.preserved_healthy_nodes) == 9
        assert "normal operation" in plan.recommendations[0].reason.lower()


# ─────────────────────────────────────────────────────────────────────────────
# 4. Selective Containment: Narrow vs Broad Boundaries
# ─────────────────────────────────────────────────────────────────────────────

class TestSelectiveContainmentPreference:
    def test_planner_suspicious_finance_access_prefers_edge_block_over_agent_isolation(
        self, containment_engine
    ):
        """Planner has 3 outbound edges: research, analysis, and finance.
        When suspicious activity targets the finance pipeline, BLOCK_EDGE on the finance
        relationship must be preferred over ISOLATE_AGENT, preserving research and analysis workflows.
        """
        signal = SecuritySignal(
            signal_id="sig-finance-violation",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=75.0,
            description="Unauthorized attempt to access Finance API",
            evidence={"source_id": PLANNER_ID, "target_id": FINANCE_API_ID, "relationship_id": "rel-planner-finance"},
        )
        plan = containment_engine.recommend(source_id=PLANNER_ID, signals=[signal])

        assert plan.status == "RECOMMENDED"
        assert plan.total_recommendations >= 2

        # Primary recommendation must be BLOCK_EDGE (narrow), NOT ISOLATE_AGENT (broad)
        primary = plan.recommendations[0]
        assert primary.action == ContainmentAction.BLOCK_EDGE
        assert primary.scope_level == "NARROW"
        assert primary.target_id == "rel-planner-finance"

        # Healthy preservation: Research and Analysis pipelines are preserved (6 nodes!)
        assert RESEARCH_ID in primary.preserved_nodes
        assert ANALYSIS_ID in primary.preserved_nodes
        assert SEARCH_TOOL_ID in primary.preserved_nodes
        assert KNOWLEDGE_API_ID in primary.preserved_nodes
        assert KNOWLEDGE_DB_ID in primary.preserved_nodes
        assert ANALYSIS_TOOL_ID in primary.preserved_nodes
        assert len(primary.preserved_nodes) == 6

        # Sensitive targets protected
        assert FINANCIAL_DB_ID in primary.protected_sensitive_targets
        assert FINANCE_API_ID in primary.protected_sensitive_targets

        # Disrupted nodes are strictly the severed finance branch
        assert set(primary.disrupted_nodes) == {FINANCE_ID, FINANCE_API_ID, FINANCIAL_DB_ID}

        # Second candidate is the broad fail-safe ISOLATE_AGENT
        agent_isolation = [r for r in plan.recommendations if r.action == ContainmentAction.ISOLATE_AGENT][0]
        assert agent_isolation.scope_level == "BROAD"
        assert agent_isolation.target_id == PLANNER_ID
        assert agent_isolation.preserved_nodes == []  # 0 nodes preserved under full isolation
        assert primary.priority < agent_isolation.priority

    def test_tool_access_revocation_recommended_for_tool_target(self, containment_engine):
        signal = SecuritySignal(
            signal_id="sig-search-tool-abuse",
            rule_id="DET-007",
            category=SignalCategory.UNEXPECTED_TOOL,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Unexpected tool invocation pattern",
            evidence={"source_id": RESEARCH_ID, "target_id": SEARCH_TOOL_ID, "relationship_id": "rel-research-search"},
        )
        plan = containment_engine.recommend(source_id=RESEARCH_ID, signals=[signal])

        assert plan.status == "RECOMMENDED"
        primary = plan.recommendations[0]
        # Target is a TOOL -> REVOKE_TOOL
        assert primary.action == ContainmentAction.REVOKE_TOOL
        assert primary.target_type == "TOOL"
        assert primary.target_id == SEARCH_TOOL_ID
        assert primary.scope_level == "NARROW"

    def test_widespread_compromise_across_all_edges_triggers_agent_isolation(
        self, containment_engine
    ):
        """When an agent exhibits critical malicious activity across all outbound relationships,
        ISOLATE_AGENT is recommended as the primary containment action.
        """
        sig1 = SecuritySignal(
            signal_id="sig-crit-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.CRITICAL,
            score=95.0,
            description="Unauthorized attempt across finance",
            evidence={"source_id": PLANNER_ID, "relationship_id": "rel-planner-finance", "target_id": FINANCE_ID},
        )
        sig2 = SecuritySignal(
            signal_id="sig-crit-2",
            rule_id="DET-002",
            category=SignalCategory.PERMISSION_VIOLATION,
            severity=RiskLevel.CRITICAL,
            score=95.0,
            description="Unauthorized attempt across research",
            evidence={"source_id": PLANNER_ID, "relationship_id": "rel-planner-research", "target_id": RESEARCH_ID},
        )
        sig3 = SecuritySignal(
            signal_id="sig-crit-3",
            rule_id="DET-003",
            category=SignalCategory.BEHAVIOR_DEVIATION,
            severity=RiskLevel.CRITICAL,
            score=95.0,
            description="Unauthorized attempt across analysis",
            evidence={"source_id": PLANNER_ID, "relationship_id": "rel-planner-analysis", "target_id": ANALYSIS_ID},
        )
        plan = containment_engine.recommend(source_id=PLANNER_ID, signals=[sig1, sig2, sig3])

        assert plan.status == "RECOMMENDED"
        primary = plan.recommendations[0]
        assert primary.action == ContainmentAction.ISOLATE_AGENT
        assert primary.scope_level == "BROAD"
        assert primary.target_id == PLANNER_ID


# ─────────────────────────────────────────────────────────────────────────────
# 5. Multi-Phase Evidence Synthesis
# ─────────────────────────────────────────────────────────────────────────────

class TestMultiPhaseEvidenceSynthesis:
    def test_full_pipeline_evidence_consumption(
        self, containment_engine, propagation_engine, risk_engine, blast_radius_engine
    ):
        signal = SecuritySignal(
            signal_id="sig-synth-1",
            rule_id="DET-004",
            category=SignalCategory.SENSITIVE_RESOURCE,
            severity=RiskLevel.HIGH,
            score=75.0,
            description="Multi-hop propagation towards financial store",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID},
        )
        prop_res = propagation_engine.analyze(PropagationRequest(source_id=FINANCE_ID))
        risk_res = risk_engine.assess(source_id=FINANCE_ID, signals=[signal], propagation=prop_res)
        blast_res = blast_radius_engine.analyze(source_id=FINANCE_ID)
        auth_res = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="Access to Financial DB rejected",
            rule_id="R-008",
            source_id=FINANCE_ID,
            target_id=FINANCE_API_ID,
            matched_relationship_id="rel-finance-api",
            risk_score=75.0,
        )

        req = ContainmentRequest(
            source_id=FINANCE_ID,
            signals=[signal],
            propagation=prop_res,
            risk_assessment=risk_res,
            blast_radius=blast_res,
            authorization_result=auth_res,
        )
        plan = containment_engine.recommend(req)

        assert plan.status == "RECOMMENDED"
        assert plan.source_id == FINANCE_ID
        assert plan.primary_action in (ContainmentAction.BLOCK_EDGE, ContainmentAction.RESTRICT_EDGE)
        assert FINANCIAL_DB_ID in plan.recommendations[0].protected_sensitive_targets
        assert "sig-synth-1" in plan.recommendations[0].supporting_signals


# ─────────────────────────────────────────────────────────────────────────────
# 6. Prioritization and Recommendation Limits
# ─────────────────────────────────────────────────────────────────────────────

class TestPrioritizationAndLimits:
    def test_max_recommendations_limit_is_honored(self, containment_engine):
        signal = SecuritySignal(
            signal_id="sig-cap-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=85.0,
            description="Broad threat across planner",
            evidence={"source_id": PLANNER_ID},
        )
        # Limit to 1 recommendation
        plan = containment_engine.recommend(source_id=PLANNER_ID, signals=[signal], max_recommendations=1)
        assert len(plan.recommendations) == 1
        assert plan.total_recommendations == 1
        assert plan.recommendations[0].priority == 1

    def test_duplicate_signals_do_not_duplicate_recommendations(self, containment_engine):
        sig1 = SecuritySignal(
            signal_id="sig-dup-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Duplicate access attempt 1",
            evidence={"source_id": FINANCE_ID, "relationship_id": "rel-finance-api"},
        )
        sig2 = SecuritySignal(
            signal_id="sig-dup-2",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Duplicate access attempt 2",
            evidence={"source_id": FINANCE_ID, "relationship_id": "rel-finance-api"},
        )
        plan = containment_engine.recommend(source_id=FINANCE_ID, signals=[sig1, sig2])
        # Candidate actions must have unique target_ids
        target_ids = [r.target_id for r in plan.recommendations]
        assert len(target_ids) == len(set(target_ids))


# ─────────────────────────────────────────────────────────────────────────────
# 7. Immutability and Strict Safety Boundaries
# ─────────────────────────────────────────────────────────────────────────────

class TestSafetyAndImmutability:
    def test_recommendation_is_never_executed(self, containment_engine):
        signal = SecuritySignal(
            signal_id="sig-safety-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.CRITICAL,
            score=95.0,
            description="Critical threat on planner",
            evidence={"source_id": PLANNER_ID},
        )
        plan = containment_engine.recommend(source_id=PLANNER_ID, signals=[signal])
        assert plan.is_executed is False
        assert plan.requires_approval is True
        for rec in plan.recommendations:
            assert rec.reversible is True

    def test_recommendation_does_not_mutate_graph_or_environment(
        self, containment_engine, default_graph, default_env
    ):
        initial_nodes = default_graph.nx_graph.number_of_nodes()
        initial_edges = default_graph.nx_graph.number_of_edges()
        initial_agents = len(default_env.agents)
        initial_events = len(default_env.events)

        signal = SecuritySignal(
            signal_id="sig-immut-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.CRITICAL,
            score=90.0,
            description="Critical security alert",
            evidence={"source_id": PLANNER_ID},
        )
        containment_engine.recommend(source_id=PLANNER_ID, signals=[signal])

        assert default_graph.nx_graph.number_of_nodes() == initial_nodes
        assert default_graph.nx_graph.number_of_edges() == initial_edges
        assert len(default_env.agents) == initial_agents
        assert len(default_env.events) == initial_events

        # Ensure relationships remain enabled in original graph
        for _, _, data in default_graph.nx_graph.edges(data=True):
            if data.get("relationship_id") == "rel-planner-finance":
                assert data.get("enabled") is True


# ─────────────────────────────────────────────────────────────────────────────
# 8. Determinism and Serialization
# ─────────────────────────────────────────────────────────────────────────────

class TestDeterminismAndSerialization:
    def test_deterministic_plans_across_repeated_runs(self, containment_engine):
        signal = SecuritySignal(
            signal_id="sig-det-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=75.0,
            description="Deterministic signal test",
            evidence={"source_id": PLANNER_ID, "relationship_id": "rel-planner-finance"},
        )
        plan1 = containment_engine.recommend(source_id=PLANNER_ID, signals=[signal])
        plan2 = containment_engine.recommend(source_id=PLANNER_ID, signals=[signal])

        assert plan1.primary_action == plan2.primary_action
        assert plan1.projected_risk_reduction == plan2.projected_risk_reduction
        assert plan1.preserved_healthy_nodes == plan2.preserved_healthy_nodes
        assert [r.target_id for r in plan1.recommendations] == [r.target_id for r in plan2.recommendations]

    def test_json_and_dict_serialization(self, containment_engine):
        signal = SecuritySignal(
            signal_id="sig-json-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=75.0,
            description="Serialization test",
            evidence={"source_id": FINANCE_ID},
        )
        plan = containment_engine.recommend(source_id=FINANCE_ID, signals=[signal])
        dump = plan.model_dump()
        json_str = plan.model_dump_json()

        assert isinstance(dump, dict)
        assert isinstance(json_str, str)
        assert dump["source_id"] == FINANCE_ID
        assert "plan-" in dump["plan_id"]
        assert dump["is_executed"] is False
        assert dump["requires_approval"] is True


# ─────────────────────────────────────────────────────────────────────────────
# 9. Convenience APIs
# ─────────────────────────────────────────────────────────────────────────────

class TestConvenienceAPIs:
    def test_recommend_for_signal(self, containment_engine):
        signal = SecuritySignal(
            signal_id="sig-conv-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Convenience signal test",
            evidence={"source_id": FINANCE_ID},
        )
        plan = containment_engine.recommend_for_signal(signal)
        assert plan.source_id == FINANCE_ID

    def test_recommend_for_event(self, containment_engine, default_env):
        events = run_scenario(default_env, "NORMAL_OPERATION")
        plan = containment_engine.recommend_for_event(events[0])
        assert plan.source_id == PLANNER_ID
        assert plan.status == "NO_ACTION_REQUIRED"

    def test_generate_plan_alias(self, containment_engine):
        plan = containment_engine.generate_plan(source_id=CREDENTIAL_STORE_ID)
        assert plan.status == "NO_ACTION_REQUIRED"


# ─────────────────────────────────────────────────────────────────────────────
# 10. H02 Advisory-Only Invariant Hardening
# ─────────────────────────────────────────────────────────────────────────────

class TestAdvisoryContainmentInvariants:
    """Negative security tests enforcing is_executed=False and requires_approval=True."""

    def test_config_rejects_require_approval_false_and_coercions(self):
        cfg = ContainmentConfig()
        assert cfg.require_approval is True

        for invalid_val in (False, 0, 1, "true", "false", None):
            with pytest.raises(ValidationError):
                ContainmentConfig(require_approval=invalid_val)  # type: ignore[arg-type]

        with pytest.raises(ValidationError):
            cfg.require_approval = False  # type: ignore[misc]

    def test_plan_rejects_unsafe_construction_and_coercions(self):
        plan = ContainmentPlan()
        assert plan.requires_approval is True
        assert plan.is_executed is False

        for bad_approval in (False, 0, 1, "true", "false", None):
            with pytest.raises(ValidationError):
                ContainmentPlan(requires_approval=bad_approval)  # type: ignore[arg-type]

        for bad_executed in (True, 1, 0, "false", "true", None):
            with pytest.raises(ValidationError):
                ContainmentPlan(is_executed=bad_executed)  # type: ignore[arg-type]

    def test_plan_rejects_unsafe_assignment_and_deserialization(self):
        plan = ContainmentPlan(plan_id="plan-mut-1", source_id=RESEARCH_ID)

        with pytest.raises(ValidationError):
            plan.requires_approval = False  # type: ignore[assignment]
        with pytest.raises(ValidationError):
            plan.is_executed = True  # type: ignore[assignment]

        # Ensure values were not mutated on failed assignment
        assert plan.requires_approval is True
        assert plan.is_executed is False

        # model_validate and model_validate_json must reject unsafe payloads
        valid_dump = plan.model_dump()
        valid_dump["is_executed"] = True
        with pytest.raises(ValidationError):
            ContainmentPlan.model_validate(valid_dump)

        valid_dump["is_executed"] = False
        valid_dump["requires_approval"] = False
        with pytest.raises(ValidationError):
            ContainmentPlan.model_validate(valid_dump)

        unsafe_json = plan.model_dump_json().replace('"is_executed":false', '"is_executed":true')
        with pytest.raises(ValidationError):
            ContainmentPlan.model_validate_json(unsafe_json)

        # Valid JSON round-trip succeeds
        roundtrip = ContainmentPlan.model_validate_json(plan.model_dump_json())
        assert roundtrip.is_executed is False
        assert roundtrip.requires_approval is True

    def test_all_engine_recommend_branches_enforce_advisory_flags(self, containment_engine):
        # 1. Missing / insufficient source
        insufficient = containment_engine.recommend(source_id=None)
        assert insufficient.status == "INSUFFICIENT_EVIDENCE"
        assert insufficient.is_executed is False
        assert insufficient.requires_approval is True

        # 2. Isolated source (0 outgoing edges)
        isolated = containment_engine.recommend(source_id=CREDENTIAL_STORE_ID)
        assert isolated.status == "NO_ACTION_REQUIRED"
        assert isolated.is_executed is False
        assert isolated.requires_approval is True

        # 3. Low-risk / MONITOR branch
        low_risk = containment_engine.recommend(source_id=PLANNER_ID)
        assert low_risk.status == "NO_ACTION_REQUIRED"
        assert low_risk.is_executed is False
        assert low_risk.requires_approval is True

        # 4. High-risk / active recommendation branch
        high_sig = SecuritySignal(
            signal_id="sig-h02-high",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.CRITICAL,
            score=95.0,
            description="Critical threat",
            evidence={"source_id": PLANNER_ID},
        )
        recommended = containment_engine.recommend(source_id=PLANNER_ID, signals=[high_sig])
        assert recommended.status == "RECOMMENDED"
        assert recommended.is_executed is False
        assert recommended.requires_approval is True
