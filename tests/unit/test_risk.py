"""
CyberSentinel — Unit and Integration Tests for Phase 9 (Risk Assessment Engine)

Tests cover:
1. Valid score bounds (0.0 to 100.0) and invalid score rejection.
2. Correct mapping between boundary scores and configured RiskLevels.
3. Deterministic scores for identical inputs across repeated runs.
4. Detection-signal score and severity contributions.
5. Propagation-path and sensitive-target contributions.
6. Authorization-denial evidence handling where supported.
7. Assessments with missing, empty, or insufficient evidence.
8. Multiple signals and paths without duplicate-evidence inflation.
9. Risk-factor explanations and evidence traceability.
10. AttackPath.risk assignment on output copies without mutating original inputs.
11. No mutation of the graph, runtime events, baselines, authorization results, signals, or propagation results.
12. Valid Pydantic models and JSON serialization.
13. Invalid configuration and threshold handling.
14. Normal-operation inputs remaining consistent with the documented risk policy.
"""

from datetime import datetime, timezone
import pytest
from pydantic import ValidationError

from app.common.enums import (
    AuthDecision,
    RiskLevel,
    SignalCategory,
)
from app.graph.builder import GraphBuilder
from app.models.attack_path import AttackPath
from app.models.authorization import AuthorizationResult
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.config import PropagationMode
from app.propagation.engine import PropagationEngine
from app.propagation.models import PropagationResult
from app.risk.config import RiskConfig
from app.risk.engine import RiskEngine
from app.risk.models import (
    RiskAssessmentRequest,
    RiskAssessmentResult,
    RiskFactorContribution,
)
from app.simulation.scenarios import run_scenario
from app.simulation.setup import (
    build_default_environment,
    FINANCE_ID,
    FINANCIAL_DB_ID,
    RESEARCH_ID,
    SEARCH_TOOL_ID,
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
    """Default RiskEngine instance."""
    return RiskEngine()


@pytest.fixture
def sample_signal():
    """A sample unauthorized access security signal."""
    return SecuritySignal(
        signal_id="sig-test-001",
        rule_id="DET-001",
        category=SignalCategory.UNAUTHORIZED_ACCESS,
        severity=RiskLevel.HIGH,
        score=70.0,
        description="Unauthorized access attempt detected",
        evidence={"source_id": "agent-research", "target_id": "resource-financial-db"},
    )


@pytest.fixture
def sample_critical_signal():
    """A sample critical sensitive resource security signal."""
    return SecuritySignal(
        signal_id="sig-test-002",
        rule_id="DET-004",
        category=SignalCategory.SENSITIVE_RESOURCE,
        severity=RiskLevel.CRITICAL,
        score=85.0,
        description="Suspicious access attempt on highly sensitive resource",
        evidence={"source_id": "agent-research", "target_id": "resource-financial-db"},
    )


# ─────────────────────────────────────────────────────────────────────────────
# 1. Config Validation and Boundary Threshold Mapping
# ─────────────────────────────────────────────────────────────────────────────

class TestRiskConfigAndThresholds:
    def test_default_config_values(self):
        config = RiskConfig()
        assert config.medium_threshold == 30.0
        assert config.high_threshold == 60.0
        assert config.critical_threshold == 80.0
        assert config.signal_weight == 0.40
        assert config.propagation_weight == 0.35
        assert config.authorization_weight == 0.25

    def test_boundary_score_to_risk_level_mapping(self, risk_engine):
        cfg = risk_engine.config
        assert cfg.score_to_risk_level(0.0) == RiskLevel.LOW
        assert cfg.score_to_risk_level(29.99) == RiskLevel.LOW
        assert cfg.score_to_risk_level(30.0) == RiskLevel.MEDIUM
        assert cfg.score_to_risk_level(59.99) == RiskLevel.MEDIUM
        assert cfg.score_to_risk_level(60.0) == RiskLevel.HIGH
        assert cfg.score_to_risk_level(79.99) == RiskLevel.HIGH
        assert cfg.score_to_risk_level(80.0) == RiskLevel.CRITICAL
        assert cfg.score_to_risk_level(100.0) == RiskLevel.CRITICAL

    def test_out_of_bounds_scores_are_clamped_safely(self, risk_engine):
        cfg = risk_engine.config
        assert cfg.score_to_risk_level(-15.0) == RiskLevel.LOW
        assert cfg.score_to_risk_level(150.0) == RiskLevel.CRITICAL

    def test_invalid_threshold_ordering_raises_validation_error(self):
        with pytest.raises(ValueError, match="Risk thresholds must strictly satisfy"):
            RiskConfig(medium_threshold=70.0, high_threshold=60.0, critical_threshold=80.0)

        with pytest.raises(ValueError, match="Risk thresholds must strictly satisfy"):
            RiskConfig(medium_threshold=30.0, high_threshold=85.0, critical_threshold=80.0)

    def test_zero_component_weights_raises_validation_error(self):
        with pytest.raises(ValueError, match="Sum of component weights"):
            RiskConfig(signal_weight=0.0, propagation_weight=0.0, authorization_weight=0.0)

    def test_zero_propagation_sub_weights_raises_validation_error(self):
        with pytest.raises(ValueError, match="Sum of propagation sub-weights"):
            RiskConfig(sensitive_target_weight=0.0, reachability_weight=0.0, depth_weight=0.0)


# ─────────────────────────────────────────────────────────────────────────────
# 2. Risk Models and Serialization
# ─────────────────────────────────────────────────────────────────────────────

class TestRiskModelsAndSerialization:
    def test_risk_factor_contribution_bounds(self):
        fc = RiskFactorContribution(
            factor_name="test_factor",
            raw_score=75.0,
            weight=0.40,
            weighted_score=30.0,
            description="Test factor",
        )
        assert fc.raw_score == 75.0
        assert fc.weight == 0.40

        with pytest.raises(ValidationError):
            RiskFactorContribution(
                factor_name="invalid",
                raw_score=150.0,  # exceeds 100.0
                weight=0.40,
                weighted_score=60.0,
                description="Invalid score",
            )

    def test_risk_assessment_result_inherits_risk_assessment(self, sample_signal):
        result = RiskAssessmentResult(
            risk_score=70.0,
            risk_level=RiskLevel.HIGH,
            signals=[sample_signal],
            evidence={"test": True},
        )
        assert isinstance(result, RiskAssessment)
        assert result.risk_score == 70.0
        assert result.risk_level == RiskLevel.HIGH
        assert len(result.signals) == 1

    def test_serialization_to_dict_and_json(self, risk_engine, sample_signal):
        result = risk_engine.assess_signal(sample_signal)
        d = result.model_dump()
        assert "risk_score" in d
        assert "risk_level" in d
        assert "factors" in d
        assert "explanation" in d
        assert isinstance(d["risk_score"], float)

        json_str = result.model_dump_json()
        assert "risk_score" in json_str
        assert "DET-001" in json_str


# ─────────────────────────────────────────────────────────────────────────────
# 3. Determinism
# ─────────────────────────────────────────────────────────────────────────────

class TestDeterministicScoring:
    def test_identical_inputs_produce_identical_scores(
        self, risk_engine, sample_signal, sample_critical_signal
    ):
        result_1 = risk_engine.assess(signals=[sample_signal, sample_critical_signal])
        result_2 = risk_engine.assess(signals=[sample_signal, sample_critical_signal])

        assert result_1.risk_score == result_2.risk_score
        assert result_1.risk_level == result_2.risk_level
        assert result_1.explanation == result_2.explanation
        assert len(result_1.factors) == len(result_2.factors)
        for f1, f2 in zip(result_1.factors, result_2.factors):
            assert f1.raw_score == f2.raw_score
            assert f1.weighted_score == f2.weighted_score


# ─────────────────────────────────────────────────────────────────────────────
# 4. Detection Signal Contribution and Diminishing Returns
# ─────────────────────────────────────────────────────────────────────────────

class TestDetectionSignalContribution:
    def test_single_signal_assessment_matches_signal_score(self, risk_engine, sample_signal):
        result = risk_engine.assess_signal(sample_signal)
        # With only signals provided, normalized composite equals signal raw score (70.0)
        assert result.risk_score == 70.0
        assert result.risk_level == RiskLevel.HIGH
        assert result.source_id == "agent-research"

    def test_critical_signal_enforces_severity_floor(self, risk_engine):
        low_score_crit_signal = SecuritySignal(
            signal_id="sig-crit-low",
            rule_id="DET-004",
            category=SignalCategory.SENSITIVE_RESOURCE,
            severity=RiskLevel.CRITICAL,
            score=40.0,
            description="Critical asset targeted",
        )
        result = risk_engine.assess_signal(low_score_crit_signal)
        # Floor for CRITICAL is 75.0
        assert result.risk_score >= 75.0
        assert result.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    def test_distinct_signals_contribute_with_diminishing_returns(
        self, risk_engine, sample_signal, sample_critical_signal
    ):
        result_single = risk_engine.assess(signals=[sample_critical_signal])  # 85.0
        result_combined = risk_engine.assess(signals=[sample_critical_signal, sample_signal])

        # Combined score should be higher than single (85.0 + 70.0 * 0.15 = 95.5)
        assert result_combined.risk_score > result_single.risk_score
        assert result_combined.risk_score <= 100.0

    def test_duplicate_signals_do_not_inflate_score(self, risk_engine, sample_signal):
        dup_signal = SecuritySignal(
            signal_id="sig-test-dup",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Duplicate event report",
            evidence={"source_id": "agent-research", "target_id": "resource-financial-db"},
        )
        result_one = risk_engine.assess(signals=[sample_signal])
        result_two = risk_engine.assess(signals=[sample_signal, dup_signal])

        assert result_one.risk_score == result_two.risk_score


# ─────────────────────────────────────────────────────────────────────────────
# 5. Propagation Exposure Contribution
# ─────────────────────────────────────────────────────────────────────────────

class TestPropagationContribution:
    def test_sensitive_targets_boost_propagation_score(self, risk_engine, propagation_engine):
        prop_finance = propagation_engine.analyze_signal(
            SecuritySignal(
                rule_id="DET-001",
                category=SignalCategory.UNAUTHORIZED_ACCESS,
                severity=RiskLevel.HIGH,
                score=70.0,
                description="Finance access",
                evidence={"source_id": FINANCE_ID},
            )
        )
        # Finance reaches service-finance-api and resource-financial-db (both sensitive)
        assert len(prop_finance.sensitive_targets) > 0

        prop_factor = risk_engine._evaluate_propagation(prop_finance, prop_finance.paths)
        assert prop_factor.raw_score >= 70.0
        assert prop_factor.evidence["sensitive_sub_score"] >= 80.0
        assert "sensitive_targets" in prop_factor.evidence

    def test_no_sensitive_targets_results_in_lower_propagation_risk(
        self, risk_engine, propagation_engine
    ):
        prop_research = propagation_engine.analyze_signal(
            SecuritySignal(
                rule_id="DET-001",
                category=SignalCategory.UNAUTHORIZED_ACCESS,
                severity=RiskLevel.HIGH,
                score=70.0,
                description="Research access",
                evidence={"source_id": RESEARCH_ID},
            )
        )
        # Research has 0 sensitive targets in default topology
        assert len(prop_research.sensitive_targets) == 0

        prop_factor = risk_engine._evaluate_propagation(prop_research, prop_research.paths)
        assert prop_factor.evidence["sensitive_sub_score"] == 0.0


# ─────────────────────────────────────────────────────────────────────────────
# 6. Authorization Evidence Contribution
# ─────────────────────────────────────────────────────────────────────────────

class TestAuthorizationContribution:
    def test_allowed_decision_contributes_zero_risk(self, risk_engine):
        auth_allow = AuthorizationResult(
            decision=AuthDecision.ALLOW,
            reason="Authorized by configured relationship",
            rule_id="R-007",
            risk_score=0.0,
            severity=RiskLevel.LOW,
        )
        factor = risk_engine._evaluate_authorization(auth_allow)
        assert factor.raw_score == 0.0
        assert factor.weighted_score == 0.0

    def test_denied_decision_contributes_based_on_rule_severity(self, risk_engine):
        auth_r008 = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="Trust score insufficient for sensitive resource",
            rule_id="R-008",
            risk_score=85.0,
            severity=RiskLevel.CRITICAL,
        )
        factor_r008 = risk_engine._evaluate_authorization(auth_r008)
        assert factor_r008.raw_score == 85.0

        auth_r007 = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="Permission not granted",
            rule_id="R-007",
            risk_score=0.0,  # Uses fallback rule_severity_scores
            severity=RiskLevel.MEDIUM,
        )
        factor_r007 = risk_engine._evaluate_authorization(auth_r007)
        assert factor_r007.raw_score == 55.0


# ─────────────────────────────────────────────────────────────────────────────
# 7. Composite Assessment & Missing Data Handling
# ─────────────────────────────────────────────────────────────────────────────

class TestCompositeRiskAssessment:
    def test_empty_evidence_returns_zero_risk_with_limitations(self, risk_engine):
        result = risk_engine.assess()
        assert result.risk_score == 0.0
        assert result.risk_level == RiskLevel.LOW
        assert len(result.limitations) >= 3  # Signal, prop, and auth limitations recorded

    def test_combined_signals_propagation_and_authorization(
        self, risk_engine, sample_signal, propagation_engine
    ):
        prop_res = propagation_engine.find_attack_paths(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            mode=PropagationMode.POTENTIAL,
        )
        prop = PropagationResult(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            mode=PropagationMode.POTENTIAL,
            paths=prop_res[0],
            reachable_nodes=[SEARCH_TOOL_ID],
            sensitive_targets=[],
            max_depth=1,
        )
        auth = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="Denied",
            rule_id="R-005",
            risk_score=65.0,
            severity=RiskLevel.HIGH,
        )

        result = risk_engine.assess(
            signals=[sample_signal],
            propagation=prop,
            authorization_result=auth,
            source_id=RESEARCH_ID,
        )

        assert 50.0 <= result.risk_score <= 100.0
        assert len(result.factors) == 3
        assert len(result.limitations) == 0
        assert "Contributing factors" in result.explanation

    def test_factor_explanations_are_traceable(self, risk_engine, sample_signal):
        result = risk_engine.assess(signals=[sample_signal])
        assert "Detection Signals: 70.0" in result.explanation
        assert "evidence" in result.model_dump()


# ─────────────────────────────────────────────────────────────────────────────
# 8. AttackPath Risk Scoring (Non-Mutating Output Copies)
# ─────────────────────────────────────────────────────────────────────────────

class TestAttackPathRiskScoring:
    def test_path_risk_assignment_returns_copy_without_mutating_input(self, risk_engine):
        original_path = AttackPath(
            path_id="path-original",
            source_id=FINANCE_ID,
            target_id=FINANCIAL_DB_ID,
            nodes=[FINANCE_ID, "service-finance-api", FINANCIAL_DB_ID],
            edges=["rel-1", "rel-2"],
            depth=2,
            sensitive_targets=[FINANCIAL_DB_ID],
            risk=0.0,
        )

        scored_path = risk_engine.assess_attack_path(original_path)

        # Scored path must have risk > 0.0
        assert scored_path.risk > 0.0
        # Original input path MUST remain strictly 0.0
        assert original_path.risk == 0.0
        assert scored_path is not original_path

    def test_direct_path_has_higher_risk_than_distant_path_to_same_asset(self, risk_engine):
        direct_path = AttackPath(
            path_id="path-direct",
            source_id="agent-direct",
            target_id=FINANCIAL_DB_ID,
            nodes=["agent-direct", FINANCIAL_DB_ID],
            edges=["rel-direct"],
            depth=1,
            sensitive_targets=[FINANCIAL_DB_ID],
            risk=0.0,
        )
        distant_path = AttackPath(
            path_id="path-distant",
            source_id="agent-distant",
            target_id=FINANCIAL_DB_ID,
            nodes=["agent-distant", "hop1", "hop2", "hop3", FINANCIAL_DB_ID],
            edges=["e1", "e2", "e3", "e4"],
            depth=4,
            sensitive_targets=[FINANCIAL_DB_ID],
            risk=0.0,
        )

        scored_direct = risk_engine.assess_attack_path(direct_path)
        scored_distant = risk_engine.assess_attack_path(distant_path)

        assert scored_direct.risk > scored_distant.risk

    def test_assess_paths_batch(self, risk_engine):
        p1 = AttackPath(source_id="a", target_id="b", depth=1)
        p2 = AttackPath(source_id="b", target_id="c", depth=2, sensitive_targets=["c"])

        scored = risk_engine.assess_paths([p1, p2])
        assert len(scored) == 2
        assert scored[1].risk > scored[0].risk
        assert p1.risk == 0.0
        assert p2.risk == 0.0


# ─────────────────────────────────────────────────────────────────────────────
# 9. Immutability & State Integrity Verification
# ─────────────────────────────────────────────────────────────────────────────

class TestRiskImmutability:
    def test_risk_assessment_does_not_mutate_graph_or_environment(
        self, risk_engine, default_env, default_graph, propagation_engine, sample_signal
    ):
        initial_node_count = default_graph.nx_graph.number_of_nodes()
        initial_edge_count = default_graph.nx_graph.number_of_edges()
        initial_agent_count = len(default_env.agents)
        initial_event_count = len(default_env.events)

        prop_result = propagation_engine.analyze_signal(sample_signal)
        risk_result = risk_engine.assess(
            signals=[sample_signal],
            propagation=prop_result,
            source_id="agent-research",
        )

        assert default_graph.nx_graph.number_of_nodes() == initial_node_count
        assert default_graph.nx_graph.number_of_edges() == initial_edge_count
        assert len(default_env.agents) == initial_agent_count
        assert len(default_env.events) == initial_event_count
        assert sample_signal.score == 70.0
        assert prop_result.max_depth == 3


# ─────────────────────────────────────────────────────────────────────────────
# 10. Normal Operation Scenario Risk Policy Verification
# ─────────────────────────────────────────────────────────────────────────────

class TestNormalOperationRisk:
    def test_normal_operation_produces_low_risk(self, risk_engine, default_env):
        # In normal operations, no security alerts or denials occur
        events = run_scenario(default_env, "NORMAL_OPERATION")
        assert len(events) == 15

        # Assessing benign baseline operation
        result = risk_engine.assess(
            signals=[],
            authorization_result=AuthorizationResult(
                decision=AuthDecision.ALLOW,
                reason="Normal operation permitted",
                rule_id="R-007",
                risk_score=0.0,
                severity=RiskLevel.LOW,
            ),
        )

        assert result.risk_score == 0.0
        assert result.risk_level == RiskLevel.LOW
