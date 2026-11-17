"""
CyberSentinel — Unit and Integration Tests for Phase 7 (Threat Detection Engine)

Tests cover:
- DetectionConfig defaults and validation
- BaseDetectionRule and all 9 independent detection rules (DET-001 to DET-009)
- DetectionEngine rule registry, evaluation, deduplication, and reset
- False-positive controls with the 15-event NORMAL_OPERATION scenario
- Immutability of graph, baselines, and events during detection
"""

import pytest
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from app.common.enums import (
    NodeType,
    EventStatus,
    RiskLevel,
    SignalCategory,
    AuthDecision,
)
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.models.authorization import AuthorizationRequest, AuthorizationResult
from app.models.baseline import AgentBehaviorProfile, FrequencyLimit
from app.simulation.setup import build_default_environment
from app.graph.builder import GraphBuilder
from app.baseline.service import BaselineService
from app.authorization.service import AuthorizationService
from app.authorization.config import AuthorizationConfig
from app.detection.config import DetectionConfig
from app.detection.rules import (
    DetectionContext,
    UnauthorizedAccessRule,
    PermissionViolationRule,
    UnexpectedToolRule,
    SensitiveResourceRule,
    PrivilegedOperationRule,
    FrequencySpikeRule,
    TargetScanningRule,
    BehaviorDeviationRule,
    SuspiciousRelationshipRule,
)
from app.detection.engine import DetectionEngine, build_default_rules
from app.simulation.scenarios import SCENARIOS


# ─────────────────────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def default_env():
    """Fresh default simulation environment."""
    return build_default_environment()


@pytest.fixture
def default_graph(default_env):
    """Dynamic security graph populated with default environment topology."""
    return GraphBuilder(default_env).build()


@pytest.fixture
def default_baseline(default_env):
    """BaselineService populated with default agent profiles."""
    return BaselineService.from_environment(default_env)


@pytest.fixture
def default_auth_service(default_graph, default_env):
    """AuthorizationService configured with default graph and environment."""
    return AuthorizationService(graph=default_graph, env=default_env)


@pytest.fixture
def detection_engine(default_graph, default_baseline):
    """DetectionEngine wired to default graph and baseline."""
    return DetectionEngine(graph=default_graph, baseline_service=default_baseline)


# ─────────────────────────────────────────────────────────────────────────────
# 1. Detection Configuration Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestDetectionConfig:
    def test_default_config_values(self):
        config = DetectionConfig()
        assert config.sensitive_threshold == 80
        assert config.sensitive_min_trust == 70
        assert "WRITE" in config.privileged_actions
        assert "DELETE" in config.privileged_actions
        assert "EXECUTE" in config.privileged_actions
        assert config.target_scan_threshold == 3
        assert config.target_scan_window_seconds == 60
        assert config.target_scan_exclude_expected is True
        assert len(config.enabled_rules) == 9

    def test_custom_config(self):
        config = DetectionConfig(
            sensitive_threshold=90,
            sensitive_min_trust=85,
            target_scan_threshold=5,
            target_scan_window_seconds=120,
        )
        assert config.sensitive_threshold == 90
        assert config.sensitive_min_trust == 85
        assert config.target_scan_threshold == 5
        assert config.target_scan_window_seconds == 120


# ─────────────────────────────────────────────────────────────────────────────
# 2. Rule Registry and Engine Management Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestDetectionEngineRegistry:
    def test_default_rules_registered(self, detection_engine):
        rules = detection_engine.list_rules()
        assert len(rules) == 9
        rule_ids = [r.rule_id for r in rules]
        expected_ids = [
            "DET-001", "DET-002", "DET-003", "DET-004", "DET-005",
            "DET-006", "DET-007", "DET-008", "DET-009"
        ]
        assert rule_ids == expected_ids

    def test_get_rule(self, detection_engine):
        rule = detection_engine.get_rule("DET-001")
        assert isinstance(rule, UnauthorizedAccessRule)
        assert rule.category == SignalCategory.UNAUTHORIZED_ACCESS

    def test_enable_disable_rule(self, detection_engine):
        assert detection_engine.is_rule_enabled("DET-003")
        detection_engine.disable_rule("DET-003")
        assert not detection_engine.is_rule_enabled("DET-003")

        detection_engine.enable_rule("DET-003")
        assert detection_engine.is_rule_enabled("DET-003")


# ─────────────────────────────────────────────────────────────────────────────
# 3. Individual Detection Rules Unit Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestRule1UnauthorizedAccess:
    def test_triggered_on_auth_deny_r005(self, default_graph):
        rule = UnauthorizedAccessRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="resource-financial-db",
            source_type=NodeType.AGENT,
            target_type=NodeType.RESOURCE,
            action="READ",
        )
        auth_res = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="No authorized relationship",
            rule_id="R-005",
            source_id="agent-research",
            target_id="resource-financial-db",
        )
        context = DetectionContext(graph=default_graph, auth_result=auth_res)
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-001"
        assert sig.category == SignalCategory.UNAUTHORIZED_ACCESS
        assert sig.severity == RiskLevel.HIGH
        assert sig.score == 70.0
        assert sig.evidence["auth_rule_id"] == "R-005"
        assert sig.evidence["source_id"] == "agent-research"

    def test_triggered_on_auth_deny_r006_disabled(self, default_graph):
        rule = UnauthorizedAccessRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-search",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        auth_res = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="Configured relationship is disabled",
            rule_id="R-006",
            source_id="agent-research",
            target_id="tool-search",
            matched_relationship_id="rel-research-search",
        )
        context = DetectionContext(graph=default_graph, auth_result=auth_res)
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        assert signals[0].evidence["auth_rule_id"] == "R-006"

    def test_not_triggered_on_allow(self, default_graph):
        rule = UnauthorizedAccessRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-search",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        auth_res = AuthorizationResult(
            decision=AuthDecision.ALLOW,
            reason="Valid request",
            rule_id="R-010",
        )
        context = DetectionContext(graph=default_graph, auth_result=auth_res)
        signals = rule.evaluate(event, context)
        assert len(signals) == 0

    def test_graph_fallback_when_no_auth_result(self, default_graph):
        rule = UnauthorizedAccessRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="service-finance-api",
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="ACCESS",
        )
        context = DetectionContext(graph=default_graph, auth_result=None)
        signals = rule.evaluate(event, context)
        assert len(signals) == 1
        assert "No configured relationship" in signals[0].description


class TestRule2PermissionViolation:
    def test_triggered_on_r007(self, default_graph):
        rule = PermissionViolationRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-search",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="WRITE",
            permission="WRITE",
        )
        auth_res = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="Permission WRITE not granted",
            rule_id="R-007",
            requested_permission="WRITE",
            allowed_permissions=["INVOKE", "EXECUTE"],
        )
        context = DetectionContext(graph=default_graph, auth_result=auth_res)
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-002"
        assert sig.category == SignalCategory.PERMISSION_VIOLATION
        assert sig.severity == RiskLevel.MEDIUM
        assert sig.score == 55.0
        assert sig.evidence["requested_permission"] == "WRITE"

    def test_not_triggered_on_r005_overlap_separation(self, default_graph):
        """Denials solely from missing relationships must not trigger DET-002."""
        rule = PermissionViolationRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="resource-financial-db",
            source_type=NodeType.AGENT,
            target_type=NodeType.RESOURCE,
            action="READ",
        )
        auth_res = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="No relationship",
            rule_id="R-005",
        )
        context = DetectionContext(graph=default_graph, auth_result=auth_res)
        signals = rule.evaluate(event, context)
        assert len(signals) == 0


class TestRule3UnexpectedTool:
    def test_triggered_when_agent_invokes_unauthorized_tool(self, default_baseline):
        rule = UnexpectedToolRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-admin",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        context = DetectionContext(baseline_service=default_baseline)
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-003"
        assert sig.category == SignalCategory.UNEXPECTED_TOOL
        assert sig.severity == RiskLevel.HIGH
        assert sig.score == 75.0
        assert "tool-admin" in sig.description

    def test_not_triggered_for_expected_tool(self, default_baseline):
        rule = UnexpectedToolRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-search",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        context = DetectionContext(baseline_service=default_baseline)
        signals = rule.evaluate(event, context)
        assert len(signals) == 0

    def test_not_triggered_when_target_not_tool(self, default_baseline):
        rule = UnexpectedToolRule()
        event = RuntimeEvent(
            source_id="agent-planner",
            target_id="agent-research",
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
            action="DELEGATE",
        )
        context = DetectionContext(baseline_service=default_baseline)
        signals = rule.evaluate(event, context)
        assert len(signals) == 0


class TestRule4SensitiveResource:
    def test_triggered_when_sensitive_resource_access_is_denied(self, default_graph, default_baseline):
        rule = SensitiveResourceRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="resource-financial-db",
            source_type=NodeType.AGENT,
            target_type=NodeType.RESOURCE,
            action="READ",
        )
        auth_res = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="Denied",
            rule_id="R-005",
        )
        context = DetectionContext(
            graph=default_graph,
            baseline_service=default_baseline,
            auth_result=auth_res,
        )
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-004"
        assert sig.category == SignalCategory.SENSITIVE_RESOURCE
        assert sig.severity == RiskLevel.CRITICAL  # sensitivity of financial-db is 95 >= 90
        assert sig.evidence["sensitivity"] == 95

    def test_not_triggered_on_legitimate_authorized_access(self, default_graph, default_baseline):
        """Finance API accessing Financial DB is legitimate, authorized, and expected."""
        rule = SensitiveResourceRule()
        event = RuntimeEvent(
            source_id="service-finance-api",
            target_id="resource-financial-db",
            source_type=NodeType.SERVICE,
            target_type=NodeType.RESOURCE,
            action="READ",
        )
        auth_res = AuthorizationResult(
            decision=AuthDecision.ALLOW,
            reason="Allowed",
            rule_id="R-010",
        )
        context = DetectionContext(
            graph=default_graph,
            baseline_service=default_baseline,
            auth_result=auth_res,
        )
        signals = rule.evaluate(event, context)
        assert len(signals) == 0


class TestRule5PrivilegedOperation:
    def test_triggered_when_privileged_action_is_denied(self, default_baseline):
        rule = PrivilegedOperationRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-database",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="DELETE",
            permission="DELETE",
        )
        auth_res = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="Permission DELETE denied",
            rule_id="R-007",
        )
        context = DetectionContext(baseline_service=default_baseline, auth_result=auth_res)
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-005"
        assert sig.category == SignalCategory.PRIVILEGED_OPERATION
        assert sig.severity == RiskLevel.HIGH

    def test_not_triggered_for_normal_read_message(self, default_baseline):
        rule = PrivilegedOperationRule()
        event = RuntimeEvent(
            source_id="agent-planner",
            target_id="agent-research",
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
            action="DELEGATE",
        )
        context = DetectionContext(baseline_service=default_baseline)
        signals = rule.evaluate(event, context)
        assert len(signals) == 0


class TestRule6FrequencySpike:
    def test_frequency_limit_exceeded(self, default_baseline):
        rule = FrequencySpikeRule()
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        # Baseline allows max 10 events per 60s for agent-research
        history = [
            RuntimeEvent(
                event_id=f"evt-{i}",
                source_id="agent-research",
                target_id="tool-search",
                source_type=NodeType.AGENT,
                target_type=NodeType.TOOL,
                action="INVOKE",
                timestamp=base_time + timedelta(seconds=i * 2),
            )
            for i in range(12)
        ]

        latest_event = history[-1]
        context = DetectionContext(
            baseline_service=default_baseline,
            event_history=history,
        )

        signals = rule.evaluate(latest_event, context)
        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-006"
        assert sig.category == SignalCategory.FREQUENCY_SPIKE
        assert sig.evidence["observed_count"] == 12
        assert sig.evidence["max_count"] == 10

    def test_frequency_within_limit_no_signal(self, default_baseline):
        rule = FrequencySpikeRule()
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        history = [
            RuntimeEvent(
                event_id=f"evt-{i}",
                source_id="agent-research",
                target_id="tool-search",
                source_type=NodeType.AGENT,
                target_type=NodeType.TOOL,
                action="INVOKE",
                timestamp=base_time + timedelta(seconds=i * 2),
            )
            for i in range(5)
        ]

        context = DetectionContext(
            baseline_service=default_baseline,
            event_history=history,
        )
        signals = rule.evaluate(history[-1], context)
        assert len(signals) == 0

    def test_duplicate_events_do_not_inflate_count(self, default_baseline):
        rule = FrequencySpikeRule()
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        # 12 items in history, but only 5 unique event_ids
        history = [
            RuntimeEvent(
                event_id=f"evt-{i % 5}",
                source_id="agent-research",
                target_id="tool-search",
                source_type=NodeType.AGENT,
                target_type=NodeType.TOOL,
                action="INVOKE",
                timestamp=base_time + timedelta(seconds=i * 2),
            )
            for i in range(12)
        ]

        context = DetectionContext(
            baseline_service=default_baseline,
            event_history=history,
        )
        signals = rule.evaluate(history[-1], context)
        # Deduplicated count is 5 <= limit 10
        assert len(signals) == 0


class TestRule7TargetScanning:
    def test_target_scanning_detected(self, default_baseline):
        rule = TargetScanningRule()
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        # Agent research attempts to access 3 unexpected targets within 60s
        targets = ["target-x", "target-y", "target-z"]
        history = [
            RuntimeEvent(
                event_id=f"scan-{i}",
                source_id="agent-research",
                target_id=target,
                source_type=NodeType.AGENT,
                target_type=NodeType.SERVICE,
                action="ACCESS",
                timestamp=base_time + timedelta(seconds=i * 5),
            )
            for i, target in enumerate(targets)
        ]

        context = DetectionContext(
            baseline_service=default_baseline,
            event_history=history,
        )
        signals = rule.evaluate(history[-1], context)

        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-007"
        assert sig.category == SignalCategory.TARGET_SCANNING
        assert sig.evidence["distinct_target_count"] == 3

    def test_orchestrator_expected_targets_do_not_trigger_scan(self, default_baseline):
        """Planner contacting its 3 expected targets (research, analysis, finance) is normal."""
        rule = TargetScanningRule()
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        expected = ["agent-research", "agent-analysis", "agent-finance"]
        history = [
            RuntimeEvent(
                event_id=f"plan-{i}",
                source_id="agent-planner",
                target_id=t,
                source_type=NodeType.AGENT,
                target_type=NodeType.AGENT,
                action="DELEGATE",
                timestamp=base_time + timedelta(seconds=i * 5),
            )
            for i, t in enumerate(expected)
        ]

        context = DetectionContext(
            baseline_service=default_baseline,
            event_history=history,
        )
        signals = rule.evaluate(history[-1], context)
        assert len(signals) == 0


class TestRule8BehaviorDeviation:
    def test_unexpected_non_tool_target(self, default_baseline):
        rule = BehaviorDeviationRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="service-finance-api",  # not in research's expected targets
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="ACCESS",
        )
        context = DetectionContext(baseline_service=default_baseline)
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-008"
        assert sig.category == SignalCategory.BEHAVIOR_DEVIATION
        dev_types = [d["type"] for d in sig.evidence["deviations"]]
        assert "UNEXPECTED_TARGET" in dev_types

    def test_unexpected_action(self, default_baseline):
        rule = BehaviorDeviationRule()
        # Research expected target includes tool-search, but expected actions are INVOKE, EXECUTE
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="agent-finance",
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
            action="UNKNOWN_ACTION",
        )
        context = DetectionContext(baseline_service=default_baseline)
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        dev_types = [d["type"] for d in signals[0].evidence["deviations"]]
        assert "UNEXPECTED_ACTION" in dev_types

    def test_tool_deviation_excluded_from_rule_8(self, default_baseline):
        """Tool deviations belong to DET-003, not DET-008."""
        rule = BehaviorDeviationRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-admin",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",  # INVOKE is in research's expected actions
        )
        context = DetectionContext(baseline_service=default_baseline)
        signals = rule.evaluate(event, context)
        # Should not flag unexpected target for tools under DET-008
        assert len(signals) == 0


class TestRule9SuspiciousRelationship:
    def test_unconfigured_interaction_triggers_signal(self, default_graph):
        rule = SuspiciousRelationshipRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="resource-financial-db",
            source_type=NodeType.AGENT,
            target_type=NodeType.RESOURCE,
            action="READ",
        )
        context = DetectionContext(graph=default_graph)
        signals = rule.evaluate(event, context)

        assert len(signals) == 1
        sig = signals[0]
        assert sig.rule_id == "DET-009"
        assert sig.category == SignalCategory.SUSPICIOUS_RELATIONSHIP
        assert sig.evidence["configured_relationships_found"] == 0

    def test_configured_interaction_no_signal(self, default_graph):
        rule = SuspiciousRelationshipRule()
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-search",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        context = DetectionContext(graph=default_graph)
        signals = rule.evaluate(event, context)
        assert len(signals) == 0


# ─────────────────────────────────────────────────────────────────────────────
# 4. Engine End-to-End & Deduplication Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestDetectionEngineOperations:
    def test_evaluate_single_event_with_signals(self, detection_engine, default_auth_service):
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-admin",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        auth_req = AuthorizationRequest(
            source_id=event.source_id,
            target_id=event.target_id,
            action=event.action,
        )
        auth_res = default_auth_service.authorize(auth_req)
        signals = detection_engine.evaluate_event(event, auth_result=auth_res)

        assert len(signals) > 0
        categories = {s.category for s in signals}
        # Both unauthorized access and unexpected tool should fire
        assert SignalCategory.UNAUTHORIZED_ACCESS in categories
        assert SignalCategory.UNEXPECTED_TOOL in categories

    def test_idempotence_and_deduplication(self, detection_engine, default_auth_service):
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-admin",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        auth_req = AuthorizationRequest(
            source_id=event.source_id,
            target_id=event.target_id,
            action=event.action,
        )
        auth_res = default_auth_service.authorize(auth_req)

        # First evaluation
        signals1 = detection_engine.evaluate_event(event, auth_result=auth_res)
        initial_total = detection_engine.total_signals

        # Second evaluation of the same event
        signals2 = detection_engine.evaluate_event(event, auth_result=auth_res)
        assert signals1 == signals2
        assert detection_engine.total_signals == initial_total

    def test_reset_clears_engine_state(self, detection_engine):
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-admin",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        detection_engine.evaluate_event(event)
        assert detection_engine.total_signals > 0

        detection_engine.reset()
        assert detection_engine.total_signals == 0
        assert len(detection_engine.signals) == 0

    def test_event_consumer_protocol(self, detection_engine):
        event = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-search",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        # Calling as a consumer callable satisfies protocol
        detection_engine(event)
        assert event.event_id in detection_engine._seen_events


# ─────────────────────────────────────────────────────────────────────────────
# 5. False-Positive Controls (NORMAL_OPERATION Scenario)
# ─────────────────────────────────────────────────────────────────────────────

class TestFalsePositiveControls:
    def test_normal_operation_scenario_produces_zero_signals(
        self,
        default_env,
        detection_engine,
        default_auth_service,
    ):
        """Mandatory requirement: The 15 events in NORMAL_OPERATION must generate 0 alerts."""
        scenario_runner = SCENARIOS["NORMAL_OPERATION"]
        events = scenario_runner(default_env)
        assert len(events) == 15

        # Process each event through authorization (where configured relationships exist) then detection
        for event in events:
            auth_res = None
            if (
                event.source_type == NodeType.AGENT
                and detection_engine.graph.get_configured_relationships(event.source_id, event.target_id)
            ):
                auth_req = AuthorizationRequest(
                    source_id=event.source_id,
                    target_id=event.target_id,
                    action=event.action,
                    permission=event.permission,
                    resource_id=event.resource_id,
                )
                auth_res = default_auth_service.authorize(auth_req)
                assert auth_res.decision == AuthDecision.ALLOW, f"Event {event.event_id} failed auth: {auth_res.reason}"

            signals = detection_engine.evaluate_event(event, auth_result=auth_res)
            assert len(signals) == 0, (
                f"False positive on normal event {event.event_id} "
                f"({event.source_id} -> {event.target_id} [{event.action}]): "
                f"{[s.description for s in signals]}"
            )

        assert detection_engine.total_signals == 0


# ─────────────────────────────────────────────────────────────────────────────
# 6. Immutability Verification
# ─────────────────────────────────────────────────────────────────────────────

class TestImmutability:
    def test_detection_does_not_mutate_graph_or_baselines(
        self,
        default_graph,
        default_baseline,
        default_env,
    ):
        initial_nodes = default_graph.list_nodes()
        initial_edges = default_graph.get_configured_relationships()
        initial_profiles = default_baseline.list_profiles()

        engine = DetectionEngine(graph=default_graph, baseline_service=default_baseline)

        # Run multiple suspicious and normal events
        evt1 = RuntimeEvent(
            source_id="agent-research",
            target_id="tool-admin",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
        )
        evt2 = RuntimeEvent(
            source_id="agent-finance",
            target_id="service-finance-api",
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="ACCESS",
        )
        engine.evaluate_event(evt1)
        engine.evaluate_event(evt2)

        # Graph topology must remain identical
        assert default_graph.list_nodes() == initial_nodes
        assert default_graph.get_configured_relationships() == initial_edges

        # Baseline profiles must remain identical
        assert default_baseline.list_profiles() == initial_profiles


# ─────────────────────────────────────────────────────────────────────────────
# 7. Batch Evaluation & Sliding Window Eviction Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestBatchAndWindowProgression:
    def test_evaluate_events_batch(self, detection_engine):
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        events = [
            RuntimeEvent(
                event_id="batch-1",
                source_id="agent-planner",
                target_id="agent-research",
                source_type=NodeType.AGENT,
                target_type=NodeType.AGENT,
                action="MESSAGE",
                timestamp=base_time,
            ),
            RuntimeEvent(
                event_id="batch-2",
                source_id="agent-research",
                target_id="tool-admin",  # Suspicious: unexpected tool
                source_type=NodeType.AGENT,
                target_type=NodeType.TOOL,
                action="INVOKE",
                timestamp=base_time + timedelta(seconds=2),
            ),
        ]

        all_signals = detection_engine.evaluate_events(events)
        assert len(all_signals) > 0
        rule_ids = {s.rule_id for s in all_signals}
        assert "DET-003" in rule_ids

    def test_frequency_spike_sliding_window_eviction(self, default_baseline):
        """Events outside the window must not contribute to the frequency count."""
        rule = FrequencySpikeRule()
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        # 8 events from 2 minutes ago (outside 60s window)
        old_events = [
            RuntimeEvent(
                event_id=f"old-{i}",
                source_id="agent-research",
                target_id="tool-search",
                source_type=NodeType.AGENT,
                target_type=NodeType.TOOL,
                action="INVOKE",
                timestamp=base_time - timedelta(seconds=120 + i),
            )
            for i in range(8)
        ]

        # 4 events inside the current window (limit is 10)
        current_events = [
            RuntimeEvent(
                event_id=f"curr-{i}",
                source_id="agent-research",
                target_id="tool-search",
                source_type=NodeType.AGENT,
                target_type=NodeType.TOOL,
                action="INVOKE",
                timestamp=base_time + timedelta(seconds=i * 2),
            )
            for i in range(4)
        ]

        history = old_events + current_events
        context = DetectionContext(
            baseline_service=default_baseline,
            event_history=history,
        )

        signals = rule.evaluate(current_events[-1], context)
        # 4 events in window <= max 10: must NOT fire!
        assert len(signals) == 0

    def test_target_scanning_sliding_window_eviction(self, default_baseline):
        """Targets accessed outside the 60s window must not contribute to scanning threshold."""
        rule = TargetScanningRule()
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        # 2 unexpected targets accessed 5 minutes ago
        old_events = [
            RuntimeEvent(
                event_id=f"old-scan-{i}",
                source_id="agent-research",
                target_id=f"target-old-{i}",
                source_type=NodeType.AGENT,
                target_type=NodeType.SERVICE,
                action="ACCESS",
                timestamp=base_time - timedelta(seconds=300 + i),
            )
            for i in range(2)
        ]

        # 1 unexpected target accessed in current window (threshold is 3)
        curr_event = RuntimeEvent(
            event_id="curr-scan-1",
            source_id="agent-research",
            target_id="target-curr-1",
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="ACCESS",
            timestamp=base_time,
        )

        history = old_events + [curr_event]
        context = DetectionContext(
            baseline_service=default_baseline,
            event_history=history,
        )

        signals = rule.evaluate(curr_event, context)
        # Only 1 distinct target in current window < threshold 3: must NOT fire!
        assert len(signals) == 0


# ─────────────────────────────────────────────────────────────────────────────
# 8. Signal Serialization & Schema Compliance
# ─────────────────────────────────────────────────────────────────────────────

class TestSignalSerialization:
    def test_signal_serialization_to_dict_and_json(self):
        sig = SecuritySignal(
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Test signal",
            evidence={"source_id": "agent-a", "target_id": "target-b"},
            timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        )

        dumped = sig.model_dump(mode="json")
        assert dumped["rule_id"] == "DET-001"
        assert dumped["category"] == "UNAUTHORIZED_ACCESS"
        assert dumped["severity"] == "HIGH"
        assert dumped["score"] == 70.0
        assert dumped["evidence"]["source_id"] == "agent-a"

        # Reconstruct from dict
        reconstructed = SecuritySignal.model_validate(dumped)
        assert reconstructed.rule_id == sig.rule_id
        assert reconstructed.category == sig.category
        assert reconstructed.score == sig.score


# ─────────────────────────────────────────────────────────────────────────────
# 9. Monitoring & Ingestion Consumer Integration
# ─────────────────────────────────────────────────────────────────────────────

class TestMonitoringConsumerIntegration:
    def test_detection_engine_subscribed_to_monitor(self, default_env, detection_engine):
        from app.monitoring.monitor import RuntimeMonitor

        monitor = RuntimeMonitor(default_env)
        # Register DetectionEngine as consumer
        monitor.register_consumer(detection_engine)

        # Emit an event through monitor
        event = default_env.emit_event(
            "agent-research", "tool-admin", "INVOKE",
            permission="EXECUTE",
        )
        validation = monitor.observe(event)
        assert validation.accepted is True

        # Detection engine should have observed the event
        assert event.event_id in detection_engine._seen_events
        signals = detection_engine.get_signals_for_event(event.event_id)
        assert len(signals) > 0
