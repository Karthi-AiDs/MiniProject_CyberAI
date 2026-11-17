"""
CyberSentinel — Phase 6 Authorization and Policy Engine Tests

Tests cover:
- Request validation (Pydantic model, required fields, effective permission)
- Individual Rule Tests:
  - R-001: Unknown source or non-agent source
  - R-002: Unknown target
  - R-003: Inactive source agent (SUSPENDED, QUARANTINED, DISABLED)
  - R-004: Inactive target node (Agent DISABLED, Tool DISABLED, Service RESTRICTED)
  - R-005: No authorized relationship (and no graph path)
  - R-006: Disabled relationship
  - R-007: Permission not granted
  - R-008: Sensitive target with insufficient trust vs sufficient trust
  - R-009: Indirect access path without explicit policy
  - R-010: Valid request (ALLOW)
- MultiDiGraph tests:
  - Configured relationship vs observed interaction isolation
  - Observed interaction edge alone never authorizes access
  - Deterministic evaluation among multiple relationships
  - Explicit relationship_id targeting and validation
- Result tests:
  - Explainability, rule_id, evidence, JSON serialization, determinism
- Integration tests:
  - Authorizing normal workflows from Phase 2
  - Zero side-effects on graph, events, environment, or baseline
"""

import json
import pytest
from datetime import datetime, timezone
from pydantic import ValidationError as PydanticValidationError

from app.common.enums import (
    AuthDecision, AuthRuleId, AgentStatus, NodeStatus, Permission,
    NodeType, AgentType, RelationshipType, EdgeKind,
)
from app.models.agent import Agent
from app.models.tool import Tool
from app.models.service import Service
from app.models.resource import Resource
from app.models.relationship import Relationship
from app.models.event import RuntimeEvent
from app.models.authorization import AuthorizationRequest, AuthorizationResult
from app.authorization.config import AuthorizationConfig
from app.authorization.service import AuthorizationService, ACTION_PERMISSION_MAP
from app.graph.engine import SecurityGraph
from app.graph.builder import GraphBuilder
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID,
    SEARCH_TOOL_ID, ANALYSIS_TOOL_ID, ADMIN_TOOL_ID, DATABASE_TOOL_ID,
    KNOWLEDGE_API_ID, FINANCE_API_ID, NOTIFICATION_ID,
    KNOWLEDGE_DB_ID, FINANCIAL_DB_ID, CREDENTIAL_STORE_ID,
    REL_PLANNER_RESEARCH_ID, REL_PLANNER_ANALYSIS_ID, REL_PLANNER_FINANCE_ID,
    REL_RESEARCH_SEARCH_ID, REL_ANALYSIS_TOOL_ID,
    REL_FINANCE_API_REL_ID, REL_FINANCE_API_DB_ID,
)


# ═══════════════════════════════════════════════════
# 1. REQUEST VALIDATION TESTS
# ═══════════════════════════════════════════════════

class TestAuthorizationRequestValidation:
    """Tests AuthorizationRequest schema validation and effective permission handling."""

    def test_valid_request_creation(self):
        req = AuthorizationRequest(
            source_id="agent-planner",
            target_id="agent-research",
            action="MESSAGE",
            permission="DELEGATE",
        )
        assert req.source_id == "agent-planner"
        assert req.target_id == "agent-research"
        assert req.action == "MESSAGE"
        assert req.permission == "DELEGATE"
        assert req.effective_permission == "DELEGATE"
        assert req.request_id is not None

    def test_effective_permission_derives_from_action_when_none(self):
        req = AuthorizationRequest(
            source_id="agent-planner",
            target_id="agent-research",
            action="invoke",
        )
        assert req.permission is None
        assert req.effective_permission == "INVOKE"

    def test_missing_source_id_raises(self):
        with pytest.raises(PydanticValidationError):
            AuthorizationRequest(
                source_id="",
                target_id="agent-research",
                action="MESSAGE",
            )

    def test_missing_target_id_raises(self):
        with pytest.raises(PydanticValidationError):
            AuthorizationRequest(
                source_id="agent-planner",
                target_id="",
                action="MESSAGE",
            )

    def test_missing_action_raises(self):
        with pytest.raises(PydanticValidationError):
            AuthorizationRequest(
                source_id="agent-planner",
                target_id="agent-research",
                action="",
            )


# ═══════════════════════════════════════════════════
# 2. INDIVIDUAL RULE TESTS (R-001 THROUGH R-010)
# ═══════════════════════════════════════════════════

class TestAuthorizationRules:
    """Tests each of the 10 authorization rules independently."""

    @pytest.fixture
    def auth_service(self):
        env = build_default_environment()
        return AuthorizationService.from_environment(env)

    def test_r001_unknown_source_denied(self, auth_service):
        req = AuthorizationRequest(
            source_id="ghost-agent",
            target_id=SEARCH_TOOL_ID,
            action="INVOKE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_001_UNKNOWN_SOURCE.value
        assert "ghost-agent" in res.reason

    def test_r001_non_agent_source_denied(self, auth_service):
        # A tool attempting to act as source of an agent authorization request
        req = AuthorizationRequest(
            source_id=SEARCH_TOOL_ID,
            target_id=KNOWLEDGE_API_ID,
            action="READ",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_001_UNKNOWN_SOURCE.value
        assert "is not an agent" in res.reason

    def test_r002_unknown_target_denied(self, auth_service):
        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id="ghost-target",
            action="INVOKE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_002_UNKNOWN_TARGET.value
        assert "ghost-target" in res.reason

    def test_r003_inactive_source_agent_denied(self, auth_service):
        # Suspend the research agent in the graph
        node = auth_service.graph.get_node(RESEARCH_ID)
        agent = Agent(
            id=RESEARCH_ID,
            name="Research Agent",
            type=AgentType.RESEARCH_AGENT,
            status=AgentStatus.SUSPENDED,
        )
        auth_service.graph.update_node(agent)

        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            action="INVOKE",
            permission="EXECUTE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_003_DISABLED_SOURCE.value
        assert "inactive" in res.reason.lower()

    def test_r004_inactive_target_tool_denied(self, auth_service):
        # Disable the search tool in the graph
        tool = Tool(
            id=SEARCH_TOOL_ID,
            name="Search Tool",
            tool_type="search",
            status=NodeStatus.DISABLED,
        )
        auth_service.graph.update_node(tool)

        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            action="INVOKE",
            permission="EXECUTE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_004_DISABLED_TARGET.value
        assert "inactive or restricted" in res.reason.lower()

    def test_r005_no_relationship_and_no_path_denied(self, auth_service):
        # Research Agent -> Admin Tool (isolated target, no relationship, no graph path)
        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=ADMIN_TOOL_ID,
            action="INVOKE",
            permission="EXECUTE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_005_NO_RELATIONSHIP.value
        assert "No authorized configured relationship" in res.reason

    def test_r006_disabled_relationship_denied(self, auth_service):
        # Disable the research -> search tool relationship
        auth_service.graph.disable_configured_relationship(REL_RESEARCH_SEARCH_ID)

        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            action="INVOKE",
            permission="EXECUTE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_006_DISABLED_RELATIONSHIP.value
        assert "is disabled" in res.reason

    def test_r007_permission_not_granted_denied(self, auth_service):
        # Research Agent has INVOKES (EXECUTE) on Search Tool, but requests DELETE
        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            action="DELETE",
            permission="DELETE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_007_PERMISSION_DENIED.value
        assert "DELETE" in res.reason
        assert "EXECUTE" in res.reason

    def test_r008_sensitive_target_low_trust_denied(self, auth_service):
        # Lower Finance Agent's trust score below sensitive threshold (e.g. 50 < 70)
        agent = Agent(
            id=FINANCE_ID,
            name="Finance Agent",
            type=AgentType.FINANCE_AGENT,
            trust_score=50,
            status=AgentStatus.ACTIVE,
        )
        auth_service.graph.update_node(agent)

        req = AuthorizationRequest(
            source_id=FINANCE_ID,
            target_id=FINANCE_API_ID,  # sensitivity = 80 >= 80
            action="READ",
            permission="READ",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_008_SENSITIVE_TRUST.value
        assert "trust score" in res.reason.lower()

    def test_r008_sensitive_target_high_trust_allowed(self, auth_service):
        # Finance Agent default trust is 75 (>= 70 threshold for sensitivity 80)
        req = AuthorizationRequest(
            source_id=FINANCE_ID,
            target_id=FINANCE_API_ID,
            action="READ",
            permission="READ",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.ALLOW
        assert res.rule_id == AuthRuleId.R_010_ALLOW.value

    def test_r009_indirect_path_without_policy_denied(self, auth_service):
        # Research Agent -> Knowledge DB has an indirect path:
        # Research Agent -> Search Tool -> Knowledge API -> Knowledge DB
        # But NO direct configured relationship exists between Research Agent and Knowledge DB.
        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=KNOWLEDGE_DB_ID,
            action="READ",
            permission="READ",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_009_PATH_NO_POLICY.value
        assert "Indirect access denied" in res.reason
        assert res.path_info is not None
        assert "path" in res.path_info

    def test_r010_valid_request_allowed(self, auth_service):
        req = AuthorizationRequest(
            source_id=PLANNER_ID,
            target_id=RESEARCH_ID,
            action="MESSAGE",
            permission="DELEGATE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.ALLOW
        assert res.rule_id == AuthRuleId.R_010_ALLOW.value
        assert res.matched_relationship_id == REL_PLANNER_RESEARCH_ID
        assert "MESSAGE" in res.allowed_permissions
        assert "DELEGATE" in res.allowed_permissions


# ═══════════════════════════════════════════════════
# 3. MULTIDIGRAPH & EDGE ISOLATION TESTS
# ═══════════════════════════════════════════════════

class TestMultiDiGraphEdgeIsolation:
    """Verifies that observed interaction edges NEVER grant permissions."""

    @pytest.fixture
    def custom_graph_service(self):
        graph = SecurityGraph()
        agent = Agent(id="agent-a", name="Agent A", type=AgentType.DATA_AGENT, status=AgentStatus.ACTIVE)
        tool = Tool(id="tool-b", name="Tool B", tool_type="worker", status=NodeStatus.ACTIVE, sensitivity=20)
        graph.add_node(agent)
        graph.add_node(tool)
        return graph, AuthorizationService.from_graph(graph)

    def test_observed_interaction_alone_does_not_authorize(self, custom_graph_service):
        graph, auth_service = custom_graph_service

        # Add ONLY an observed interaction (no configured relationship)
        event = RuntimeEvent(
            event_id="event-123",
            source_id="agent-a",
            target_id="tool-b",
            action="INVOKE",
            permission="EXECUTE",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
        )
        graph.observe_event(event)
        assert graph.has_observed_interaction("event-123") is True
        assert graph.has_configured_relationship("rel-fake") is False

        # Access request must still be DENIED (R-005)
        req = AuthorizationRequest(
            source_id="agent-a",
            target_id="tool-b",
            action="INVOKE",
            permission="EXECUTE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_005_NO_RELATIONSHIP.value

    def test_multiple_configured_relationships_evaluated_deterministically(self, custom_graph_service):
        graph, auth_service = custom_graph_service

        # Add two configured relationships: rel-1 (disabled, WRITE), rel-2 (enabled, READ)
        rel1 = Relationship(
            id="rel-1",
            source_id="agent-a",
            target_id="tool-b",
            relationship_type=RelationshipType.ACCESSES,
            permissions=["WRITE"],
            enabled=False,
        )
        rel2 = Relationship(
            id="rel-2",
            source_id="agent-a",
            target_id="tool-b",
            relationship_type=RelationshipType.ACCESSES,
            permissions=["READ"],
            enabled=True,
        )
        graph.add_configured_relationship(rel1)
        graph.add_configured_relationship(rel2)

        # Requesting READ should match rel-2 and be ALLOWED
        req_read = AuthorizationRequest(source_id="agent-a", target_id="tool-b", action="READ")
        res_read = auth_service.authorize(req_read)
        assert res_read.decision == AuthDecision.ALLOW
        assert res_read.matched_relationship_id == "rel-2"

        # Requesting WRITE should be DENIED because rel-1 is disabled and rel-2 lacks WRITE
        req_write = AuthorizationRequest(source_id="agent-a", target_id="tool-b", action="WRITE")
        res_write = auth_service.authorize(req_write)
        assert res_write.decision == AuthDecision.DENY
        assert res_write.rule_id == AuthRuleId.R_007_PERMISSION_DENIED.value

    def test_explicit_relationship_id_mismatch_denied(self, custom_graph_service):
        graph, auth_service = custom_graph_service
        rel = Relationship(
            id="rel-valid",
            source_id="agent-a",
            target_id="tool-b",
            relationship_type=RelationshipType.INVOKES,
            permissions=["EXECUTE"],
            enabled=True,
        )
        graph.add_configured_relationship(rel)

        # Explicitly request using a nonexistent relationship ID
        req = AuthorizationRequest(
            source_id="agent-a",
            target_id="tool-b",
            action="INVOKE",
            relationship_id="rel-nonexistent",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_005_NO_RELATIONSHIP.value


# ═══════════════════════════════════════════════════
# 4. RESULT STRUCTURE & DETERMINISM TESTS
# ═══════════════════════════════════════════════════

class TestResultStructureAndDeterminism:
    """Verifies output format, explainability, and determinism."""

    def test_result_serializes_to_json(self):
        env = build_default_environment()
        auth_service = AuthorizationService.from_environment(env)
        req = AuthorizationRequest(
            source_id=PLANNER_ID,
            target_id=RESEARCH_ID,
            action="MESSAGE",
            permission="DELEGATE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.ALLOW

        # Verify JSON dump
        data = res.model_dump(mode="json")
        json_str = json.dumps(data)
        assert isinstance(json_str, str)
        reloaded = json.loads(json_str)
        assert reloaded["decision"] == "ALLOW"
        assert reloaded["rule_id"] == "R-010"
        assert reloaded["source_id"] == PLANNER_ID
        assert reloaded["target_id"] == RESEARCH_ID

    def test_identical_requests_produce_identical_decisions(self):
        env = build_default_environment()
        auth_service = AuthorizationService.from_environment(env)
        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            action="INVOKE",
            permission="EXECUTE",
        )
        res1 = auth_service.authorize(req)
        res2 = auth_service.authorize(req)

        assert res1.decision == res2.decision
        assert res1.rule_id == res2.rule_id
        assert res1.reason == res2.reason
        assert res1.matched_relationship_id == res2.matched_relationship_id


# ═══════════════════════════════════════════════════
# 5. INTEGRATION & ZERO SIDE-EFFECTS TESTS
# ═══════════════════════════════════════════════════

class TestAuthorizationIntegrationAndImmutability:
    """Verifies authorization against all Phase 2 topology and confirms zero state mutation."""

    @pytest.fixture
    def default_service(self):
        env = build_default_environment()
        return env, AuthorizationService.from_environment(env)

    def test_all_normal_operations_are_authorized(self, default_service):
        """Verifies that all legitimate configured interactions pass authorization."""
        env, auth_service = default_service

        legitimate_requests = [
            (PLANNER_ID, RESEARCH_ID, "MESSAGE", "DELEGATE"),
            (PLANNER_ID, ANALYSIS_ID, "MESSAGE", "DELEGATE"),
            (PLANNER_ID, FINANCE_ID, "MESSAGE", "DELEGATE"),
            (RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE", "EXECUTE"),
            (ANALYSIS_ID, ANALYSIS_TOOL_ID, "INVOKE", "EXECUTE"),
            (FINANCE_ID, FINANCE_API_ID, "READ", "READ"),
            (FINANCE_ID, FINANCE_API_ID, "WRITE", "WRITE"),
        ]

        for src, tgt, act, perm in legitimate_requests:
            req = AuthorizationRequest(source_id=src, target_id=tgt, action=act, permission=perm)
            res = auth_service.authorize(req)
            assert res.decision == AuthDecision.ALLOW, f"Failed for {src} -> {tgt} ({perm}): {res.reason}"
            assert res.rule_id == AuthRuleId.R_010_ALLOW.value

    def test_honeypots_and_credentials_always_denied(self, default_service):
        """Verifies that all access attempts to unlinked targets are strictly denied."""
        env, auth_service = default_service

        anomalous_requests = [
            (RESEARCH_ID, ADMIN_TOOL_ID, "INVOKE", "EXECUTE"),
            (RESEARCH_ID, DATABASE_TOOL_ID, "INVOKE", "EXECUTE"),
            (RESEARCH_ID, CREDENTIAL_STORE_ID, "READ", "READ"),
            (RESEARCH_ID, FINANCE_API_ID, "READ", "READ"),
            (ANALYSIS_ID, ADMIN_TOOL_ID, "INVOKE", "EXECUTE"),
            (ANALYSIS_ID, CREDENTIAL_STORE_ID, "READ", "READ"),
            (FINANCE_ID, SEARCH_TOOL_ID, "INVOKE", "EXECUTE"),
            (FINANCE_ID, CREDENTIAL_STORE_ID, "READ", "READ"),
        ]

        for src, tgt, act, perm in anomalous_requests:
            req = AuthorizationRequest(source_id=src, target_id=tgt, action=act, permission=perm)
            res = auth_service.authorize(req)
            assert res.decision == AuthDecision.DENY, f"Expected DENY for {src} -> {tgt}"
            assert res.rule_id in (
                AuthRuleId.R_005_NO_RELATIONSHIP.value,
                AuthRuleId.R_009_PATH_NO_POLICY.value,
            )

    def test_authorization_does_not_mutate_graph_or_environment(self, default_service):
        env, auth_service = default_service
        graph = auth_service.graph

        nodes_before = graph.node_count
        edges_before = len(graph.get_configured_relationships())
        agents_before = len(env.agents)
        rels_before = len(env.relationships)

        # Run multiple evaluations (allowed and denied)
        _ = auth_service.authorize(AuthorizationRequest(
            source_id=PLANNER_ID, target_id=RESEARCH_ID, action="MESSAGE",
        ))
        _ = auth_service.authorize(AuthorizationRequest(
            source_id=RESEARCH_ID, target_id=ADMIN_TOOL_ID, action="INVOKE",
        ))

        # State must remain 100% identical
        assert graph.node_count == nodes_before
        assert len(graph.get_configured_relationships()) == edges_before
        assert len(env.agents) == agents_before
        assert len(env.relationships) == rels_before


# ═══════════════════════════════════════════════════
# 6. ADVANCED EDGE CASES & CONFIGURATION TESTS
# ═══════════════════════════════════════════════════

class TestAuthorizationAdvancedAndEdgeCases:
    """Tests advanced lifecycle states, configuration thresholds, and factory options."""

    def test_quarantined_source_agent_denied_r003(self):
        env = build_default_environment()
        auth_service = AuthorizationService.from_environment(env)
        agent = Agent(
            id=RESEARCH_ID,
            name="Research Agent",
            type=AgentType.RESEARCH_AGENT,
            status=AgentStatus.QUARANTINED,
        )
        auth_service.graph.update_node(agent)

        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            action="INVOKE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_003_DISABLED_SOURCE.value

    def test_restricted_service_target_denied_r004(self):
        env = build_default_environment()
        auth_service = AuthorizationService.from_environment(env)
        service = Service(
            id=FINANCE_API_ID,
            name="Finance API",
            service_type="financial",
            status=NodeStatus.RESTRICTED,
        )
        auth_service.graph.update_node(service)

        req = AuthorizationRequest(
            source_id=FINANCE_ID,
            target_id=FINANCE_API_ID,
            action="READ",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_004_DISABLED_TARGET.value

    def test_custom_authorization_config_trust_threshold(self):
        # Configure a strict trust threshold: min trust 90
        strict_config = AuthorizationConfig(
            sensitive_threshold=80,
            sensitive_min_trust=90,
        )
        env = build_default_environment()
        auth_service = AuthorizationService.from_environment(env, config=strict_config)

        # Finance Agent has default trust 75 (< 90) -> DENIED under strict config
        req = AuthorizationRequest(
            source_id=FINANCE_ID,
            target_id=FINANCE_API_ID,
            action="READ",
            permission="READ",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_008_SENSITIVE_TRUST.value
        assert "90" in res.reason

    def test_allow_indirect_access_policy_override(self):
        # Configure allow_indirect_access = True
        indirect_config = AuthorizationConfig(allow_indirect_access=True)
        env = build_default_environment()
        auth_service = AuthorizationService.from_environment(env, config=indirect_config)

        # Research Agent -> Knowledge DB has an indirect path:
        # Research -> Search Tool -> Knowledge API -> Knowledge DB
        # When allow_indirect_access is True, R-009 is bypassed, falling back to R-005 (no direct relationship)
        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=KNOWLEDGE_DB_ID,
            action="READ",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.DENY
        assert res.rule_id == AuthRuleId.R_005_NO_RELATIONSHIP.value

    def test_permission_case_insensitivity(self):
        env = build_default_environment()
        auth_service = AuthorizationService.from_environment(env)
        req = AuthorizationRequest(
            source_id=RESEARCH_ID,
            target_id=SEARCH_TOOL_ID,
            action="invoke",
            permission="execute",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.ALLOW
        assert res.rule_id == AuthRuleId.R_010_ALLOW.value

    def test_create_default_factory(self):
        auth_service = AuthorizationService.create_default()
        assert auth_service.graph.node_count == 14
        req = AuthorizationRequest(
            source_id=PLANNER_ID,
            target_id=RESEARCH_ID,
            action="MESSAGE",
        )
        res = auth_service.authorize(req)
        assert res.decision == AuthDecision.ALLOW
