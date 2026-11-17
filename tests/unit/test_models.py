"""
CyberSentinel — Phase 1 Domain Model Unit Tests

Tests cover:
- Valid construction with required and optional fields
- Default value generation (UUIDs, timestamps)
- Pydantic validation (bounds, types, enum constraints)
- Invalid value rejection
- Serialization (model_dump) and deserialization (model_validate)
- Cross-model ID reference consistency
- Derived property correctness
- Enum exhaustiveness
"""

import pytest
from datetime import datetime, timezone
from uuid import UUID
from pydantic import ValidationError

from app.common.enums import (
    AgentType, AgentStatus, NodeStatus, TrustLevel, Permission,
    RelationshipType, NodeType, RiskLevel, SignalCategory,
    IncidentStatus, ContainmentAction, AuthDecision, AuthRuleId,
    AuditAction, EventStatus,
)
from app.models.agent import Agent, AgentCreate, AgentUpdate
from app.models.tool import Tool, ToolCreate
from app.models.service import Service, ServiceCreate
from app.models.resource import Resource, ResourceCreate
from app.models.relationship import Relationship, RelationshipCreate
from app.models.event import RuntimeEvent, RuntimeEventCreate
from app.models.signal import SecuritySignal
from app.models.attack_path import AttackPath
from app.models.blast_radius import BlastRadius
from app.models.incident import Incident, IncidentUpdate
from app.models.containment import ContainmentRecommendation
from app.models.audit import AuditRecord
from app.models.authorization import AuthorizationResult
from app.models.risk import RiskAssessment


# ═══════════════════════════════════════════════════
# AGENT MODEL TESTS
# ═══════════════════════════════════════════════════

class TestAgent:
    """Tests for the Agent domain model."""

    def test_valid_agent_minimal(self):
        """Agent with only required fields should construct with correct defaults."""
        agent = Agent(name="test-agent", type=AgentType.ORCHESTRATOR)
        assert agent.name == "test-agent"
        assert agent.type == AgentType.ORCHESTRATOR
        assert agent.status == AgentStatus.ACTIVE
        assert agent.trust_score == 50
        assert agent.capabilities == []
        assert agent.metadata == {}
        # UUID should be valid
        UUID(agent.id)
        # Timestamps should be recent UTC
        assert agent.created_at.tzinfo == timezone.utc
        assert agent.updated_at.tzinfo == timezone.utc

    def test_valid_agent_full(self):
        """Agent with all fields explicitly set."""
        agent = Agent(
            id="custom-id",
            name="research-agent",
            type=AgentType.RESEARCH_AGENT,
            status=AgentStatus.QUARANTINED,
            trust_score=25,
            capabilities=["search", "analyze"],
            metadata={"version": "1.0"},
        )
        assert agent.id == "custom-id"
        assert agent.trust_score == 25
        assert agent.capabilities == ["search", "analyze"]
        assert agent.status == AgentStatus.QUARANTINED

    def test_agent_all_types(self):
        """Every AgentType should be accepted."""
        for agent_type in AgentType:
            agent = Agent(name="test", type=agent_type)
            assert agent.type == agent_type

    def test_agent_all_statuses(self):
        """Every AgentStatus should be accepted."""
        for status in AgentStatus:
            agent = Agent(name="test", type=AgentType.DATA_AGENT, status=status)
            assert agent.status == status

    def test_agent_invalid_type(self):
        """Invalid agent type should be rejected by Pydantic."""
        with pytest.raises(ValidationError):
            Agent(name="test", type="INVALID_TYPE")

    def test_agent_invalid_status(self):
        """Invalid agent status should be rejected."""
        with pytest.raises(ValidationError):
            Agent(name="test", type=AgentType.DATA_AGENT, status="INVALID")

    def test_agent_trust_score_lower_bound(self):
        """Trust score below 0 should be rejected."""
        with pytest.raises(ValidationError):
            Agent(name="test", type=AgentType.DATA_AGENT, trust_score=-1)

    def test_agent_trust_score_upper_bound(self):
        """Trust score above 100 should be rejected."""
        with pytest.raises(ValidationError):
            Agent(name="test", type=AgentType.DATA_AGENT, trust_score=101)

    def test_agent_trust_score_boundaries(self):
        """Trust score at exact boundaries should be accepted."""
        agent_low = Agent(name="test", type=AgentType.DATA_AGENT, trust_score=0)
        assert agent_low.trust_score == 0
        agent_high = Agent(name="test", type=AgentType.DATA_AGENT, trust_score=100)
        assert agent_high.trust_score == 100

    def test_agent_missing_required_name(self):
        """Agent without name should fail validation."""
        with pytest.raises(ValidationError):
            Agent(type=AgentType.DATA_AGENT)

    def test_agent_missing_required_type(self):
        """Agent without type should fail validation."""
        with pytest.raises(ValidationError):
            Agent(name="test")

    # ── Derived properties ──

    def test_trust_level_low(self):
        """Trust score 0-29 should map to LOW."""
        for score in [0, 15, 29]:
            agent = Agent(name="t", type=AgentType.DATA_AGENT, trust_score=score)
            assert agent.trust_level == TrustLevel.LOW

    def test_trust_level_medium(self):
        """Trust score 30-59 should map to MEDIUM."""
        for score in [30, 45, 59]:
            agent = Agent(name="t", type=AgentType.DATA_AGENT, trust_score=score)
            assert agent.trust_level == TrustLevel.MEDIUM

    def test_trust_level_high(self):
        """Trust score 60-79 should map to HIGH."""
        for score in [60, 70, 79]:
            agent = Agent(name="t", type=AgentType.DATA_AGENT, trust_score=score)
            assert agent.trust_level == TrustLevel.HIGH

    def test_trust_level_very_high(self):
        """Trust score 80-100 should map to VERY_HIGH."""
        for score in [80, 90, 100]:
            agent = Agent(name="t", type=AgentType.DATA_AGENT, trust_score=score)
            assert agent.trust_level == TrustLevel.VERY_HIGH

    def test_is_active_property(self):
        """is_active should only be True for ACTIVE status."""
        assert Agent(name="t", type=AgentType.DATA_AGENT, status=AgentStatus.ACTIVE).is_active is True
        assert Agent(name="t", type=AgentType.DATA_AGENT, status=AgentStatus.SUSPENDED).is_active is False
        assert Agent(name="t", type=AgentType.DATA_AGENT, status=AgentStatus.QUARANTINED).is_active is False
        assert Agent(name="t", type=AgentType.DATA_AGENT, status=AgentStatus.DISABLED).is_active is False

    def test_is_restricted_property(self):
        """is_restricted should be True for SUSPENDED, QUARANTINED, DISABLED."""
        assert Agent(name="t", type=AgentType.DATA_AGENT, status=AgentStatus.ACTIVE).is_restricted is False
        assert Agent(name="t", type=AgentType.DATA_AGENT, status=AgentStatus.SUSPENDED).is_restricted is True
        assert Agent(name="t", type=AgentType.DATA_AGENT, status=AgentStatus.QUARANTINED).is_restricted is True
        assert Agent(name="t", type=AgentType.DATA_AGENT, status=AgentStatus.DISABLED).is_restricted is True

    # ── Serialization ──

    def test_agent_serialization_roundtrip(self):
        """Agent should survive serialize → deserialize without data loss."""
        agent = Agent(
            name="roundtrip-test",
            type=AgentType.FINANCE_AGENT,
            status=AgentStatus.SUSPENDED,
            trust_score=72,
            capabilities=["calculate", "report"],
            metadata={"team": "finance"},
        )
        data = agent.model_dump()
        restored = Agent.model_validate(data)
        assert restored.id == agent.id
        assert restored.name == agent.name
        assert restored.type == agent.type
        assert restored.status == agent.status
        assert restored.trust_score == agent.trust_score
        assert restored.capabilities == agent.capabilities
        assert restored.metadata == agent.metadata

    def test_agent_json_serialization(self):
        """Agent should serialize to JSON and back."""
        agent = Agent(name="json-test", type=AgentType.USER_AGENT)
        json_str = agent.model_dump_json()
        restored = Agent.model_validate_json(json_str)
        assert restored.id == agent.id
        assert restored.name == agent.name

    def test_agent_unique_ids(self):
        """Each agent should get a unique auto-generated ID."""
        a1 = Agent(name="a1", type=AgentType.DATA_AGENT)
        a2 = Agent(name="a2", type=AgentType.DATA_AGENT)
        assert a1.id != a2.id


class TestAgentCreate:
    """Tests for the AgentCreate input schema."""

    def test_valid_create(self):
        data = AgentCreate(name="new-agent", type=AgentType.RESEARCH_AGENT)
        assert data.name == "new-agent"
        assert data.trust_score == 50

    def test_empty_name_rejected(self):
        with pytest.raises(ValidationError):
            AgentCreate(name="", type=AgentType.DATA_AGENT)

    def test_long_name_rejected(self):
        with pytest.raises(ValidationError):
            AgentCreate(name="x" * 201, type=AgentType.DATA_AGENT)

    def test_invalid_trust_score(self):
        with pytest.raises(ValidationError):
            AgentCreate(name="test", type=AgentType.DATA_AGENT, trust_score=150)


class TestAgentUpdate:
    """Tests for the AgentUpdate schema."""

    def test_all_none_is_valid(self):
        """Update with no fields is valid (no-op update)."""
        update = AgentUpdate()
        assert update.name is None
        assert update.status is None
        assert update.trust_score is None

    def test_partial_update(self):
        update = AgentUpdate(status=AgentStatus.QUARANTINED, trust_score=10)
        assert update.status == AgentStatus.QUARANTINED
        assert update.trust_score == 10
        assert update.name is None

    def test_invalid_trust_score_in_update(self):
        with pytest.raises(ValidationError):
            AgentUpdate(trust_score=-5)


# ═══════════════════════════════════════════════════
# TOOL MODEL TESTS
# ═══════════════════════════════════════════════════

class TestTool:
    def test_valid_tool(self):
        tool = Tool(name="Search Tool", tool_type="search")
        assert tool.name == "Search Tool"
        assert tool.sensitivity == 0
        assert tool.status == NodeStatus.ACTIVE
        UUID(tool.id)

    def test_tool_sensitivity_bounds(self):
        with pytest.raises(ValidationError):
            Tool(name="t", tool_type="x", sensitivity=-1)
        with pytest.raises(ValidationError):
            Tool(name="t", tool_type="x", sensitivity=101)

    def test_tool_all_statuses(self):
        for status in NodeStatus:
            tool = Tool(name="t", tool_type="x", status=status)
            assert tool.status == status

    def test_tool_serialization_roundtrip(self):
        tool = Tool(name="Admin Tool", tool_type="admin", sensitivity=90, capabilities=["manage"])
        data = tool.model_dump()
        restored = Tool.model_validate(data)
        assert restored.id == tool.id
        assert restored.sensitivity == 90

    def test_tool_missing_name(self):
        with pytest.raises(ValidationError):
            Tool(tool_type="search")

    def test_tool_missing_type(self):
        with pytest.raises(ValidationError):
            Tool(name="test")


class TestToolCreate:
    def test_empty_name_rejected(self):
        with pytest.raises(ValidationError):
            ToolCreate(name="", tool_type="x")

    def test_valid_create(self):
        tc = ToolCreate(name="DB Tool", tool_type="database", sensitivity=50)
        assert tc.sensitivity == 50


# ═══════════════════════════════════════════════════
# SERVICE MODEL TESTS
# ═══════════════════════════════════════════════════

class TestService:
    def test_valid_service(self):
        svc = Service(name="Knowledge API", service_type="rest")
        assert svc.name == "Knowledge API"
        assert svc.sensitivity == 0
        assert svc.status == NodeStatus.ACTIVE

    def test_service_sensitivity_bounds(self):
        with pytest.raises(ValidationError):
            Service(name="s", service_type="x", sensitivity=101)

    def test_service_serialization_roundtrip(self):
        svc = Service(name="Finance API", service_type="rest", sensitivity=80)
        restored = Service.model_validate(svc.model_dump())
        assert restored.name == "Finance API"
        assert restored.sensitivity == 80

    def test_service_missing_name(self):
        with pytest.raises(ValidationError):
            Service(service_type="rest")


# ═══════════════════════════════════════════════════
# RESOURCE MODEL TESTS
# ═══════════════════════════════════════════════════

class TestResource:
    def test_valid_resource(self):
        res = Resource(name="Financial DB", resource_type="database", sensitivity=85)
        assert res.name == "Financial DB"
        assert res.is_sensitive is True

    def test_resource_sensitivity_threshold(self):
        """is_sensitive threshold is 70."""
        assert Resource(name="r", resource_type="db", sensitivity=69).is_sensitive is False
        assert Resource(name="r", resource_type="db", sensitivity=70).is_sensitive is True
        assert Resource(name="r", resource_type="db", sensitivity=100).is_sensitive is True
        assert Resource(name="r", resource_type="db", sensitivity=0).is_sensitive is False

    def test_resource_sensitivity_bounds(self):
        with pytest.raises(ValidationError):
            Resource(name="r", resource_type="db", sensitivity=-1)
        with pytest.raises(ValidationError):
            Resource(name="r", resource_type="db", sensitivity=101)

    def test_resource_serialization_roundtrip(self):
        res = Resource(name="Cred Store", resource_type="vault", sensitivity=95, permissions=["READ"])
        restored = Resource.model_validate(res.model_dump())
        assert restored.is_sensitive is True
        assert restored.permissions == ["READ"]

    def test_resource_missing_name(self):
        with pytest.raises(ValidationError):
            Resource(resource_type="db")


# ═══════════════════════════════════════════════════
# RELATIONSHIP MODEL TESTS
# ═══════════════════════════════════════════════════

class TestRelationship:
    def test_valid_relationship(self):
        rel = Relationship(
            source_id="agent-a",
            target_id="tool-b",
            relationship_type=RelationshipType.INVOKES,
            permissions=["READ", "EXECUTE"],
        )
        assert rel.source_id == "agent-a"
        assert rel.target_id == "tool-b"
        assert rel.enabled is True
        assert rel.risk == 0.0

    def test_relationship_all_types(self):
        for rtype in RelationshipType:
            rel = Relationship(source_id="a", target_id="b", relationship_type=rtype)
            assert rel.relationship_type == rtype

    def test_relationship_invalid_type(self):
        with pytest.raises(ValidationError):
            Relationship(source_id="a", target_id="b", relationship_type="INVALID")

    def test_relationship_risk_bounds(self):
        with pytest.raises(ValidationError):
            Relationship(source_id="a", target_id="b", relationship_type=RelationshipType.ACCESSES, risk=-0.1)
        with pytest.raises(ValidationError):
            Relationship(source_id="a", target_id="b", relationship_type=RelationshipType.ACCESSES, risk=100.1)

    def test_relationship_missing_source(self):
        with pytest.raises(ValidationError):
            Relationship(target_id="b", relationship_type=RelationshipType.ACCESSES)

    def test_relationship_missing_target(self):
        with pytest.raises(ValidationError):
            Relationship(source_id="a", relationship_type=RelationshipType.ACCESSES)

    def test_relationship_serialization_roundtrip(self):
        rel = Relationship(
            source_id="a", target_id="b",
            relationship_type=RelationshipType.DATA_FLOW,
            permissions=["READ"], risk=42.5, enabled=False,
        )
        restored = Relationship.model_validate(rel.model_dump())
        assert restored.id == rel.id
        assert restored.enabled is False
        assert restored.risk == 42.5
        assert restored.permissions == ["READ"]

    def test_relationship_disabled_state(self):
        rel = Relationship(source_id="a", target_id="b", relationship_type=RelationshipType.ACCESSES, enabled=False)
        assert rel.enabled is False


class TestRelationshipCreate:
    def test_valid_create(self):
        rc = RelationshipCreate(
            source_id="a", target_id="b",
            relationship_type=RelationshipType.COMMUNICATES_WITH,
            permissions=["MESSAGE"],
        )
        assert rc.source_id == "a"
        assert rc.permissions == ["MESSAGE"]

    def test_create_missing_required(self):
        with pytest.raises(ValidationError):
            RelationshipCreate(source_id="a", relationship_type=RelationshipType.ACCESSES)


# ═══════════════════════════════════════════════════
# RUNTIME EVENT MODEL TESTS
# ═══════════════════════════════════════════════════

class TestRuntimeEvent:
    def test_valid_event(self):
        event = RuntimeEvent(
            source_id="agent-a",
            target_id="tool-b",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="READ",
        )
        assert event.source_id == "agent-a"
        assert event.source_type == NodeType.AGENT
        assert event.target_type == NodeType.TOOL
        assert event.status == EventStatus.PENDING
        assert event.permission is None
        assert event.resource_id is None
        UUID(event.event_id)

    def test_event_all_node_types(self):
        """source_type and target_type should accept all NodeType values."""
        for nt in NodeType:
            event = RuntimeEvent(
                source_id="a", target_id="b",
                source_type=nt, target_type=nt,
                action="READ",
            )
            assert event.source_type == nt

    def test_event_invalid_node_type(self):
        """Invalid NodeType should be rejected."""
        with pytest.raises(ValidationError):
            RuntimeEvent(
                source_id="a", target_id="b",
                source_type="INVALID", target_type=NodeType.AGENT,
                action="READ",
            )

    def test_event_all_statuses(self):
        for status in EventStatus:
            event = RuntimeEvent(
                source_id="a", target_id="b",
                source_type=NodeType.AGENT, target_type=NodeType.TOOL,
                action="READ", status=status,
            )
            assert event.status == status

    def test_event_with_optional_fields(self):
        event = RuntimeEvent(
            source_id="a", target_id="b",
            source_type=NodeType.AGENT, target_type=NodeType.RESOURCE,
            action="WRITE", permission="WRITE",
            resource_id="res-1",
            parameters={"key": "val"},
            context={"ip": "10.0.0.1"},
        )
        assert event.permission == "WRITE"
        assert event.resource_id == "res-1"

    def test_event_missing_required(self):
        with pytest.raises(ValidationError):
            RuntimeEvent(source_id="a", action="READ")

    def test_event_serialization_roundtrip(self):
        event = RuntimeEvent(
            source_id="a", target_id="b",
            source_type=NodeType.AGENT, target_type=NodeType.SERVICE,
            action="INVOKE", permission="EXECUTE",
        )
        restored = RuntimeEvent.model_validate(event.model_dump())
        assert restored.event_id == event.event_id
        assert restored.source_type == NodeType.AGENT

    def test_event_json_roundtrip(self):
        event = RuntimeEvent(
            source_id="a", target_id="b",
            source_type=NodeType.AGENT, target_type=NodeType.TOOL,
            action="READ",
        )
        json_str = event.model_dump_json()
        restored = RuntimeEvent.model_validate_json(json_str)
        assert restored.event_id == event.event_id


# ═══════════════════════════════════════════════════
# SECURITY SIGNAL MODEL TESTS
# ═══════════════════════════════════════════════════

class TestSecuritySignal:
    def test_valid_signal(self):
        signal = SecuritySignal(
            rule_id="UNAUTHORIZED_ACCESS",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=30.0,
            description="Agent accessed unauthorized target",
        )
        assert signal.score == 30.0
        assert signal.category == SignalCategory.UNAUTHORIZED_ACCESS

    def test_signal_all_categories(self):
        for cat in SignalCategory:
            signal = SecuritySignal(
                rule_id="test", category=cat,
                severity=RiskLevel.LOW, score=5.0, description="test",
            )
            assert signal.category == cat

    def test_signal_all_severities(self):
        for sev in RiskLevel:
            signal = SecuritySignal(
                rule_id="test", category=SignalCategory.BEHAVIOR_DEVIATION,
                severity=sev, score=5.0, description="test",
            )
            assert signal.severity == sev

    def test_signal_score_bounds(self):
        with pytest.raises(ValidationError):
            SecuritySignal(
                rule_id="r", category=SignalCategory.UNAUTHORIZED_ACCESS,
                severity=RiskLevel.HIGH, score=-1.0, description="test",
            )
        with pytest.raises(ValidationError):
            SecuritySignal(
                rule_id="r", category=SignalCategory.UNAUTHORIZED_ACCESS,
                severity=RiskLevel.HIGH, score=100.1, description="test",
            )

    def test_signal_score_at_boundaries(self):
        s0 = SecuritySignal(
            rule_id="r", category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.LOW, score=0.0, description="test",
        )
        assert s0.score == 0.0
        s100 = SecuritySignal(
            rule_id="r", category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.CRITICAL, score=100.0, description="test",
        )
        assert s100.score == 100.0

    def test_signal_missing_required(self):
        with pytest.raises(ValidationError):
            SecuritySignal(rule_id="r", category=SignalCategory.UNAUTHORIZED_ACCESS)

    def test_signal_serialization_roundtrip(self):
        signal = SecuritySignal(
            rule_id="R1", category=SignalCategory.PERMISSION_VIOLATION,
            severity=RiskLevel.MEDIUM, score=25.0,
            description="test", evidence={"key": "val"},
        )
        restored = SecuritySignal.model_validate(signal.model_dump())
        assert restored.signal_id == signal.signal_id
        assert restored.evidence == {"key": "val"}


# ═══════════════════════════════════════════════════
# ATTACK PATH MODEL TESTS
# ═══════════════════════════════════════════════════

class TestAttackPath:
    def test_valid_attack_path(self):
        path = AttackPath(
            source_id="agent-a", target_id="financial-db",
            nodes=["agent-a", "tool-b", "service-c", "financial-db"],
            edges=["e1", "e2", "e3"],
            depth=3, sensitive_targets=["financial-db"],
            risk=75.0,
        )
        assert path.depth == 3
        assert len(path.nodes) == 4
        assert path.risk == 75.0

    def test_attack_path_risk_bounds(self):
        with pytest.raises(ValidationError):
            AttackPath(source_id="a", target_id="b", risk=-1.0)
        with pytest.raises(ValidationError):
            AttackPath(source_id="a", target_id="b", risk=100.1)

    def test_attack_path_defaults(self):
        path = AttackPath(source_id="a", target_id="b")
        assert path.nodes == []
        assert path.edges == []
        assert path.depth == 0
        assert path.risk == 0.0
        assert path.sensitive_targets == []

    def test_attack_path_serialization_roundtrip(self):
        path = AttackPath(source_id="a", target_id="b", nodes=["a", "b"], depth=1)
        restored = AttackPath.model_validate(path.model_dump())
        assert restored.path_id == path.path_id
        assert restored.nodes == ["a", "b"]


# ═══════════════════════════════════════════════════
# BLAST RADIUS MODEL TESTS
# ═══════════════════════════════════════════════════

class TestBlastRadius:
    def test_valid_blast_radius(self):
        br = BlastRadius(
            score=72.0,
            affected_nodes=["agent-a", "service-b", "resource-c"],
            affected_resources=["resource-c"],
            max_path_depth=4,
            risky_path_count=3,
            explanation="3 nodes affected, 1 sensitive resource reachable",
        )
        assert br.score == 72.0
        assert len(br.affected_nodes) == 3
        assert br.risky_path_count == 3

    def test_blast_radius_score_bounds(self):
        with pytest.raises(ValidationError):
            BlastRadius(score=-1.0)
        with pytest.raises(ValidationError):
            BlastRadius(score=100.1)

    def test_blast_radius_defaults(self):
        br = BlastRadius()
        assert br.score == 0.0
        assert br.affected_nodes == []
        assert br.affected_resources == []
        assert br.max_path_depth == 0
        assert br.explanation == ""

    def test_blast_radius_serialization_roundtrip(self):
        br = BlastRadius(score=50.0, affected_nodes=["a", "b"], explanation="test")
        restored = BlastRadius.model_validate(br.model_dump())
        assert restored.score == 50.0
        assert restored.affected_nodes == ["a", "b"]


# ═══════════════════════════════════════════════════
# INCIDENT MODEL TESTS
# ═══════════════════════════════════════════════════

class TestIncident:
    def test_valid_incident(self):
        inc = Incident(
            severity=RiskLevel.CRITICAL,
            source_id="agent-a",
            target_id="financial-db",
            event_ids=["ev-1", "ev-2"],
            risk_score=91.0,
            blast_radius_score=72.0,
            detection_reason="Cascading unauthorized access",
        )
        assert inc.severity == RiskLevel.CRITICAL
        assert inc.status == IncidentStatus.OPEN
        assert inc.resolution is None
        assert len(inc.event_ids) == 2

    def test_incident_all_statuses(self):
        for status in IncidentStatus:
            inc = Incident(severity=RiskLevel.LOW, source_id="a", status=status)
            assert inc.status == status

    def test_incident_score_bounds(self):
        with pytest.raises(ValidationError):
            Incident(severity=RiskLevel.LOW, source_id="a", risk_score=-1.0)
        with pytest.raises(ValidationError):
            Incident(severity=RiskLevel.LOW, source_id="a", blast_radius_score=100.1)

    def test_incident_missing_required(self):
        with pytest.raises(ValidationError):
            Incident(severity=RiskLevel.LOW)  # missing source_id

    def test_incident_serialization_roundtrip(self):
        inc = Incident(severity=RiskLevel.HIGH, source_id="a", event_ids=["e1"])
        restored = Incident.model_validate(inc.model_dump())
        assert restored.incident_id == inc.incident_id
        assert restored.event_ids == ["e1"]

    def test_incident_optional_target(self):
        inc = Incident(severity=RiskLevel.MEDIUM, source_id="a")
        assert inc.target_id is None


class TestIncidentUpdate:
    def test_valid_update(self):
        update = IncidentUpdate(status=IncidentStatus.RESOLVED, resolution="False positive")
        assert update.status == IncidentStatus.RESOLVED
        assert update.resolution == "False positive"

    def test_empty_update_valid(self):
        update = IncidentUpdate()
        assert update.status is None
        assert update.resolution is None

    def test_invalid_status(self):
        with pytest.raises(ValidationError):
            IncidentUpdate(status="INVALID")


# ═══════════════════════════════════════════════════
# CONTAINMENT RECOMMENDATION MODEL TESTS
# ═══════════════════════════════════════════════════

class TestContainmentRecommendation:
    def test_valid_recommendation(self):
        rec = ContainmentRecommendation(
            action=ContainmentAction.BLOCK_EDGE,
            target_id="researcher->finance-api",
            reason="Highest-risk propagation boundary",
            risk_reduction=41.0,
            preserved_nodes=["planner", "search-tool"],
            blocked_paths=["path-1"],
            reversible=True,
        )
        assert rec.action == ContainmentAction.BLOCK_EDGE
        assert rec.risk_reduction == 41.0
        assert rec.reversible is True

    def test_containment_all_actions(self):
        for action in ContainmentAction:
            rec = ContainmentRecommendation(action=action, target_id="t", reason="test")
            assert rec.action == action

    def test_containment_risk_reduction_bounds(self):
        with pytest.raises(ValidationError):
            ContainmentRecommendation(
                action=ContainmentAction.MONITOR, target_id="t",
                reason="test", risk_reduction=-1.0,
            )
        with pytest.raises(ValidationError):
            ContainmentRecommendation(
                action=ContainmentAction.MONITOR, target_id="t",
                reason="test", risk_reduction=100.1,
            )

    def test_containment_missing_required(self):
        with pytest.raises(ValidationError):
            ContainmentRecommendation(action=ContainmentAction.MONITOR, target_id="t")
            # missing reason

    def test_containment_serialization_roundtrip(self):
        rec = ContainmentRecommendation(
            action=ContainmentAction.ISOLATE_AGENT,
            target_id="agent-x", reason="Compromised",
            preserved_nodes=["a", "b"],
        )
        restored = ContainmentRecommendation.model_validate(rec.model_dump())
        assert restored.action == ContainmentAction.ISOLATE_AGENT
        assert restored.preserved_nodes == ["a", "b"]


# ═══════════════════════════════════════════════════
# AUDIT RECORD MODEL TESTS
# ═══════════════════════════════════════════════════

class TestAuditRecord:
    def test_valid_audit_record(self):
        record = AuditRecord(
            actor_id="system",
            action=AuditAction.AGENT_CREATED,
            entity_type="Agent",
            entity_id="agent-1",
            after={"name": "Agent A", "type": "ORCHESTRATOR"},
        )
        assert record.action == AuditAction.AGENT_CREATED
        assert record.before is None
        assert record.after == {"name": "Agent A", "type": "ORCHESTRATOR"}

    def test_audit_all_actions(self):
        for action in AuditAction:
            record = AuditRecord(
                actor_id="sys", action=action,
                entity_type="Test", entity_id="t1",
            )
            assert record.action == action

    def test_audit_invalid_action(self):
        with pytest.raises(ValidationError):
            AuditRecord(
                actor_id="sys", action="INVALID",
                entity_type="Test", entity_id="t1",
            )

    def test_audit_missing_required(self):
        with pytest.raises(ValidationError):
            AuditRecord(actor_id="sys", entity_type="Test", entity_id="t1")
            # missing action

    def test_audit_with_before_after(self):
        record = AuditRecord(
            actor_id="admin",
            action=AuditAction.AGENT_STATUS_CHANGED,
            entity_type="Agent", entity_id="a1",
            before={"status": "ACTIVE"},
            after={"status": "QUARANTINED"},
        )
        assert record.before == {"status": "ACTIVE"}
        assert record.after == {"status": "QUARANTINED"}

    def test_audit_serialization_roundtrip(self):
        record = AuditRecord(
            actor_id="sys", action=AuditAction.TRUST_CHANGED,
            entity_type="Agent", entity_id="a1",
            metadata={"reason": "violation"},
        )
        restored = AuditRecord.model_validate(record.model_dump())
        assert restored.audit_id == record.audit_id
        assert restored.metadata == {"reason": "violation"}


# ═══════════════════════════════════════════════════
# AUTHORIZATION RESULT MODEL TESTS
# ═══════════════════════════════════════════════════

class TestAuthorizationResult:
    def test_valid_allow(self):
        result = AuthorizationResult(
            decision=AuthDecision.ALLOW,
            reason="All checks passed",
            rule_id="R-010",
            source_id="agent-a",
            target_id="agent-b",
            requested_permission="READ",
            allowed_permissions=["READ"],
            matched_relationship_id="rel-1",
        )
        assert result.decision == AuthDecision.ALLOW
        assert result.risk_score == 0.0
        assert result.severity == RiskLevel.LOW

    def test_valid_deny(self):
        result = AuthorizationResult(
            decision=AuthDecision.DENY,
            reason="No authorized relationship exists",
            rule_id="R-005",
            triggered_rules=["R-005"],
            source_id="agent-a",
            target_id="agent-d",
            requested_permission="READ",
            allowed_permissions=[],
            risk_score=82.0,
            severity=RiskLevel.CRITICAL,
        )
        assert result.decision == AuthDecision.DENY
        assert result.risk_score == 82.0
        assert "R-005" in result.triggered_rules

    def test_auth_decision_enum_values(self):
        for decision in AuthDecision:
            result = AuthorizationResult(decision=decision, reason="test", rule_id="test")
            assert result.decision == decision

    def test_auth_invalid_decision(self):
        with pytest.raises(ValidationError):
            AuthorizationResult(decision="MAYBE", reason="test", rule_id="test")

    def test_auth_risk_score_bounds(self):
        with pytest.raises(ValidationError):
            AuthorizationResult(decision=AuthDecision.DENY, reason="test", rule_id="test", risk_score=-1)
        with pytest.raises(ValidationError):
            AuthorizationResult(decision=AuthDecision.DENY, reason="test", rule_id="test", risk_score=100.1)

    def test_auth_missing_required(self):
        with pytest.raises(ValidationError):
            AuthorizationResult(decision=AuthDecision.DENY)  # missing reason and rule_id

    def test_auth_serialization_roundtrip(self):
        result = AuthorizationResult(
            decision=AuthDecision.DENY, reason="Permission not granted",
            rule_id="R-007", triggered_rules=["R-007"],
            source_id="a", target_id="b",
            requested_permission="WRITE", allowed_permissions=["READ"],
            risk_score=45.0, severity=RiskLevel.MEDIUM,
        )
        restored = AuthorizationResult.model_validate(result.model_dump())
        assert restored.decision == AuthDecision.DENY
        assert restored.triggered_rules == ["R-007"]
        assert restored.allowed_permissions == ["READ"]

    def test_auth_json_roundtrip(self):
        result = AuthorizationResult(
            decision=AuthDecision.ALLOW, reason="OK", rule_id="R-010",
        )
        json_str = result.model_dump_json()
        restored = AuthorizationResult.model_validate_json(json_str)
        assert restored.decision == AuthDecision.ALLOW


# ═══════════════════════════════════════════════════
# RISK ASSESSMENT MODEL TESTS
# ═══════════════════════════════════════════════════

class TestRiskAssessment:
    def test_valid_risk_assessment(self):
        signal = SecuritySignal(
            rule_id="R1", category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH, score=30.0, description="test",
        )
        ra = RiskAssessment(
            risk_score=75.0, risk_level=RiskLevel.HIGH,
            signals=[signal], evidence={"total_signals": 1},
        )
        assert ra.risk_score == 75.0
        assert ra.risk_level == RiskLevel.HIGH
        assert len(ra.signals) == 1
        assert ra.signals[0].score == 30.0

    def test_risk_score_bounds(self):
        with pytest.raises(ValidationError):
            RiskAssessment(risk_score=-1.0)
        with pytest.raises(ValidationError):
            RiskAssessment(risk_score=100.1)

    def test_risk_defaults(self):
        ra = RiskAssessment()
        assert ra.risk_score == 0.0
        assert ra.risk_level == RiskLevel.LOW
        assert ra.signals == []
        assert ra.evidence == {}

    def test_risk_all_levels(self):
        for level in RiskLevel:
            ra = RiskAssessment(risk_level=level)
            assert ra.risk_level == level

    def test_risk_serialization_with_nested_signals(self):
        """Risk assessment with nested SecuritySignal objects should round-trip."""
        signals = [
            SecuritySignal(
                rule_id="R1", category=SignalCategory.UNAUTHORIZED_ACCESS,
                severity=RiskLevel.HIGH, score=30.0, description="unauthorized",
            ),
            SecuritySignal(
                rule_id="R2", category=SignalCategory.SENSITIVE_RESOURCE,
                severity=RiskLevel.MEDIUM, score=20.0, description="sensitive",
            ),
        ]
        ra = RiskAssessment(risk_score=50.0, risk_level=RiskLevel.MEDIUM, signals=signals)
        restored = RiskAssessment.model_validate(ra.model_dump())
        assert len(restored.signals) == 2
        assert restored.signals[0].rule_id == "R1"
        assert restored.signals[1].category == SignalCategory.SENSITIVE_RESOURCE


# ═══════════════════════════════════════════════════
# CROSS-MODEL ID REFERENCE CONSISTENCY
# ═══════════════════════════════════════════════════

class TestCrossModelConsistency:
    """Verify that IDs flow consistently across models that reference each other."""

    def test_event_references_agent_ids(self):
        """RuntimeEvent.source_id/target_id should match Agent.id."""
        agent_a = Agent(name="A", type=AgentType.ORCHESTRATOR)
        agent_b = Agent(name="B", type=AgentType.DATA_AGENT)
        event = RuntimeEvent(
            source_id=agent_a.id, target_id=agent_b.id,
            source_type=NodeType.AGENT, target_type=NodeType.AGENT,
            action="READ",
        )
        assert event.source_id == agent_a.id
        assert event.target_id == agent_b.id

    def test_relationship_references_nodes(self):
        """Relationship source/target should match node IDs."""
        agent = Agent(name="A", type=AgentType.ORCHESTRATOR)
        tool = Tool(name="Search", tool_type="search")
        rel = Relationship(
            source_id=agent.id, target_id=tool.id,
            relationship_type=RelationshipType.INVOKES,
            permissions=["EXECUTE"],
        )
        assert rel.source_id == agent.id
        assert rel.target_id == tool.id

    def test_incident_references_events(self):
        """Incident.event_ids should hold event IDs."""
        event1 = RuntimeEvent(
            source_id="a", target_id="b",
            source_type=NodeType.AGENT, target_type=NodeType.TOOL,
            action="READ",
        )
        event2 = RuntimeEvent(
            source_id="a", target_id="c",
            source_type=NodeType.AGENT, target_type=NodeType.SERVICE,
            action="WRITE",
        )
        incident = Incident(
            severity=RiskLevel.HIGH,
            source_id="a",
            event_ids=[event1.event_id, event2.event_id],
        )
        assert event1.event_id in incident.event_ids
        assert event2.event_id in incident.event_ids

    def test_audit_references_entity(self):
        """AuditRecord should reference the entity it pertains to."""
        agent = Agent(name="Audited", type=AgentType.DATA_AGENT)
        record = AuditRecord(
            actor_id="system",
            action=AuditAction.AGENT_CREATED,
            entity_type="Agent",
            entity_id=agent.id,
            after=agent.model_dump(),
        )
        assert record.entity_id == agent.id

    def test_auth_result_references_relationship(self):
        """AuthorizationResult should reference the matched relationship."""
        rel = Relationship(
            source_id="a", target_id="b",
            relationship_type=RelationshipType.ACCESSES,
            permissions=["READ"],
        )
        result = AuthorizationResult(
            decision=AuthDecision.ALLOW,
            reason="All checks passed", rule_id="R-010",
            source_id="a", target_id="b",
            matched_relationship_id=rel.id,
            allowed_permissions=["READ"],
        )
        assert result.matched_relationship_id == rel.id

    def test_risk_assessment_contains_signals(self):
        """RiskAssessment.signals should contain SecuritySignal objects."""
        signal = SecuritySignal(
            rule_id="R1", category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH, score=30.0, description="test",
        )
        ra = RiskAssessment(risk_score=30.0, risk_level=RiskLevel.MEDIUM, signals=[signal])
        assert ra.signals[0].signal_id == signal.signal_id


# ═══════════════════════════════════════════════════
# ENUM EXHAUSTIVENESS & CONSISTENCY TESTS
# ═══════════════════════════════════════════════════

class TestEnumConsistency:
    """Verify enum definitions match the plan's specifications."""

    def test_agent_types_complete(self):
        expected = {"ORCHESTRATOR", "DATA_AGENT", "ANALYSIS_AGENT", "RESEARCH_AGENT", "FINANCE_AGENT", "USER_AGENT"}
        actual = {e.value for e in AgentType}
        assert expected == actual

    def test_agent_statuses_complete(self):
        expected = {"ACTIVE", "SUSPENDED", "QUARANTINED", "DISABLED"}
        assert {e.value for e in AgentStatus} == expected

    def test_permissions_complete(self):
        expected = {"READ", "WRITE", "EXECUTE", "DELETE", "DELEGATE", "MESSAGE", "INVOKE"}
        assert {e.value for e in Permission} == expected

    def test_relationship_types_complete(self):
        expected = {"COMMUNICATES_WITH", "INVOKES", "ACCESSES", "TRUSTS", "DELEGATES_TO", "DATA_FLOW"}
        assert {e.value for e in RelationshipType} == expected

    def test_node_types_complete(self):
        expected = {"AGENT", "TOOL", "SERVICE", "RESOURCE"}
        assert {e.value for e in NodeType} == expected

    def test_risk_levels_complete(self):
        expected = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        assert {e.value for e in RiskLevel} == expected

    def test_incident_statuses_complete(self):
        expected = {"OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"}
        assert {e.value for e in IncidentStatus} == expected

    def test_containment_actions_complete(self):
        expected = {"MONITOR", "RESTRICT_EDGE", "BLOCK_EDGE", "REVOKE_TOOL", "ISOLATE_AGENT"}
        assert {e.value for e in ContainmentAction} == expected

    def test_auth_decisions_complete(self):
        expected = {"ALLOW", "DENY"}
        assert {e.value for e in AuthDecision} == expected

    def test_auth_rule_ids_complete(self):
        expected = {"R-001", "R-002", "R-003", "R-004", "R-005", "R-006", "R-007", "R-008", "R-009", "R-010"}
        assert {e.value for e in AuthRuleId} == expected

    def test_signal_categories_complete(self):
        expected = {
            "UNAUTHORIZED_ACCESS", "PERMISSION_VIOLATION", "BEHAVIOR_DEVIATION",
            "SENSITIVE_RESOURCE", "PRIVILEGED_OPERATION", "FREQUENCY_SPIKE",
            "TARGET_SCANNING", "UNEXPECTED_TOOL", "SUSPICIOUS_RELATIONSHIP",
        }
        assert {e.value for e in SignalCategory} == expected

    def test_enums_are_str_enums(self):
        """All domain enums should be str enums for JSON serialization."""
        str_enums = [
            AgentType, AgentStatus, NodeStatus, TrustLevel, Permission,
            RelationshipType, NodeType, RiskLevel, SignalCategory,
            IncidentStatus, ContainmentAction, AuthDecision, AuthRuleId,
            AuditAction, EventStatus,
        ]
        for enum_cls in str_enums:
            for member in enum_cls:
                assert isinstance(member.value, str), f"{enum_cls.__name__}.{member.name} is not str"
