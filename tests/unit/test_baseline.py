"""
CyberSentinel — Phase 5 Normal-Behavior Baseline Engine Tests

Tests cover:
- Profile creation and field validation (Pydantic models, required fields, constraints)
- Duplicate reference and duplicate category rejection
- Frequency baseline limits (validation, positive window, positive max_count, provenance)
- Profile query helpers (targets, tools, resources, actions, relationships, frequency)
- BaselineService CRUD (register, lookup, duplicate rejection, overwrite, list)
- BaselineService queries for all 4 configured agents (Planner, Research, Analysis, Finance)
- Authoritative baseline alignment with Phase 2 environment and Phase 4 graph
- Validation against environment (clean pass, missing agent, missing target/tool/resource/rel)
- Determinism and JSON serialization of baseline snapshots
- Immutability and isolation (zero side-effects on environment, events, or graph)
- Live event observation does NOT mutate the baseline
"""

import json
import pytest
from datetime import datetime, timezone
from pydantic import ValidationError as PydanticValidationError

from app.common.enums import (
    AgentType, AgentStatus, NodeType, RelationshipType, BaselineProvenance,
)
from app.common.errors import (
    EntityNotFoundError, DuplicateEntityError, ValidationError,
)
from app.models.agent import Agent
from app.models.baseline import (
    AgentBehaviorProfile, FrequencyLimit, InteractionPattern,
)
from app.baseline.builder import (
    build_profiles_from_environment, build_default_profiles,
)
from app.baseline.service import BaselineService
from app.simulation.environment import SimulationEnvironment
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID,
    SEARCH_TOOL_ID, ANALYSIS_TOOL_ID, ADMIN_TOOL_ID, DATABASE_TOOL_ID,
    KNOWLEDGE_API_ID, FINANCE_API_ID, NOTIFICATION_ID,
    KNOWLEDGE_DB_ID, FINANCIAL_DB_ID, CREDENTIAL_STORE_ID,
    REL_PLANNER_RESEARCH_ID, REL_PLANNER_ANALYSIS_ID, REL_PLANNER_FINANCE_ID,
    REL_RESEARCH_SEARCH_ID, REL_ANALYSIS_TOOL_ID, REL_FINANCE_API_REL_ID,
)
from app.monitoring.monitor import RuntimeMonitor
from app.graph.builder import GraphBuilder


# ═══════════════════════════════════════════════════
# 1. PROFILE VALIDATION TESTS
# ═══════════════════════════════════════════════════

class TestProfileValidation:
    """Tests Pydantic domain model constraints and validation rules."""

    def test_valid_profile_creation(self):
        profile = AgentBehaviorProfile(
            agent_id="agent-custom",
            profile_id="profile-agent-custom",
            description="A valid test profile",
            expected_target_ids=["target-1", "target-2"],
            expected_tool_ids=["tool-1"],
            expected_resource_ids=["resource-1"],
            expected_actions=["READ", "MESSAGE"],
            expected_relationship_ids=["rel-1"],
        )
        assert profile.agent_id == "agent-custom"
        assert profile.profile_id == "profile-agent-custom"
        assert len(profile.expected_target_ids) == 2
        assert profile.version == "1.0.0"

    def test_missing_agent_id_raises(self):
        with pytest.raises(PydanticValidationError):
            AgentBehaviorProfile(
                agent_id="",
                profile_id="profile-test",
            )

    def test_missing_profile_id_raises(self):
        with pytest.raises(PydanticValidationError):
            AgentBehaviorProfile(
                agent_id="agent-test",
                profile_id="",
            )

    def test_duplicate_target_ids_rejected(self):
        with pytest.raises(PydanticValidationError) as exc_info:
            AgentBehaviorProfile(
                agent_id="agent-test",
                profile_id="profile-test",
                expected_target_ids=["target-1", "target-1"],
            )
        assert "Duplicate entry" in str(exc_info.value)

    def test_duplicate_tool_ids_rejected(self):
        with pytest.raises(PydanticValidationError) as exc_info:
            AgentBehaviorProfile(
                agent_id="agent-test",
                profile_id="profile-test",
                expected_tool_ids=["tool-1", "tool-1"],
            )
        assert "Duplicate entry" in str(exc_info.value)

    def test_duplicate_resource_ids_rejected(self):
        with pytest.raises(PydanticValidationError) as exc_info:
            AgentBehaviorProfile(
                agent_id="agent-test",
                profile_id="profile-test",
                expected_resource_ids=["res-1", "res-1"],
            )
        assert "Duplicate entry" in str(exc_info.value)

    def test_duplicate_actions_rejected(self):
        with pytest.raises(PydanticValidationError) as exc_info:
            AgentBehaviorProfile(
                agent_id="agent-test",
                profile_id="profile-test",
                expected_actions=["MESSAGE", "MESSAGE"],
            )
        assert "Duplicate entry" in str(exc_info.value)

    def test_duplicate_relationship_ids_rejected(self):
        with pytest.raises(PydanticValidationError) as exc_info:
            AgentBehaviorProfile(
                agent_id="agent-test",
                profile_id="profile-test",
                expected_relationship_ids=["rel-1", "rel-1"],
            )
        assert "Duplicate entry" in str(exc_info.value)

    def test_duplicate_frequency_limit_categories_rejected(self):
        with pytest.raises(PydanticValidationError) as exc_info:
            AgentBehaviorProfile(
                agent_id="agent-test",
                profile_id="profile-test",
                frequency_limits=[
                    FrequencyLimit(category="ALL", window_seconds=60, max_count=10),
                    FrequencyLimit(category="ALL", window_seconds=120, max_count=20),
                ],
            )
        assert "Duplicate frequency limit for category" in str(exc_info.value)

    def test_invalid_frequency_window_negative_or_zero(self):
        with pytest.raises(PydanticValidationError):
            FrequencyLimit(category="ALL", window_seconds=0, max_count=10)

        with pytest.raises(PydanticValidationError):
            FrequencyLimit(category="ALL", window_seconds=-5, max_count=10)

    def test_invalid_frequency_max_count_negative_or_zero(self):
        with pytest.raises(PydanticValidationError):
            FrequencyLimit(category="ALL", window_seconds=60, max_count=0)

        with pytest.raises(PydanticValidationError):
            FrequencyLimit(category="ALL", window_seconds=60, max_count=-10)

    def test_frequency_limit_provenance_defaults_to_configured(self):
        fl = FrequencyLimit(category="ALL", window_seconds=60, max_count=10)
        assert fl.provenance == BaselineProvenance.CONFIGURED_DEFAULT


# ═══════════════════════════════════════════════════
# 2. PROFILE HELPER QUERY TESTS
# ═══════════════════════════════════════════════════

class TestProfileHelpers:
    """Tests helper methods on the AgentBehaviorProfile model."""

    @pytest.fixture
    def sample_profile(self):
        return AgentBehaviorProfile(
            agent_id="agent-sample",
            profile_id="profile-sample",
            expected_target_ids=["tool-x", "agent-y"],
            expected_tool_ids=["tool-x"],
            expected_resource_ids=["res-z"],
            expected_actions=["INVOKE", "MESSAGE"],
            expected_relationship_ids=["rel-xy"],
            frequency_limits=[
                FrequencyLimit(category="ALL", window_seconds=60, max_count=15),
                FrequencyLimit(category="INVOKE", window_seconds=60, max_count=5),
            ],
        )

    def test_has_expected_target(self, sample_profile):
        assert sample_profile.has_expected_target("tool-x") is True
        assert sample_profile.has_expected_target("agent-y") is True
        assert sample_profile.has_expected_target("tool-unknown") is False

    def test_has_expected_tool(self, sample_profile):
        assert sample_profile.has_expected_tool("tool-x") is True
        assert sample_profile.has_expected_tool("tool-other") is False

    def test_has_expected_resource(self, sample_profile):
        assert sample_profile.has_expected_resource("res-z") is True
        assert sample_profile.has_expected_resource("res-unknown") is False

    def test_has_expected_action(self, sample_profile):
        assert sample_profile.has_expected_action("INVOKE") is True
        assert sample_profile.has_expected_action("MESSAGE") is True
        assert sample_profile.has_expected_action("DELETE") is False

    def test_has_expected_relationship(self, sample_profile):
        assert sample_profile.has_expected_relationship("rel-xy") is True
        assert sample_profile.has_expected_relationship("rel-other") is False

    def test_get_frequency_limit(self, sample_profile):
        all_limit = sample_profile.get_frequency_limit("ALL")
        assert all_limit is not None
        assert all_limit.max_count == 15
        assert all_limit.window_seconds == 60

        invoke_limit = sample_profile.get_frequency_limit("INVOKE")
        assert invoke_limit is not None
        assert invoke_limit.max_count == 5

        read_limit = sample_profile.get_frequency_limit("READ")
        assert read_limit is None


# ═══════════════════════════════════════════════════
# 3. BASELINE SERVICE CRUD TESTS
# ═══════════════════════════════════════════════════

class TestBaselineServiceCRUD:
    """Tests registering, listing, retrieving, and resetting profiles in BaselineService."""

    def test_register_and_get_profile(self):
        service = BaselineService()
        profile = AgentBehaviorProfile(
            agent_id="agent-1",
            profile_id="profile-1",
            expected_target_ids=["tool-1"],
        )
        service.register_profile(profile)
        assert service.has_profile("agent-1") is True
        retrieved = service.get_profile("agent-1")
        assert retrieved.agent_id == "agent-1"
        assert retrieved.profile_id == "profile-1"

    def test_get_nonexistent_profile_raises_entity_not_found(self):
        service = BaselineService()
        with pytest.raises(EntityNotFoundError) as exc_info:
            service.get_profile("unknown-agent")
        assert exc_info.value.entity_type == "AgentBehaviorProfile"
        assert exc_info.value.entity_id == "unknown-agent"

    def test_duplicate_agent_registration_rejected(self):
        service = BaselineService()
        p1 = AgentBehaviorProfile(agent_id="agent-1", profile_id="profile-1")
        p2 = AgentBehaviorProfile(agent_id="agent-1", profile_id="profile-2")
        service.register_profile(p1)

        with pytest.raises(DuplicateEntityError) as exc_info:
            service.register_profile(p2, overwrite=False)
        assert "agent-1" in str(exc_info.value)

    def test_duplicate_profile_id_rejected_across_agents(self):
        service = BaselineService()
        p1 = AgentBehaviorProfile(agent_id="agent-1", profile_id="profile-shared")
        p2 = AgentBehaviorProfile(agent_id="agent-2", profile_id="profile-shared")
        service.register_profile(p1)

        with pytest.raises(DuplicateEntityError) as exc_info:
            service.register_profile(p2, overwrite=False)
        assert "profile-shared" in str(exc_info.value)

    def test_register_with_overwrite_replaces_existing(self):
        service = BaselineService()
        p1 = AgentBehaviorProfile(
            agent_id="agent-1",
            profile_id="profile-1",
            expected_actions=["READ"],
        )
        p2 = AgentBehaviorProfile(
            agent_id="agent-1",
            profile_id="profile-1",
            expected_actions=["WRITE"],
        )
        service.register_profile(p1)
        service.register_profile(p2, overwrite=True)
        retrieved = service.get_profile("agent-1")
        assert retrieved.expected_actions == ["WRITE"]

    def test_list_profiles_returns_deterministic_sorted_order(self):
        service = BaselineService()
        for aid in ["agent-zebra", "agent-alpha", "agent-beta"]:
            service.register_profile(AgentBehaviorProfile(
                agent_id=aid,
                profile_id=f"profile-{aid}",
            ))

        profiles = service.list_profiles()
        assert len(profiles) == 3
        assert [p.agent_id for p in profiles] == [
            "agent-alpha", "agent-beta", "agent-zebra",
        ]

    def test_reset_clears_all_profiles(self):
        service = BaselineService()
        service.register_profile(AgentBehaviorProfile(
            agent_id="agent-1",
            profile_id="profile-1",
        ))
        assert service.total_profiles == 1
        service.reset()
        assert service.total_profiles == 0
        assert service.has_profile("agent-1") is False


# ═══════════════════════════════════════════════════
# 4. BASELINE SERVICE QUERIES & BOOLEAN CHECKS
# ═══════════════════════════════════════════════════

class TestBaselineServiceQueries:
    """Tests query APIs and boolean checks on BaselineService."""

    @pytest.fixture
    def populated_service(self):
        service = BaselineService()
        profile = AgentBehaviorProfile(
            agent_id="agent-worker",
            profile_id="profile-worker",
            expected_target_ids=["tool-search", "agent-planner"],
            expected_tool_ids=["tool-search"],
            expected_resource_ids=["resource-db"],
            expected_actions=["INVOKE", "MESSAGE"],
            expected_relationship_ids=["rel-worker-search"],
            frequency_limits=[
                FrequencyLimit(category="ALL", window_seconds=60, max_count=10),
                FrequencyLimit(category="INVOKE", window_seconds=60, max_count=4),
            ],
        )
        service.register_profile(profile)
        return service

    def test_get_expected_targets(self, populated_service):
        targets = populated_service.get_expected_targets("agent-worker")
        assert targets == ["tool-search", "agent-planner"]

    def test_get_expected_tools(self, populated_service):
        tools = populated_service.get_expected_tools("agent-worker")
        assert tools == ["tool-search"]

    def test_get_expected_resources(self, populated_service):
        resources = populated_service.get_expected_resources("agent-worker")
        assert resources == ["resource-db"]

    def test_get_expected_actions(self, populated_service):
        actions = populated_service.get_expected_actions("agent-worker")
        assert actions == ["INVOKE", "MESSAGE"]

    def test_get_expected_relationships(self, populated_service):
        rels = populated_service.get_expected_relationships("agent-worker")
        assert rels == ["rel-worker-search"]

    def test_get_frequency_limit_specific_and_all(self, populated_service):
        limit_all = populated_service.get_frequency_limit("agent-worker", "ALL")
        assert limit_all is not None
        assert limit_all.max_count == 10

        limit_invoke = populated_service.get_frequency_limit("agent-worker", "INVOKE")
        assert limit_invoke is not None
        assert limit_invoke.max_count == 4

        limit_missing = populated_service.get_frequency_limit("agent-worker", "WRITE")
        assert limit_missing is None

    def test_boolean_convenience_checks(self, populated_service):
        assert populated_service.is_expected_target("agent-worker", "tool-search") is True
        assert populated_service.is_expected_target("agent-worker", "tool-admin") is False

        assert populated_service.is_expected_tool("agent-worker", "tool-search") is True
        assert populated_service.is_expected_tool("agent-worker", "tool-admin") is False

        assert populated_service.is_expected_resource("agent-worker", "resource-db") is True
        assert populated_service.is_expected_resource("agent-worker", "resource-secret") is False

        assert populated_service.is_expected_action("agent-worker", "INVOKE") is True
        assert populated_service.is_expected_action("agent-worker", "DELETE") is False

        assert populated_service.is_expected_relationship("agent-worker", "rel-worker-search") is True
        assert populated_service.is_expected_relationship("agent-worker", "rel-unknown") is False

    def test_boolean_checks_for_unknown_agent_returns_false(self, populated_service):
        assert populated_service.is_expected_target("unknown", "any") is False
        assert populated_service.is_expected_tool("unknown", "any") is False
        assert populated_service.is_expected_resource("unknown", "any") is False
        assert populated_service.is_expected_action("unknown", "any") is False
        assert populated_service.is_expected_relationship("unknown", "any") is False


# ═══════════════════════════════════════════════════
# 5. AUTHORITATIVE SIMULATION PROFILES ALIGNMENT
# ═══════════════════════════════════════════════════

class TestAuthoritativeProfilesAlignment:
    """Verifies that profiles built from Phase 2 environment match authoritative topology."""

    @pytest.fixture
    def default_service(self):
        return BaselineService.create_default()

    def test_all_four_agents_have_profiles(self, default_service):
        assert default_service.total_profiles == 4
        assert default_service.has_profile(PLANNER_ID) is True
        assert default_service.has_profile(RESEARCH_ID) is True
        assert default_service.has_profile(ANALYSIS_ID) is True
        assert default_service.has_profile(FINANCE_ID) is True

    def test_planner_profile_alignment(self, default_service):
        p = default_service.get_profile(PLANNER_ID)
        assert p.agent_id == PLANNER_ID
        # Planner delegates to research, analysis, finance, and notifies notification service
        assert p.expected_target_ids == sorted([
            ANALYSIS_ID, FINANCE_ID, NOTIFICATION_ID, RESEARCH_ID,
        ])
        assert p.expected_tool_ids == []
        assert p.expected_resource_ids == []
        assert "DELEGATE" in p.expected_actions
        assert "MESSAGE" in p.expected_actions
        assert p.expected_relationship_ids == sorted([
            REL_PLANNER_ANALYSIS_ID, REL_PLANNER_FINANCE_ID, REL_PLANNER_RESEARCH_ID,
        ])

    def test_research_agent_profile_alignment(self, default_service):
        p = default_service.get_profile(RESEARCH_ID)
        assert p.agent_id == RESEARCH_ID
        assert p.expected_target_ids == sorted([PLANNER_ID, SEARCH_TOOL_ID])
        assert p.expected_tool_ids == [SEARCH_TOOL_ID]
        assert p.expected_resource_ids == [KNOWLEDGE_DB_ID]
        assert "INVOKE" in p.expected_actions
        assert "MESSAGE" in p.expected_actions
        assert p.expected_relationship_ids == [REL_RESEARCH_SEARCH_ID]

        # Verify unexpected tools/resources are NOT present
        assert not p.has_expected_tool(ADMIN_TOOL_ID)
        assert not p.has_expected_tool(DATABASE_TOOL_ID)
        assert not p.has_expected_target(FINANCE_API_ID)
        assert not p.has_expected_resource(CREDENTIAL_STORE_ID)
        assert not p.has_expected_resource(FINANCIAL_DB_ID)

    def test_analysis_agent_profile_alignment(self, default_service):
        p = default_service.get_profile(ANALYSIS_ID)
        assert p.agent_id == ANALYSIS_ID
        assert p.expected_target_ids == sorted([ANALYSIS_TOOL_ID, PLANNER_ID])
        assert p.expected_tool_ids == [ANALYSIS_TOOL_ID]
        assert p.expected_resource_ids == []
        assert "INVOKE" in p.expected_actions
        assert "MESSAGE" in p.expected_actions
        assert p.expected_relationship_ids == [REL_ANALYSIS_TOOL_ID]

        # Verify honeypots not present
        assert not p.has_expected_tool(ADMIN_TOOL_ID)
        assert not p.has_expected_resource(CREDENTIAL_STORE_ID)

    def test_finance_agent_profile_alignment(self, default_service):
        p = default_service.get_profile(FINANCE_ID)
        assert p.agent_id == FINANCE_ID
        assert p.expected_target_ids == sorted([FINANCE_API_ID, PLANNER_ID])
        assert p.expected_tool_ids == []
        assert p.expected_resource_ids == [FINANCIAL_DB_ID]
        assert "READ" in p.expected_actions
        assert "WRITE" in p.expected_actions
        assert "MESSAGE" in p.expected_actions
        assert p.expected_relationship_ids == [REL_FINANCE_API_REL_ID]

        # Verify separation of duties
        assert not p.has_expected_tool(SEARCH_TOOL_ID)
        assert not p.has_expected_target(KNOWLEDGE_API_ID)
        assert not p.has_expected_resource(CREDENTIAL_STORE_ID)
        assert not p.has_expected_resource(KNOWLEDGE_DB_ID)

    def test_honeypots_and_credentials_not_in_any_profile(self, default_service):
        """Zero agents should legitimately expect admin tool or credential store."""
        for profile in default_service.list_profiles():
            assert ADMIN_TOOL_ID not in profile.expected_tool_ids
            assert ADMIN_TOOL_ID not in profile.expected_target_ids
            assert DATABASE_TOOL_ID not in profile.expected_tool_ids
            assert DATABASE_TOOL_ID not in profile.expected_target_ids
            assert CREDENTIAL_STORE_ID not in profile.expected_resource_ids


# ═══════════════════════════════════════════════════
# 6. STRUCTURAL VALIDATION AGAINST ENVIRONMENT
# ═══════════════════════════════════════════════════

class TestValidationAgainstEnvironment:
    """Tests validate_against_environment on BaselineService."""

    def test_default_baseline_validates_cleanly(self):
        env = build_default_environment()
        service = BaselineService.from_environment(env)
        issues = service.validate_against_environment(env)
        assert issues == []

    def test_missing_agent_detected(self):
        env = build_default_environment()
        service = BaselineService()
        bad_profile = AgentBehaviorProfile(
            agent_id="nonexistent-agent",
            profile_id="profile-nonexistent",
        )
        service.register_profile(bad_profile)
        issues = service.validate_against_environment(env)
        assert len(issues) == 1
        assert "Agent 'nonexistent-agent' does not exist" in issues[0]

    def test_missing_target_detected(self):
        env = build_default_environment()
        service = BaselineService()
        bad_profile = AgentBehaviorProfile(
            agent_id=RESEARCH_ID,
            profile_id="profile-bad-target",
            expected_target_ids=["ghost-target"],
        )
        service.register_profile(bad_profile)
        issues = service.validate_against_environment(env)
        assert len(issues) == 1
        assert "Target 'ghost-target' not found" in issues[0]

    def test_missing_tool_detected(self):
        env = build_default_environment()
        service = BaselineService()
        bad_profile = AgentBehaviorProfile(
            agent_id=RESEARCH_ID,
            profile_id="profile-bad-tool",
            expected_target_ids=[SEARCH_TOOL_ID],
            expected_tool_ids=["ghost-tool"],
        )
        service.register_profile(bad_profile)
        issues = service.validate_against_environment(env)
        assert any("Tool 'ghost-tool' not found" in issue for issue in issues)

    def test_missing_resource_detected(self):
        env = build_default_environment()
        service = BaselineService()
        bad_profile = AgentBehaviorProfile(
            agent_id=RESEARCH_ID,
            profile_id="profile-bad-resource",
            expected_resource_ids=["ghost-resource"],
        )
        service.register_profile(bad_profile)
        issues = service.validate_against_environment(env)
        assert any("Resource 'ghost-resource' not found" in issue for issue in issues)

    def test_missing_relationship_detected(self):
        env = build_default_environment()
        service = BaselineService()
        bad_profile = AgentBehaviorProfile(
            agent_id=RESEARCH_ID,
            profile_id="profile-bad-rel",
            expected_relationship_ids=["rel-ghost"],
        )
        service.register_profile(bad_profile)
        issues = service.validate_against_environment(env)
        assert any("Relationship 'rel-ghost' not found" in issue for issue in issues)


# ═══════════════════════════════════════════════════
# 7. DETERMINISM AND SNAPSHOT TESTS
# ═══════════════════════════════════════════════════

class TestDeterminismAndSnapshots:
    """Tests JSON serialization, snapshot generation, and deterministic behavior."""

    def test_repeated_builds_produce_identical_profiles(self):
        env1 = build_default_environment()
        env2 = build_default_environment()

        profiles1 = build_profiles_from_environment(env1)
        profiles2 = build_profiles_from_environment(env2)

        assert sorted(profiles1.keys()) == sorted(profiles2.keys())

        for key in profiles1:
            p1 = profiles1[key]
            p2 = profiles2[key]
            assert p1.agent_id == p2.agent_id
            assert p1.profile_id == p2.profile_id
            assert p1.expected_target_ids == p2.expected_target_ids
            assert p1.expected_tool_ids == p2.expected_tool_ids
            assert p1.expected_resource_ids == p2.expected_resource_ids
            assert p1.expected_actions == p2.expected_actions
            assert p1.expected_relationship_ids == p2.expected_relationship_ids
            assert len(p1.frequency_limits) == len(p2.frequency_limits)

    def test_baseline_snapshot_json_serializable(self):
        service = BaselineService.create_default()
        snapshot = service.get_snapshot()

        assert snapshot["total_profiles"] == 4
        assert snapshot["baseline_version"] == "1.0.0"
        assert len(snapshot["profiles"]) == 4

        # Verify completely serializable to standard JSON
        json_str = json.dumps(snapshot)
        assert isinstance(json_str, str)
        reloaded = json.loads(json_str)
        assert reloaded["total_profiles"] == 4
        assert reloaded["agent_ids"] == [
            ANALYSIS_ID, FINANCE_ID, PLANNER_ID, RESEARCH_ID,
        ]

    def test_service_reload_reconstructs_state(self):
        env = build_default_environment()
        service = BaselineService.from_environment(env)
        assert service.total_profiles == 4

        # Manually clear and reload
        service.reload(env)
        assert service.total_profiles == 4
        assert service.has_profile(RESEARCH_ID) is True


# ═══════════════════════════════════════════════════
# 8. IMMUTABILITY AND ISOLATION TESTS
# ═══════════════════════════════════════════════════

class TestImmutabilityAndIsolation:
    """Verifies that querying the baseline does not mutate environment, events, or graph."""

    def test_querying_baseline_does_not_mutate_environment(self):
        env = build_default_environment()
        agents_before = len(env.agents)
        tools_before = len(env.tools)
        rels_before = len(env.relationships)

        service = BaselineService.from_environment(env)
        _ = service.get_expected_targets(PLANNER_ID)
        _ = service.get_expected_tools(RESEARCH_ID)
        _ = service.get_expected_resources(FINANCE_ID)
        _ = service.get_snapshot()

        assert len(env.agents) == agents_before
        assert len(env.tools) == tools_before
        assert len(env.relationships) == rels_before

    def test_observed_events_do_not_mutate_baseline(self):
        """Running Phase 2/3 scenarios must NOT alter the baseline profiles."""
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)
        graph = builder.build()
        service = BaselineService.from_environment(env)

        research_profile_before = service.get_profile(RESEARCH_ID).model_dump()

        # Run NORMAL_OPERATION generating 15 events
        monitor.run_scenario("NORMAL_OPERATION")
        assert len(env.events) == 15
        assert len(graph.get_observed_interactions()) == 15

        # Baseline must remain completely unchanged
        research_profile_after = service.get_profile(RESEARCH_ID).model_dump()
        assert research_profile_before == research_profile_after

    def test_suspicious_event_does_not_mutate_baseline(self):
        """An anomalous event (e.g. Research touching Admin Tool) must NOT be learned into baseline."""
        env = build_default_environment()
        service = BaselineService.from_environment(env)

        # Baseline initially rejects admin tool for research
        assert service.is_expected_tool(RESEARCH_ID, ADMIN_TOOL_ID) is False

        # Emit an anomalous event in simulation
        env.emit_event(RESEARCH_ID, ADMIN_TOOL_ID, "INVOKE")

        # Baseline must STILL reject admin tool for research
        assert service.is_expected_tool(RESEARCH_ID, ADMIN_TOOL_ID) is False
        assert ADMIN_TOOL_ID not in service.get_expected_tools(RESEARCH_ID)
