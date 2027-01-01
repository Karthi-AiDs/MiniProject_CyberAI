"""
CyberSentinel — Phase 2 Simulation Environment Tests

Tests cover:
- Environment initialization
- All expected entities exist (agents, tools, services, resources)
- Expected legitimate relationships exist
- NORMAL_OPERATION scenario generates events
- Event source/target IDs are valid registered entities
- Event NodeTypes are correct
- Scenario is deterministic (repeated runs produce same results)
- Reset produces the same initial state
- Environment does not create unauthorized relationships
- Entity registration and retrieval
- Duplicate detection
- Event generation with simulation clock
"""

import pytest
from datetime import datetime, timezone

from app.common.enums import (
    AgentType,
    AgentStatus,
    NodeType,
    RelationshipType,
    EventStatus,
)
from app.common.errors import EntityNotFoundError, DuplicateEntityError
from app.models.agent import Agent
from app.models.tool import Tool
from app.models.service import Service
from app.models.resource import Resource
from app.models.relationship import Relationship
from app.models.event import RuntimeEvent
from app.simulation.environment import SimulationEnvironment
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID,
    RESEARCH_ID,
    ANALYSIS_ID,
    FINANCE_ID,
    SEARCH_TOOL_ID,
    ANALYSIS_TOOL_ID,
    ADMIN_TOOL_ID,
    DATABASE_TOOL_ID,
    KNOWLEDGE_API_ID,
    FINANCE_API_ID,
    NOTIFICATION_ID,
    KNOWLEDGE_DB_ID,
    FINANCIAL_DB_ID,
    CREDENTIAL_STORE_ID,
    REL_PLANNER_RESEARCH_ID,
    REL_RESEARCH_SEARCH_ID,
    REL_SEARCH_KNOWLEDGE_API_ID,
    REL_KNOWLEDGE_API_DB_ID,
    REL_ANALYSIS_TOOL_ID,
    REL_FINANCE_API_REL_ID,
    REL_FINANCE_API_DB_ID,
)
from app.simulation.scenarios import run_normal_operation, run_scenario


# ═══════════════════════════════════════════════════
# ENVIRONMENT INITIALIZATION TESTS
# ═══════════════════════════════════════════════════

class TestEnvironmentInit:
    """Test that the default environment initializes correctly."""

    def test_environment_initializes(self):
        """build_default_environment should return a valid SimulationEnvironment."""
        env = build_default_environment()
        assert env is not None
        assert isinstance(env, SimulationEnvironment)

    def test_environment_has_no_events_initially(self):
        """No events should exist before a scenario runs."""
        env = build_default_environment()
        assert len(env.events) == 0


# ═══════════════════════════════════════════════════
# AGENT EXISTENCE TESTS
# ═══════════════════════════════════════════════════

class TestAgentsExist:
    """Verify all expected agents are registered."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    def test_four_agents_exist(self, env):
        assert len(env.agents) == 4

    def test_planner_exists(self, env):
        agent = env.get_agent(PLANNER_ID)
        assert agent.name == "Planner Agent"
        assert agent.type == AgentType.ORCHESTRATOR
        assert agent.status == AgentStatus.ACTIVE

    def test_research_exists(self, env):
        agent = env.get_agent(RESEARCH_ID)
        assert agent.name == "Research Agent"
        assert agent.type == AgentType.RESEARCH_AGENT

    def test_analysis_exists(self, env):
        agent = env.get_agent(ANALYSIS_ID)
        assert agent.name == "Analysis Agent"
        assert agent.type == AgentType.ANALYSIS_AGENT

    def test_finance_exists(self, env):
        agent = env.get_agent(FINANCE_ID)
        assert agent.name == "Finance Agent"
        assert agent.type == AgentType.FINANCE_AGENT

    def test_all_agents_active(self, env):
        for agent in env.agents:
            assert agent.status == AgentStatus.ACTIVE

    def test_agent_ids_are_deterministic(self, env):
        expected = {PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID}
        actual = {a.id for a in env.agents}
        assert expected == actual


# ═══════════════════════════════════════════════════
# TOOL EXISTENCE TESTS
# ═══════════════════════════════════════════════════

class TestToolsExist:
    """Verify all expected tools are registered."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    def test_four_tools_exist(self, env):
        assert len(env.tools) == 4

    def test_search_tool_exists(self, env):
        tool = env.get_tool(SEARCH_TOOL_ID)
        assert tool.name == "Search Tool"
        assert tool.sensitivity == 20

    def test_analysis_tool_exists(self, env):
        tool = env.get_tool(ANALYSIS_TOOL_ID)
        assert tool.name == "Analysis Tool"

    def test_admin_tool_exists(self, env):
        tool = env.get_tool(ADMIN_TOOL_ID)
        assert tool.name == "Admin Tool"
        assert tool.sensitivity == 90  # highly sensitive

    def test_database_tool_exists(self, env):
        tool = env.get_tool(DATABASE_TOOL_ID)
        assert tool.name == "Database Tool"

    def test_tool_ids_are_deterministic(self, env):
        expected = {SEARCH_TOOL_ID, ANALYSIS_TOOL_ID, ADMIN_TOOL_ID, DATABASE_TOOL_ID}
        actual = {t.id for t in env.tools}
        assert expected == actual


# ═══════════════════════════════════════════════════
# SERVICE EXISTENCE TESTS
# ═══════════════════════════════════════════════════

class TestServicesExist:
    """Verify all expected services are registered."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    def test_three_services_exist(self, env):
        assert len(env.services) == 3

    def test_knowledge_api_exists(self, env):
        svc = env.get_service(KNOWLEDGE_API_ID)
        assert svc.name == "Knowledge API"

    def test_finance_api_exists(self, env):
        svc = env.get_service(FINANCE_API_ID)
        assert svc.name == "Finance API"
        assert svc.sensitivity == 80

    def test_notification_service_exists(self, env):
        svc = env.get_service(NOTIFICATION_ID)
        assert svc.name == "Notification Service"


# ═══════════════════════════════════════════════════
# RESOURCE EXISTENCE TESTS
# ═══════════════════════════════════════════════════

class TestResourcesExist:
    """Verify all expected resources are registered."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    def test_three_resources_exist(self, env):
        assert len(env.resources) == 3

    def test_knowledge_db_exists(self, env):
        res = env.get_resource(KNOWLEDGE_DB_ID)
        assert res.name == "Knowledge DB"
        assert res.sensitivity == 40
        assert res.is_sensitive is False

    def test_financial_db_exists(self, env):
        res = env.get_resource(FINANCIAL_DB_ID)
        assert res.name == "Financial DB"
        assert res.sensitivity == 95
        assert res.is_sensitive is True

    def test_credential_store_exists(self, env):
        res = env.get_resource(CREDENTIAL_STORE_ID)
        assert res.name == "Credential Store"
        assert res.sensitivity == 100
        assert res.is_sensitive is True


# ═══════════════════════════════════════════════════
# RELATIONSHIP TESTS
# ═══════════════════════════════════════════════════

class TestRelationships:
    """Verify legitimate relationships are established."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    def test_nine_relationships_exist(self, env):
        """The normal topology has exactly 9 relationships."""
        assert len(env.relationships) == 9

    def test_planner_delegates_to_research(self, env):
        rels = [r for r in env.relationships if r.id == REL_PLANNER_RESEARCH_ID]
        assert len(rels) == 1
        rel = rels[0]
        assert rel.source_id == PLANNER_ID
        assert rel.target_id == RESEARCH_ID
        assert rel.relationship_type == RelationshipType.DELEGATES_TO
        assert "DELEGATE" in rel.permissions

    def test_research_invokes_search(self, env):
        rels = [r for r in env.relationships if r.id == REL_RESEARCH_SEARCH_ID]
        assert len(rels) == 1
        rel = rels[0]
        assert rel.source_id == RESEARCH_ID
        assert rel.target_id == SEARCH_TOOL_ID
        assert rel.relationship_type == RelationshipType.INVOKES

    def test_search_accesses_knowledge_api(self, env):
        rels = [r for r in env.relationships if r.id == REL_SEARCH_KNOWLEDGE_API_ID]
        assert len(rels) == 1
        rel = rels[0]
        assert rel.source_id == SEARCH_TOOL_ID
        assert rel.target_id == KNOWLEDGE_API_ID
        assert "READ" in rel.permissions

    def test_knowledge_api_accesses_db(self, env):
        rels = [r for r in env.relationships if r.id == REL_KNOWLEDGE_API_DB_ID]
        assert len(rels) == 1
        rel = rels[0]
        assert rel.source_id == KNOWLEDGE_API_ID
        assert rel.target_id == KNOWLEDGE_DB_ID

    def test_analysis_invokes_tool(self, env):
        rels = [r for r in env.relationships if r.id == REL_ANALYSIS_TOOL_ID]
        assert len(rels) == 1
        rel = rels[0]
        assert rel.source_id == ANALYSIS_ID
        assert rel.target_id == ANALYSIS_TOOL_ID
        assert rel.relationship_type == RelationshipType.INVOKES

    def test_finance_accesses_api(self, env):
        rels = [r for r in env.relationships if r.id == REL_FINANCE_API_REL_ID]
        assert len(rels) == 1
        rel = rels[0]
        assert rel.source_id == FINANCE_ID
        assert rel.target_id == FINANCE_API_ID
        assert "READ" in rel.permissions
        assert "WRITE" in rel.permissions

    def test_finance_api_accesses_db(self, env):
        rels = [r for r in env.relationships if r.id == REL_FINANCE_API_DB_ID]
        assert len(rels) == 1
        rel = rels[0]
        assert rel.source_id == FINANCE_API_ID
        assert rel.target_id == FINANCIAL_DB_ID

    def test_all_relationships_enabled(self, env):
        for rel in env.relationships:
            assert rel.enabled is True

    def test_all_relationship_endpoints_exist(self, env):
        """Every relationship source and target must reference a registered entity."""
        for rel in env.relationships:
            assert env._entity_exists(rel.source_id), f"Source {rel.source_id} not found"
            assert env._entity_exists(rel.target_id), f"Target {rel.target_id} not found"


# ═══════════════════════════════════════════════════
# NO UNAUTHORIZED RELATIONSHIPS
# ═══════════════════════════════════════════════════

class TestNoUnauthorizedRelationships:
    """Verify that no suspicious relationships are created as normal topology."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    def _has_relationship(self, env, source_id, target_id):
        return any(
            r.source_id == source_id and r.target_id == target_id
            for r in env.relationships
        )

    def test_no_research_to_finance_api(self, env):
        """Research Agent should NOT have access to Finance API."""
        assert not self._has_relationship(env, RESEARCH_ID, FINANCE_API_ID)

    def test_no_research_to_admin_tool(self, env):
        """Research Agent should NOT have access to Admin Tool."""
        assert not self._has_relationship(env, RESEARCH_ID, ADMIN_TOOL_ID)

    def test_no_research_to_financial_db(self, env):
        assert not self._has_relationship(env, RESEARCH_ID, FINANCIAL_DB_ID)

    def test_no_agent_to_credential_store(self, env):
        """No agent should have direct access to the Credential Store."""
        for agent_id in [PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID]:
            assert not self._has_relationship(env, agent_id, CREDENTIAL_STORE_ID)

    def test_no_analysis_to_finance_api(self, env):
        assert not self._has_relationship(env, ANALYSIS_ID, FINANCE_API_ID)

    def test_no_self_relationships(self, env):
        """No entity should relate to itself."""
        for rel in env.relationships:
            assert rel.source_id != rel.target_id


# ═══════════════════════════════════════════════════
# NORMAL_OPERATION SCENARIO TESTS
# ═══════════════════════════════════════════════════

class TestNormalOperationScenario:
    """Test the NORMAL_OPERATION scenario execution."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    def test_scenario_generates_events(self, env):
        events = run_normal_operation(env)
        assert len(events) > 0

    def test_scenario_generates_fifteen_events(self, env):
        events = run_normal_operation(env)
        assert len(events) == 15

    def test_all_events_are_runtime_events(self, env):
        events = run_normal_operation(env)
        for event in events:
            assert isinstance(event, RuntimeEvent)

    def test_event_source_ids_are_registered(self, env):
        events = run_normal_operation(env)
        for event in events:
            assert env._entity_exists(event.source_id), \
                f"Source {event.source_id} not registered"

    def test_event_target_ids_are_registered(self, env):
        events = run_normal_operation(env)
        for event in events:
            assert env._entity_exists(event.target_id), \
                f"Target {event.target_id} not registered"

    def test_event_source_types_are_correct(self, env):
        """source_type must match the registered NodeType of source_id."""
        events = run_normal_operation(env)
        for event in events:
            expected_type = env.get_node_type(event.source_id)
            assert event.source_type == expected_type, \
                f"Event {event.event_id}: source_type {event.source_type} != {expected_type}"

    def test_event_target_types_are_correct(self, env):
        """target_type must match the registered NodeType of target_id."""
        events = run_normal_operation(env)
        for event in events:
            expected_type = env.get_node_type(event.target_id)
            assert event.target_type == expected_type, \
                f"Event {event.event_id}: target_type {event.target_type} != {expected_type}"

    def test_event_node_types_are_valid_enum_values(self, env):
        events = run_normal_operation(env)
        for event in events:
            assert event.source_type in NodeType
            assert event.target_type in NodeType

    def test_event_actions_are_valid(self, env):
        """Actions should be from the expected set."""
        valid_actions = {"MESSAGE", "DELEGATE", "INVOKE", "ACCESS", "READ", "WRITE", "EXECUTE"}
        events = run_normal_operation(env)
        for event in events:
            assert event.action in valid_actions, \
                f"Unexpected action: {event.action}"

    def test_events_have_pending_status(self, env):
        """Events are generated as PENDING (not yet processed by security engines)."""
        events = run_normal_operation(env)
        for event in events:
            assert event.status == EventStatus.PENDING

    def test_events_stored_in_environment(self, env):
        """Events should be accumulated in the environment's event list."""
        assert len(env.events) == 0
        run_normal_operation(env)
        assert len(env.events) == 15

    def test_events_have_unique_ids(self, env):
        events = run_normal_operation(env)
        ids = [e.event_id for e in events]
        assert len(ids) == len(set(ids)), "Duplicate event IDs found"

    def test_events_have_timestamps(self, env):
        events = run_normal_operation(env)
        for event in events:
            assert event.timestamp is not None
            assert event.timestamp.tzinfo == timezone.utc

    def test_event_timestamps_are_ordered(self, env):
        """Events should have monotonically increasing timestamps."""
        events = run_normal_operation(env)
        for i in range(1, len(events)):
            assert events[i].timestamp > events[i - 1].timestamp

    def test_research_pipeline_events(self, env):
        """Verify the research pipeline workflow produces expected events."""
        events = run_normal_operation(env)
        # Events 0-4 are the research pipeline
        assert events[0].source_id == PLANNER_ID
        assert events[0].target_id == RESEARCH_ID
        assert events[0].action == "MESSAGE"

        assert events[1].source_id == RESEARCH_ID
        assert events[1].target_id == SEARCH_TOOL_ID
        assert events[1].action == "INVOKE"

        assert events[2].source_id == SEARCH_TOOL_ID
        assert events[2].target_id == KNOWLEDGE_API_ID
        assert events[2].action == "READ"

        assert events[3].source_id == KNOWLEDGE_API_ID
        assert events[3].target_id == KNOWLEDGE_DB_ID
        assert events[3].action == "READ"

        assert events[4].source_id == RESEARCH_ID
        assert events[4].target_id == PLANNER_ID
        assert events[4].action == "MESSAGE"

    def test_finance_pipeline_events(self, env):
        """Verify the finance pipeline includes both READ and WRITE operations."""
        events = run_normal_operation(env)
        # Finance events are 8-13
        finance_events = events[8:14]
        actions = [e.action for e in finance_events]
        assert "READ" in actions
        assert "WRITE" in actions
        assert "MESSAGE" in actions

    def test_events_have_context_with_workflow(self, env):
        """Every event should carry workflow context."""
        events = run_normal_operation(env)
        for event in events:
            assert "workflow" in event.context
            assert "step" in event.context


# ═══════════════════════════════════════════════════
# DETERMINISM TESTS
# ═══════════════════════════════════════════════════

class TestDeterminism:
    """Verify that scenario execution is deterministic."""

    def test_scenario_deterministic_event_count(self):
        """Running the same scenario twice should produce the same event count."""
        env1 = build_default_environment()
        events1 = run_normal_operation(env1)

        env2 = build_default_environment()
        events2 = run_normal_operation(env2)

        assert len(events1) == len(events2)

    def test_scenario_deterministic_actions(self):
        """Running the same scenario twice should produce the same action sequence."""
        env1 = build_default_environment()
        events1 = run_normal_operation(env1)

        env2 = build_default_environment()
        events2 = run_normal_operation(env2)

        actions1 = [e.action for e in events1]
        actions2 = [e.action for e in events2]
        assert actions1 == actions2

    def test_scenario_deterministic_sources(self):
        """Source IDs should be identical across runs."""
        env1 = build_default_environment()
        events1 = run_normal_operation(env1)

        env2 = build_default_environment()
        events2 = run_normal_operation(env2)

        sources1 = [e.source_id for e in events1]
        sources2 = [e.source_id for e in events2]
        assert sources1 == sources2

    def test_scenario_deterministic_targets(self):
        """Target IDs should be identical across runs."""
        env1 = build_default_environment()
        events1 = run_normal_operation(env1)

        env2 = build_default_environment()
        events2 = run_normal_operation(env2)

        targets1 = [e.target_id for e in events1]
        targets2 = [e.target_id for e in events2]
        assert targets1 == targets2

    def test_scenario_deterministic_timestamps(self):
        """Timestamps should be identical across runs (simulation clock)."""
        env1 = build_default_environment()
        events1 = run_normal_operation(env1)

        env2 = build_default_environment()
        events2 = run_normal_operation(env2)

        ts1 = [e.timestamp for e in events1]
        ts2 = [e.timestamp for e in events2]
        assert ts1 == ts2

    def test_scenario_deterministic_parameters(self):
        """Parameters should be identical across runs."""
        env1 = build_default_environment()
        events1 = run_normal_operation(env1)

        env2 = build_default_environment()
        events2 = run_normal_operation(env2)

        params1 = [e.parameters for e in events1]
        params2 = [e.parameters for e in events2]
        assert params1 == params2


# ═══════════════════════════════════════════════════
# RESET TESTS
# ═══════════════════════════════════════════════════

class TestReset:
    """Verify that reset produces the same initial state."""

    def test_reset_clears_events(self):
        env = build_default_environment()
        run_normal_operation(env)
        assert len(env.events) > 0
        env.reset()
        assert len(env.events) == 0

    def test_reset_clears_entities(self):
        env = build_default_environment()
        env.reset()
        assert len(env.agents) == 0
        assert len(env.tools) == 0
        assert len(env.services) == 0
        assert len(env.resources) == 0
        assert len(env.relationships) == 0

    def test_rebuild_after_reset(self):
        """After reset, rebuilding should produce the same environment."""
        env1 = build_default_environment()
        agent_ids_1 = {a.id for a in env1.agents}
        tool_ids_1 = {t.id for t in env1.tools}
        rel_count_1 = len(env1.relationships)

        env1.reset()

        # Build again from scratch
        env2 = build_default_environment()
        agent_ids_2 = {a.id for a in env2.agents}
        tool_ids_2 = {t.id for t in env2.tools}
        rel_count_2 = len(env2.relationships)

        assert agent_ids_1 == agent_ids_2
        assert tool_ids_1 == tool_ids_2
        assert rel_count_1 == rel_count_2

    def test_reset_resets_clock(self):
        env = build_default_environment()
        run_normal_operation(env)
        env.reset()
        # After reset, the clock should be back to the starting time
        assert env._sim_clock == datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


# ═══════════════════════════════════════════════════
# ENVIRONMENT REGISTRY FUNCTIONALITY TESTS
# ═══════════════════════════════════════════════════

class TestEnvironmentRegistry:
    """Test individual environment registry operations."""

    def test_register_and_retrieve_agent(self):
        env = SimulationEnvironment()
        agent = Agent(id="test-agent", name="Test", type=AgentType.DATA_AGENT)
        env.register_agent(agent)
        retrieved = env.get_agent("test-agent")
        assert retrieved.id == "test-agent"
        assert retrieved.name == "Test"

    def test_register_duplicate_agent_rejected(self):
        env = SimulationEnvironment()
        agent = Agent(id="dup-agent", name="Dup", type=AgentType.DATA_AGENT)
        env.register_agent(agent)
        with pytest.raises(DuplicateEntityError):
            env.register_agent(agent)

    def test_get_nonexistent_agent_raises(self):
        env = SimulationEnvironment()
        with pytest.raises(EntityNotFoundError):
            env.get_agent("nonexistent")

    def test_register_and_retrieve_tool(self):
        env = SimulationEnvironment()
        tool = Tool(id="test-tool", name="Test Tool", tool_type="test")
        env.register_tool(tool)
        retrieved = env.get_tool("test-tool")
        assert retrieved.name == "Test Tool"

    def test_register_duplicate_tool_rejected(self):
        env = SimulationEnvironment()
        tool = Tool(id="dup-tool", name="Dup", tool_type="test")
        env.register_tool(tool)
        with pytest.raises(DuplicateEntityError):
            env.register_tool(tool)

    def test_register_and_retrieve_service(self):
        env = SimulationEnvironment()
        svc = Service(id="test-svc", name="Test API", service_type="rest")
        env.register_service(svc)
        assert env.get_service("test-svc").name == "Test API"

    def test_register_and_retrieve_resource(self):
        env = SimulationEnvironment()
        res = Resource(id="test-res", name="Test DB", resource_type="database")
        env.register_resource(res)
        assert env.get_resource("test-res").name == "Test DB"

    def test_get_entity_for_different_types(self):
        env = SimulationEnvironment()
        env.register_agent(Agent(id="a1", name="A", type=AgentType.DATA_AGENT))
        env.register_tool(Tool(id="t1", name="T", tool_type="x"))
        env.register_service(Service(id="s1", name="S", service_type="x"))
        env.register_resource(Resource(id="r1", name="R", resource_type="x"))

        assert env.get_entity("a1").name == "A"
        assert env.get_entity("t1").name == "T"
        assert env.get_entity("s1").name == "S"
        assert env.get_entity("r1").name == "R"

    def test_get_node_type(self):
        env = SimulationEnvironment()
        env.register_agent(Agent(id="a1", name="A", type=AgentType.DATA_AGENT))
        env.register_tool(Tool(id="t1", name="T", tool_type="x"))
        env.register_service(Service(id="s1", name="S", service_type="x"))
        env.register_resource(Resource(id="r1", name="R", resource_type="x"))

        assert env.get_node_type("a1") == NodeType.AGENT
        assert env.get_node_type("t1") == NodeType.TOOL
        assert env.get_node_type("s1") == NodeType.SERVICE
        assert env.get_node_type("r1") == NodeType.RESOURCE

    def test_create_relationship_validates_endpoints(self):
        env = SimulationEnvironment()
        env.register_agent(Agent(id="a1", name="A", type=AgentType.DATA_AGENT))
        # Target doesn't exist
        with pytest.raises(EntityNotFoundError):
            env.create_relationship(Relationship(
                source_id="a1", target_id="nonexistent",
                relationship_type=RelationshipType.ACCESSES,
            ))

    def test_create_relationship_validates_source(self):
        env = SimulationEnvironment()
        env.register_agent(Agent(id="a1", name="A", type=AgentType.DATA_AGENT))
        with pytest.raises(EntityNotFoundError):
            env.create_relationship(Relationship(
                source_id="nonexistent", target_id="a1",
                relationship_type=RelationshipType.ACCESSES,
            ))

    def test_emit_event_validates_entities(self):
        env = SimulationEnvironment()
        env.register_agent(Agent(id="a1", name="A", type=AgentType.DATA_AGENT))
        with pytest.raises(EntityNotFoundError):
            env.emit_event("a1", "nonexistent", "READ")


# ═══════════════════════════════════════════════════
# SIMULATION CLOCK TESTS
# ═══════════════════════════════════════════════════

class TestSimulationClock:
    """Test the deterministic simulation clock."""

    def test_clock_starts_at_epoch(self):
        env = SimulationEnvironment()
        assert env._sim_clock == datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    def test_clock_advances_per_event(self):
        env = build_default_environment()
        events = run_normal_operation(env)
        # First event at T+0s, second at T+1s, etc.
        for i, event in enumerate(events):
            expected = datetime(2026, 1, 1, 0, 0, i, tzinfo=timezone.utc)
            assert event.timestamp == expected, \
                f"Event {i}: expected {expected}, got {event.timestamp}"

    def test_clock_reset(self):
        env = build_default_environment()
        run_normal_operation(env)
        env.reset_clock()
        assert env._sim_clock == datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


# ═══════════════════════════════════════════════════
# SCENARIO REGISTRY TESTS
# ═══════════════════════════════════════════════════

class TestScenarioRegistry:
    """Test the scenario registry and run_scenario function."""

    def test_run_scenario_normal_operation(self):
        env = build_default_environment()
        events = run_scenario(env, "NORMAL_OPERATION")
        assert len(events) == 15

    def test_run_scenario_unknown_raises(self):
        env = build_default_environment()
        with pytest.raises(ValueError, match="Unknown scenario"):
            run_scenario(env, "NONEXISTENT_SCENARIO")

    def test_run_scenario_via_registry_same_as_direct(self):
        env1 = build_default_environment()
        events1 = run_scenario(env1, "NORMAL_OPERATION")

        env2 = build_default_environment()
        events2 = run_normal_operation(env2)

        assert len(events1) == len(events2)
        for e1, e2 in zip(events1, events2):
            assert e1.action == e2.action
            assert e1.source_id == e2.source_id
            assert e1.target_id == e2.target_id
            assert e1.timestamp == e2.timestamp
