"""
CyberSentinel — Baseline Profile Builder

Extracts and builds authoritative agent behavior profiles from the
SimulationEnvironment and its configured relationships and topology.

Key Principles:
- Single source of truth: derives profiles from Phase 2 environment configuration.
- Deterministic: always produces equivalent profiles in predictable order.
- Explainable: clear distinction between configured defaults and empirical samples.
- No security decisions: defines normal expectations only.
"""

from app.common.enums import (
    NodeType, RelationshipType, BaselineProvenance,
)
from app.models.baseline import (
    AgentBehaviorProfile, FrequencyLimit, InteractionPattern,
)
from app.simulation.environment import SimulationEnvironment
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID,
    SEARCH_TOOL_ID, ANALYSIS_TOOL_ID,
    FINANCE_API_ID, NOTIFICATION_ID,
    KNOWLEDGE_DB_ID, FINANCIAL_DB_ID,
    REL_PLANNER_RESEARCH_ID, REL_PLANNER_ANALYSIS_ID, REL_PLANNER_FINANCE_ID,
    REL_RESEARCH_SEARCH_ID, REL_ANALYSIS_TOOL_ID, REL_FINANCE_API_REL_ID,
)


def _find_downstream_resources(env: SimulationEnvironment, start_node_id: str) -> set[str]:
    """Traverse configured relationships from start_node_id to find reachable resources.
    
    Only follows access, invocation, and tool/service pipeline chains.
    Does NOT traverse delegation edges across agents.
    """
    reachable_resources = set()
    visited = set()
    queue = [start_node_id]

    while queue:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)

        for rel in env.relationships:
            if rel.source_id == current and rel.enabled:
                if rel.relationship_type == RelationshipType.DELEGATES_TO:
                    continue
                target_type = env.get_node_type(rel.target_id)
                if target_type == NodeType.RESOURCE:
                    reachable_resources.add(rel.target_id)
                elif rel.target_id not in visited:
                    queue.append(rel.target_id)

    return reachable_resources


def build_profiles_from_environment(
    env: SimulationEnvironment,
) -> dict[str, AgentBehaviorProfile]:
    """Construct behavior profiles for all agents registered in the environment.

    Derives expected targets, tools, resources, actions, and relationships
    directly from the environment's configured topology.

    Args:
        env: The SimulationEnvironment containing registered entities and relationships.

    Returns:
        Dictionary mapping agent_id -> AgentBehaviorProfile.
    """
    profiles: dict[str, AgentBehaviorProfile] = {}

    for agent in env.agents:
        agent_id = agent.id

        # 1. Direct configured outgoing relationships
        outgoing_rels = [
            r for r in env.relationships
            if r.source_id == agent_id and r.enabled
        ]
        expected_relationship_ids = sorted([r.id for r in outgoing_rels])

        # 2. Direct targets from outgoing relationships
        outgoing_targets = {r.target_id for r in outgoing_rels}
        direct_targets = set(outgoing_targets)

        # 3. If an orchestrator delegates to this agent, communication back to the orchestrator is expected
        for rel in env.relationships:
            if rel.target_id == agent_id and rel.relationship_type == RelationshipType.DELEGATES_TO and rel.enabled:
                direct_targets.add(rel.source_id)

        # Cache entity IDs for quick checks
        tool_ids = {t.id for t in env.tools}
        service_ids = {s.id for s in env.services}
        resource_ids = {r.id for r in env.resources}

        # 4. Agent-specific normal operation adjustments (strictly documented)
        # Planner legitimately notifies the Notification Service in Workflow 4 of NORMAL_OPERATION
        if agent_id == PLANNER_ID and NOTIFICATION_ID in service_ids:
            direct_targets.add(NOTIFICATION_ID)

        expected_target_ids = sorted(list(direct_targets))

        # 5. Expected tools (direct outgoing targets that are tools)
        expected_tool_ids = sorted([
            t for t in outgoing_targets
            if t in tool_ids
        ])

        # 6. Expected resources (reachable downstream via outgoing access/invocation chains)
        reachable_resources = set()
        for target_id in outgoing_targets:
            if env.get_node_type(target_id) == NodeType.AGENT:
                continue
            if target_id in resource_ids:
                reachable_resources.add(target_id)
            else:
                reachable_resources.update(_find_downstream_resources(env, target_id))
        expected_resource_ids = sorted(list(reachable_resources))

        # 7. Expected actions (derived from relationship permissions and agent capabilities)
        actions = set()
        for r in outgoing_rels:
            for perm in r.permissions:
                actions.add(perm)
        # Also include standard actions based on role and delegation
        if agent_id == PLANNER_ID:
            actions.update(["MESSAGE", "DELEGATE"])
        elif agent_id in (RESEARCH_ID, ANALYSIS_ID):
            actions.update(["MESSAGE", "INVOKE", "EXECUTE"])
        elif agent_id == FINANCE_ID:
            actions.update(["MESSAGE", "READ", "WRITE", "ACCESS"])

        expected_actions = sorted(list(actions))

        # 8. Expected interaction patterns
        patterns = _build_default_patterns(agent_id)

        # 9. Configurable frequency limits (simulation defaults with explicit provenance)
        frequency_limits = _build_default_frequency_limits(agent_id)

        profile = AgentBehaviorProfile(
            agent_id=agent_id,
            profile_id=f"profile-{agent_id}",
            version="1.0.0",
            description=f"Normal behavior baseline profile for {agent.name}",
            expected_target_ids=expected_target_ids,
            expected_tool_ids=expected_tool_ids,
            expected_resource_ids=expected_resource_ids,
            expected_actions=expected_actions,
            expected_relationship_ids=expected_relationship_ids,
            expected_interaction_patterns=patterns,
            frequency_limits=frequency_limits,
            source="SIMULATION_TOPOLOGY_V1",
            notes=(
                f"Derived from Phase 2 simulation topology for {agent.name}. "
                "Frequency limits are configured simulation defaults."
            ),
        )

        profiles[agent_id] = profile

    return profiles


def _build_default_patterns(agent_id: str) -> list[InteractionPattern]:
    """Define standard interaction patterns matching NORMAL_OPERATION workflows."""
    if agent_id == PLANNER_ID:
        return [
            InteractionPattern(
                pattern_id="pattern-planner-orchestration",
                name="Planner Orchestration Pipeline",
                description="Delegates tasks to specialized agents (research, analysis, finance) and notifies completion",
                workflow="orchestration",
                trigger="TASK_INITIALIZATION",
                steps=[
                    "DELEGATE_TO_RESEARCH",
                    "DELEGATE_TO_ANALYSIS",
                    "DELEGATE_TO_FINANCE",
                    "RECEIVE_EXECUTION_REPORTS",
                    "SEND_NOTIFICATION",
                ],
            )
        ]
    elif agent_id == RESEARCH_ID:
        return [
            InteractionPattern(
                pattern_id="pattern-research-pipeline",
                name="Research Execution Pipeline",
                description="Receives delegation from Planner, invokes Search Tool to query Knowledge API/DB, reports results to Planner",
                workflow="research_pipeline",
                trigger="DELEGATION_RECEIVED",
                steps=[
                    "RECEIVE_DELEGATION",
                    "INVOKE_SEARCH_TOOL",
                    "READ_KNOWLEDGE_BASE",
                    "REPORT_TO_PLANNER",
                ],
            )
        ]
    elif agent_id == ANALYSIS_ID:
        return [
            InteractionPattern(
                pattern_id="pattern-analysis-pipeline",
                name="Analysis Execution Pipeline",
                description="Receives delegation from Planner, executes statistical analytics via Analysis Tool, reports results to Planner",
                workflow="analysis_pipeline",
                trigger="DELEGATION_RECEIVED",
                steps=[
                    "RECEIVE_DELEGATION",
                    "INVOKE_ANALYSIS_TOOL",
                    "REPORT_TO_PLANNER",
                ],
            )
        ]
    elif agent_id == FINANCE_ID:
        return [
            InteractionPattern(
                pattern_id="pattern-finance-pipeline",
                name="Finance Execution Pipeline",
                description="Receives delegation from Planner, accesses Financial DB via Finance API (READ/WRITE), reports results to Planner",
                workflow="finance_pipeline",
                trigger="DELEGATION_RECEIVED",
                steps=[
                    "RECEIVE_DELEGATION",
                    "READ_FINANCIAL_REPORTS",
                    "WRITE_FINANCIAL_SUMMARY",
                    "REPORT_TO_PLANNER",
                ],
            )
        ]
    return []


def _build_default_frequency_limits(agent_id: str) -> list[FrequencyLimit]:
    """Define transparent, deterministic frequency baseline limits.

    Assumptions:
    - Counting window: 60 seconds (1 minute).
    - Under NORMAL_OPERATION, each workflow executes 1–4 actions per agent within 15 seconds.
    - Limits are configured simulation defaults (CONFIGURED_DEFAULT) offering reasonable
      headroom (2x-5x) for normal fluctuations while bounding runaway behavior.
    - They are NOT claimed to be statistically learned from real production traffic.
    """
    limits = [
        FrequencyLimit(
            category="ALL",
            window_seconds=60,
            max_count=20,
            provenance=BaselineProvenance.CONFIGURED_DEFAULT,
            description="Aggregate event limit per 60s sliding window under normal operation",
        ),
        FrequencyLimit(
            category="MESSAGE",
            window_seconds=60,
            max_count=15 if agent_id == PLANNER_ID else 10,
            provenance=BaselineProvenance.CONFIGURED_DEFAULT,
            description="Message exchange limit per 60s sliding window",
        ),
    ]

    if agent_id in (RESEARCH_ID, ANALYSIS_ID):
        limits.append(
            FrequencyLimit(
                category="INVOKE",
                window_seconds=60,
                max_count=10,
                provenance=BaselineProvenance.CONFIGURED_DEFAULT,
                description="Tool invocation limit per 60s sliding window",
            )
        )

    if agent_id in (RESEARCH_ID, FINANCE_ID):
        limits.append(
            FrequencyLimit(
                category="READ",
                window_seconds=60,
                max_count=10,
                provenance=BaselineProvenance.CONFIGURED_DEFAULT,
                description="Read access limit per 60s sliding window",
            )
        )

    if agent_id == FINANCE_ID:
        limits.append(
            FrequencyLimit(
                category="WRITE",
                window_seconds=60,
                max_count=10,
                provenance=BaselineProvenance.CONFIGURED_DEFAULT,
                description="Write access limit per 60s sliding window",
            )
        )

    if agent_id == PLANNER_ID:
        limits.append(
            FrequencyLimit(
                category="DELEGATE",
                window_seconds=60,
                max_count=10,
                provenance=BaselineProvenance.CONFIGURED_DEFAULT,
                description="Workflow delegation limit per 60s sliding window",
            )
        )

    return limits


def build_default_profiles() -> dict[str, AgentBehaviorProfile]:
    """Convenience helper to build authoritative profiles from the default simulation environment."""
    env = build_default_environment()
    return build_profiles_from_environment(env)
