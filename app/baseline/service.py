"""
CyberSentinel — Baseline Service

Manages, queries, and validates agent normal-behavior profiles.
Provides an explainable, deterministic baseline for downstream authorization,
detection, and risk modules.

Responsibilities:
- Maintain authoritative agent behavior profiles.
- Answer queries regarding expected targets, tools, resources, actions, relationships, and frequencies.
- Validate profile references against the SimulationEnvironment.
- Produce deterministic, JSON-serializable baseline snapshots.
- Ensure zero mutation of simulation state, events, or graph topology.

Non-responsibilities:
- Does NOT classify events as malicious.
- Does NOT make authorization allow/deny decisions.
- Does NOT compute risk scores or recommend containment.
"""

from typing import Any
from app.common.errors import EntityNotFoundError, DuplicateEntityError, ValidationError
from app.models.baseline import AgentBehaviorProfile, FrequencyLimit
from app.simulation.environment import SimulationEnvironment
from app.baseline.builder import build_profiles_from_environment, build_default_profiles


class BaselineService:
    """Registry and query service for agent normal-behavior baselines."""

    def __init__(self, profiles: dict[str, AgentBehaviorProfile] | None = None):
        self._profiles: dict[str, AgentBehaviorProfile] = {}
        if profiles:
            for profile in profiles.values():
                self.register_profile(profile)

    # ── Factories ──────────────────────────────────

    @classmethod
    def from_environment(cls, env: SimulationEnvironment) -> "BaselineService":
        """Instantiate service with profiles derived from the given SimulationEnvironment."""
        profiles = build_profiles_from_environment(env)
        return cls(profiles=profiles)

    @classmethod
    def create_default(cls) -> "BaselineService":
        """Instantiate service with profiles derived from the default environment setup."""
        profiles = build_default_profiles()
        return cls(profiles=profiles)

    # ── Profile Management ─────────────────────────

    def register_profile(
        self,
        profile: AgentBehaviorProfile,
        overwrite: bool = False,
    ) -> None:
        """Register an agent behavior profile.

        Args:
            profile: Validated AgentBehaviorProfile instance.
            overwrite: If True, replace an existing profile for the agent.

        Raises:
            DuplicateEntityError: If profile already exists and overwrite is False.
        """
        if not profile.agent_id:
            raise ValidationError("Profile agent_id must not be empty", field="agent_id")
        if not profile.profile_id:
            raise ValidationError("Profile profile_id must not be empty", field="profile_id")

        if profile.agent_id in self._profiles and not overwrite:
            raise DuplicateEntityError("AgentBehaviorProfile", profile.agent_id)

        # Also check profile_id collision across different agent_ids
        for existing in self._profiles.values():
            if existing.profile_id == profile.profile_id and existing.agent_id != profile.agent_id:
                if not overwrite:
                    raise DuplicateEntityError("AgentBehaviorProfile", profile.profile_id)

        self._profiles[profile.agent_id] = profile

    def get_profile(self, agent_id: str) -> AgentBehaviorProfile:
        """Retrieve the profile for a given agent.

        Raises:
            EntityNotFoundError: If no profile exists for agent_id.
        """
        if agent_id not in self._profiles:
            raise EntityNotFoundError("AgentBehaviorProfile", agent_id)
        return self._profiles[agent_id]

    def has_profile(self, agent_id: str) -> bool:
        """Check if a baseline profile exists for the given agent."""
        return agent_id in self._profiles

    def list_profiles(self) -> list[AgentBehaviorProfile]:
        """Return all registered profiles sorted deterministically by agent_id."""
        return [self._profiles[k] for k in sorted(self._profiles.keys())]

    @property
    def total_profiles(self) -> int:
        """Return total number of registered profiles."""
        return len(self._profiles)

    # ── Query Interfaces ───────────────────────────

    def get_expected_targets(self, agent_id: str) -> list[str]:
        """Retrieve list of expected target IDs for the agent."""
        return self.get_profile(agent_id).expected_target_ids

    def get_expected_tools(self, agent_id: str) -> list[str]:
        """Retrieve list of expected tool IDs for the agent."""
        return self.get_profile(agent_id).expected_tool_ids

    def get_expected_resources(self, agent_id: str) -> list[str]:
        """Retrieve list of expected resource IDs for the agent."""
        return self.get_profile(agent_id).expected_resource_ids

    def get_expected_actions(self, agent_id: str) -> list[str]:
        """Retrieve list of expected action types for the agent."""
        return self.get_profile(agent_id).expected_actions

    def get_expected_relationships(self, agent_id: str) -> list[str]:
        """Retrieve list of expected configured relationship IDs for the agent."""
        return self.get_profile(agent_id).expected_relationship_ids

    def get_frequency_limit(
        self,
        agent_id: str,
        category: str = "ALL",
    ) -> FrequencyLimit | None:
        """Retrieve configured frequency limit for an agent and category."""
        return self.get_profile(agent_id).get_frequency_limit(category)

    def get_frequency_limits(self, agent_id: str) -> list[FrequencyLimit]:
        """Retrieve all frequency limits for an agent."""
        return self.get_profile(agent_id).frequency_limits

    # ── Boolean Convenience Checks ─────────────────

    def is_expected_target(self, agent_id: str, target_id: str) -> bool:
        """Check whether target_id is expected for agent_id."""
        if not self.has_profile(agent_id):
            return False
        return self.get_profile(agent_id).has_expected_target(target_id)

    def is_expected_tool(self, agent_id: str, tool_id: str) -> bool:
        """Check whether tool_id is expected for agent_id."""
        if not self.has_profile(agent_id):
            return False
        return self.get_profile(agent_id).has_expected_tool(tool_id)

    def is_expected_resource(self, agent_id: str, resource_id: str) -> bool:
        """Check whether resource_id is expected for agent_id."""
        if not self.has_profile(agent_id):
            return False
        return self.get_profile(agent_id).has_expected_resource(resource_id)

    def is_expected_action(self, agent_id: str, action: str) -> bool:
        """Check whether action is expected for agent_id."""
        if not self.has_profile(agent_id):
            return False
        return self.get_profile(agent_id).has_expected_action(action)

    def is_expected_relationship(self, agent_id: str, relationship_id: str) -> bool:
        """Check whether relationship_id is expected for agent_id."""
        if not self.has_profile(agent_id):
            return False
        return self.get_profile(agent_id).has_expected_relationship(relationship_id)

    # ── Structural Validation ──────────────────────

    def validate_against_environment(
        self,
        env: SimulationEnvironment,
    ) -> list[str]:
        """Validate that all profile references exist in the provided environment.

        Checks:
        1. Profile agent_id exists in env.agents.
        2. Expected targets exist as registered entities.
        3. Expected tools exist as registered tools.
        4. Expected resources exist as registered resources.
        5. Expected relationships exist in env.relationships.

        Returns:
            List of validation issue messages. Empty list if fully valid.
        """
        issues: list[str] = []

        agent_ids = {a.id for a in env.agents}
        tool_ids = {t.id for t in env.tools}
        service_ids = {s.id for s in env.services}
        resource_ids = {r.id for r in env.resources}
        rel_ids = {r.id for r in env.relationships}
        all_entity_ids = agent_ids | tool_ids | service_ids | resource_ids

        for profile in self.list_profiles():
            # 1. Agent existence
            if profile.agent_id not in agent_ids:
                issues.append(
                    f"Profile '{profile.profile_id}': Agent '{profile.agent_id}' does not exist in environment."
                )

            # 2. Expected targets
            for target_id in profile.expected_target_ids:
                if target_id not in all_entity_ids:
                    issues.append(
                        f"Profile '{profile.profile_id}': Target '{target_id}' not found in environment."
                    )

            # 3. Expected tools
            for tool_id in profile.expected_tool_ids:
                if tool_id not in tool_ids:
                    issues.append(
                        f"Profile '{profile.profile_id}': Tool '{tool_id}' not found in environment."
                    )

            # 4. Expected resources
            for resource_id in profile.expected_resource_ids:
                if resource_id not in resource_ids:
                    issues.append(
                        f"Profile '{profile.profile_id}': Resource '{resource_id}' not found in environment."
                    )

            # 5. Expected relationships
            for rel_id in profile.expected_relationship_ids:
                if rel_id not in rel_ids:
                    issues.append(
                        f"Profile '{profile.profile_id}': Relationship '{rel_id}' not found in environment."
                    )

        return sorted(issues)

    # ── Snapshot & Reset ───────────────────────────

    def get_snapshot(self) -> dict[str, Any]:
        """Return a deterministic, JSON-serializable snapshot of all profiles."""
        return {
            "baseline_version": "1.0.0",
            "total_profiles": len(self._profiles),
            "agent_ids": sorted(list(self._profiles.keys())),
            "profiles": [p.model_dump(mode="json") for p in self.list_profiles()],
        }

    def reset(self) -> None:
        """Clear all registered profiles."""
        self._profiles.clear()

    def reload(self, env: SimulationEnvironment) -> None:
        """Reload profiles from the given SimulationEnvironment."""
        self.reset()
        profiles = build_profiles_from_environment(env)
        for profile in profiles.values():
            self.register_profile(profile)
