"""
CyberSentinel — Baseline Models

Defines the domain contracts for the Normal-Behavior Baseline Engine.
Captures expected agent interactions, tools, resources, actions, relationships,
interaction patterns, and configurable frequency baselines.
"""

from datetime import datetime, timezone
from pydantic import BaseModel, Field, field_validator
from app.common.enums import BaselineProvenance


class FrequencyLimit(BaseModel):
    """Deterministic frequency baseline for an agent's events or actions.

    Attributes:
        category: Action name (e.g. "INVOKE", "MESSAGE", "READ", "WRITE")
            or "ALL" for aggregate event count.
        window_seconds: Duration of the sliding counting window in seconds.
        max_count: Maximum permitted events within the window under normal operation.
        provenance: Calibration origin (configured default, empirical sample, or override).
        description: Explanatory note for why this limit was chosen.
    """

    category: str = Field(default="ALL", min_length=1)
    window_seconds: int = Field(default=60, gt=0)
    max_count: int = Field(default=10, gt=0)
    provenance: BaselineProvenance = Field(default=BaselineProvenance.CONFIGURED_DEFAULT)
    description: str | None = None

    model_config = {"from_attributes": True}


class InteractionPattern(BaseModel):
    """Describes an expected multi-hop workflow or interaction sequence for an agent.

    Attributes:
        pattern_id: Unique identifier for the pattern.
        name: Short name of the pattern.
        description: Human-readable explanation of the pattern.
        workflow: Workflow name (e.g., "research_pipeline", "finance_pipeline").
        trigger: Event or condition initiating the pattern.
        steps: High-level sequence of expected steps or operations.
    """

    pattern_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = Field(default="")
    workflow: str = Field(default="")
    trigger: str = Field(default="")
    steps: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class AgentBehaviorProfile(BaseModel):
    """Validated representation of an agent's normal behavior baseline.

    Answers: "What behavior is expected for this agent under normal operation?"
    Does NOT classify events as malicious or authorize access decisions.
    """

    agent_id: str = Field(min_length=1, description="Deterministic identifier of the agent")
    profile_id: str = Field(min_length=1, description="Unique identifier of this baseline profile")
    version: str = Field(default="1.0.0", description="Configuration schema version")
    description: str = Field(default="", description="Summary of expected agent role")

    # Expected interactions
    expected_target_ids: list[str] = Field(default_factory=list)
    expected_tool_ids: list[str] = Field(default_factory=list)
    expected_resource_ids: list[str] = Field(default_factory=list)
    expected_actions: list[str] = Field(default_factory=list)
    expected_relationship_ids: list[str] = Field(default_factory=list)
    expected_interaction_patterns: list[InteractionPattern] = Field(default_factory=list)

    # Frequency baseline configuration
    frequency_limits: list[FrequencyLimit] = Field(default_factory=list)

    # Provenance and metadata
    source: str = Field(default="SIMULATION_TOPOLOGY_V1")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    notes: str | None = None

    model_config = {"from_attributes": True}

    @field_validator(
        "expected_target_ids",
        "expected_tool_ids",
        "expected_resource_ids",
        "expected_actions",
        "expected_relationship_ids",
    )
    @classmethod
    def check_no_duplicate_references(cls, v: list[str], info) -> list[str]:
        seen = set()
        for item in v:
            if item in seen:
                raise ValueError(f"Duplicate entry '{item}' in {info.field_name}")
            seen.add(item)
        return v

    @field_validator("frequency_limits")
    @classmethod
    def check_unique_frequency_categories(cls, v: list[FrequencyLimit]) -> list[FrequencyLimit]:
        seen = set()
        for fl in v:
            if fl.category in seen:
                raise ValueError(f"Duplicate frequency limit for category '{fl.category}'")
            seen.add(fl.category)
        return v

    # ── Query Helpers ──────────────────────────────

    def has_expected_target(self, target_id: str) -> bool:
        """Check if target_id is among the expected targets."""
        return target_id in self.expected_target_ids

    def has_expected_tool(self, tool_id: str) -> bool:
        """Check if tool_id is among the expected tools."""
        return tool_id in self.expected_tool_ids

    def has_expected_resource(self, resource_id: str) -> bool:
        """Check if resource_id is among the expected resources."""
        return resource_id in self.expected_resource_ids

    def has_expected_action(self, action: str) -> bool:
        """Check if action is among the expected action types."""
        return action in self.expected_actions

    def has_expected_relationship(self, relationship_id: str) -> bool:
        """Check if relationship_id is among the expected configured relationships."""
        return relationship_id in self.expected_relationship_ids

    def get_frequency_limit(self, category: str = "ALL") -> FrequencyLimit | None:
        """Retrieve frequency limit configuration for an action or 'ALL'."""
        for limit in self.frequency_limits:
            if limit.category == category:
                return limit
        return None
