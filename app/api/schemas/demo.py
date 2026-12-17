"""
CyberSentinel — Demo API Schemas (Phase D01)

Small, frontend-friendly Pydantic transport schemas for the local Streamlit
demonstration adapter. Preserves per-source attribution, advisory-only
containment invariants, bounded serialization, and explicit truncation notices.
"""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator


class DemoScenarioSummary(BaseModel):
    """Metadata summary for a single approved synthetic demonstration scenario."""

    scenario_id: str
    title: str
    description: str
    is_attack: bool
    synthetic_only: Literal[True] = True

    model_config = {"frozen": True}


class DemoScenarioListResponse(BaseModel):
    """Structured list of approved demonstration scenarios."""

    total: int
    synthetic_only: Literal[True] = True
    scenarios: list[DemoScenarioSummary] = Field(default_factory=list)


class DemoPropagationPathSummary(BaseModel):
    """Bounded summary of a potential attack propagation path."""

    path_id: str
    source_id: str
    target_id: str
    hops: int
    nodes: list[str] = Field(default_factory=list)
    risk_score: float | None = None
    is_potential_only: Literal[True] = True


class DemoBlastRadiusSummary(BaseModel):
    """Bounded summary of potential blast-radius exposure."""

    source_id: str
    score: float
    affected_count: int
    affected_services: list[str] = Field(default_factory=list)
    sensitive_targets: list[str] = Field(default_factory=list)
    sensitive_target_count: int = 0
    graph_coverage_pct: float = 0.0
    is_truncated: bool = False


class DemoContainmentRecommendationSummary(BaseModel):
    """Advisory-only containment recommendation item."""

    action_type: str
    target_id: str
    target_type: str
    target_name: str = ""
    scope_level: str = "NARROW"
    priority: int = 1
    reason: str = ""
    collateral_impact: str = ""
    requires_approval: Literal[True] = True
    is_executed: Literal[False] = False

    @field_validator("requires_approval", mode="before")
    @classmethod
    def _enforce_requires_approval(cls, value: Any) -> Literal[True]:
        if value is not True:
            raise ValueError("requires_approval must strictly be True.")
        return True

    @field_validator("is_executed", mode="before")
    @classmethod
    def _enforce_is_executed(cls, value: Any) -> Literal[False]:
        if value is not False:
            raise ValueError("is_executed must strictly be False.")
        return False


class DemoContainmentSummary(BaseModel):
    """Advisory-only selective containment plan summary."""

    plan_id: str
    source_id: str
    status: str
    primary_action: str | None = None
    summary: str = ""
    projected_risk_reduction: float = 0.0
    projected_exposure_reduction_pct: float = 0.0
    preserved_healthy_nodes: list[str] = Field(default_factory=list)
    recommendations: list[DemoContainmentRecommendationSummary] = Field(default_factory=list)
    requires_approval: Literal[True] = True
    is_executed: Literal[False] = False

    @field_validator("requires_approval", mode="before")
    @classmethod
    def _enforce_requires_approval(cls, value: Any) -> Literal[True]:
        if value is not True:
            raise ValueError("Containment requires_approval must strictly be True.")
        return True

    @field_validator("is_executed", mode="before")
    @classmethod
    def _enforce_is_executed(cls, value: Any) -> Literal[False]:
        if value is not False:
            raise ValueError("Containment is_executed must strictly be False.")
        return False


class DemoIncidentSummary(BaseModel):
    """Compact summary of a correlated or base security incident."""

    incident_id: str
    title: str = ""
    severity: str
    status: str
    source_id: str | None = None
    risk_score: float = 0.0
    signal_count: int = 0
    summary: str = ""


class DemoEvidenceItem(BaseModel):
    """Compact detection signal or policy-denial evidence record."""

    kind: Literal["SIGNAL", "DENIED_ACTION"]
    source_id: str | None = None
    target_id: str | None = None
    rule_id: str
    severity: str | None = None
    title: str = ""
    description: str = ""


class DemoSourceAnalysisSummary(BaseModel):
    """Per-source threat attribution summary (never merged across unrelated sources)."""

    source_id: str
    signal_ids: list[str] = Field(default_factory=list)
    denied_references: list[str] = Field(default_factory=list)
    triggered_rule_ids: list[str] = Field(default_factory=list)
    risk_level: str
    risk_score: float
    propagation_paths_count: int = 0
    blast_affected_count: int = 0
    containment_action: str | None = None
    requires_approval: Literal[True] = True
    is_executed: Literal[False] = False


class DemoGraphNode(BaseModel):
    """Typed node in the simulated topology graph for Streamlit visualization."""

    node_id: str
    name: str
    node_type: str
    status: str = "ACTIVE"
    sensitivity: int | None = None
    is_primary_source: bool = False


class DemoGraphEdge(BaseModel):
    """Typed directed edge distinguishing configured policy edges from potential attack paths."""

    edge_id: str
    source_id: str
    target_id: str
    edge_kind: Literal["CONFIGURED_RELATIONSHIP", "POTENTIAL_ATTACK_PATH_EDGE"]
    relationship_type: str | None = None
    label: str
    enabled: bool = True
    is_potential_only: bool = False


class DemoGraphSummary(BaseModel):
    """Bounded, typed topology and reachability graph for Streamlit rendering."""

    nodes_count: int
    edges_count: int
    configured_edges_count: int
    potential_path_edges_count: int
    nodes: list[DemoGraphNode] = Field(default_factory=list)
    edges: list[DemoGraphEdge] = Field(default_factory=list)
    edge_semantics_note: str = (
        "Configured relationships represent static policy topology. "
        "Potential attack path edges represent analytical reachability bounds only "
        "and do not prove agent compromise or exploitation."
    )
    truncated: bool = False


class DemoScenarioRunResponse(BaseModel):
    """Frontend-friendly response for a single synthetic demo scenario run."""

    scenario_id: str
    title: str
    description: str
    synthetic_only: Literal[True] = True
    persisted_to_db: Literal[False] = False

    events_count: int
    denied_actions_count: int
    signals_count: int
    suspicious_behavior_detected: bool

    primary_source_id: str | None = None
    threat_sources_count: int = 0
    threat_sources: list[DemoSourceAnalysisSummary] = Field(default_factory=list)

    risk_level: str | None = None
    risk_score: float | None = None

    propagation_paths_count: int = 0
    propagation_paths: list[DemoPropagationPathSummary] = Field(default_factory=list)

    blast_radius: DemoBlastRadiusSummary | None = None

    incidents_count: int = 0
    incidents: list[DemoIncidentSummary] = Field(default_factory=list)

    containment: DemoContainmentSummary | None = None
    preserved_healthy_nodes: list[str] = Field(default_factory=list)

    triggered_rule_ids: list[str] = Field(default_factory=list)
    key_evidence: list[DemoEvidenceItem] = Field(default_factory=list)
    graph: DemoGraphSummary | None = None
    limitations: list[str] = Field(default_factory=list)

    truncated: bool = False
    truncation_notes: list[str] = Field(default_factory=list)
