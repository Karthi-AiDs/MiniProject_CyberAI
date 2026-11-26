"""
CyberSentinel — Containment Models

Domain schemas for selective containment requests, proposed containment actions,
and structured, explainable containment plans.
Subclasses and enriches the existing ContainmentRecommendation domain contract.
"""

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4
from pydantic import BaseModel, Field, field_validator

from app.common.enums import ContainmentAction
from app.models.authorization import AuthorizationResult
from app.models.blast_radius import BlastRadius
from app.models.containment import ContainmentRecommendation
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.models import PropagationResult


class ProposedContainmentAction(ContainmentRecommendation):
    """A detailed, explainable proposed containment measure.

    Subclasses ContainmentRecommendation for 100% backward compatibility,
    adding target type classification, prioritization metrics, collateral impact analysis,
    and supporting evidence traceability.
    """

    target_type: str = "RELATIONSHIP"  # "RELATIONSHIP", "TOOL", "AGENT", "RESOURCE", "NONE"
    target_name: str = ""
    scope_level: str = "NARROW"  # "NARROW" (edge/tool) or "BROAD" (agent isolation)
    priority: int = Field(default=1, ge=1)
    priority_score: float = Field(default=0.0, ge=0.0, le=100.0)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    exposure_reduction_pct: float = Field(default=0.0, ge=0.0, le=100.0)

    protected_entities: list[str] = Field(default_factory=list)
    protected_sensitive_targets: list[str] = Field(default_factory=list)
    disrupted_relationships: list[str] = Field(default_factory=list)
    disrupted_nodes: list[str] = Field(default_factory=list)

    supporting_signals: list[str] = Field(default_factory=list)
    supporting_paths: list[str] = Field(default_factory=list)
    collateral_impact: str = ""
    limitations: list[str] = Field(default_factory=list)


class ContainmentRequest(BaseModel):
    """Structured input request for containment recommendation generation.

    Accepts evidence from earlier phases (detection signals, authorization results,
    propagation findings, risk scores, and blast radius scope).
    """

    source_id: str | None = None
    target_id: str | None = None
    signals: list[SecuritySignal] = Field(default_factory=list)
    propagation: PropagationResult | None = None
    risk_assessment: RiskAssessment | None = None
    blast_radius: BlastRadius | None = None
    authorization_result: AuthorizationResult | None = None
    context: dict = Field(default_factory=dict)
    prefer_relationship_restrictions: bool | None = None
    max_recommendations: int | None = Field(default=None, ge=1)

    model_config = {"from_attributes": True}


class ContainmentPlan(BaseModel):
    """Comprehensive, explainable containment plan containing prioritized recommendations.

    Strictly advisory: is_executed is always False, and requires_approval is True.
    """

    plan_id: str = Field(default_factory=lambda: f"plan-{uuid4().hex[:12]}")
    source_id: str = ""
    status: str = "RECOMMENDED"  # "RECOMMENDED", "NO_ACTION_REQUIRED", "INSUFFICIENT_EVIDENCE"
    recommendations: list[ProposedContainmentAction] = Field(default_factory=list)
    total_recommendations: int = 0
    primary_action: ContainmentAction | None = None

    projected_risk_reduction: float = Field(default=0.0, ge=0.0, le=100.0)
    projected_exposure_reduction_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    preserved_healthy_nodes: list[str] = Field(default_factory=list)
    disrupted_nodes: list[str] = Field(default_factory=list)
    disrupted_relationships: list[str] = Field(default_factory=list)

    summary: str = ""
    limitations: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    requires_approval: Literal[True] = True
    is_executed: Literal[False] = False

    @field_validator("requires_approval", mode="before")
    @classmethod
    def _enforce_requires_approval(cls, value: Any) -> Literal[True]:
        if value is not True:
            raise ValueError(
                "ContainmentPlan.requires_approval must strictly be True (advisory-only invariant)."
            )
        return True

    @field_validator("is_executed", mode="before")
    @classmethod
    def _enforce_is_executed(cls, value: Any) -> Literal[False]:
        if value is not False:
            raise ValueError(
                "ContainmentPlan.is_executed must strictly be False (advisory-only invariant)."
            )
        return False

    model_config = {"from_attributes": True, "validate_assignment": True}
