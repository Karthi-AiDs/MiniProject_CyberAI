"""
CyberSentinel — Containment Recommendation Configuration

Defines validated configuration parameters for the Selective Containment
Recommendation Engine (Phase 11).
"""

from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator, model_validator


class ContainmentConfig(BaseModel):
    """Configuration settings for the Selective Containment Recommendation Engine.

    Attributes:
        max_recommendations: Maximum number of proposed containment actions in a plan.
        prefer_relationship_restrictions: When True, prefers narrow edge-level or
            tool-level containment over broad agent isolation when both address exposure.
        min_risk_for_action: Minimum risk score required to recommend active restriction
            (below this threshold, recommendation defaults to MONITOR).
        block_edge_risk_threshold: Risk threshold at which blocking dangerous edges is recommended.
        isolate_agent_risk_threshold: Risk threshold for recommending full agent isolation.
        require_approval: Enforces that recommendations require external human review.
        risk_reduction_weight: Weight given to threat risk reduction in prioritization.
        exposure_reduction_weight: Weight given to blast-radius exposure reduction in prioritization.
        collateral_preservation_weight: Weight given to preserving healthy connectivity.
    """

    max_recommendations: int = Field(default=5, ge=1, le=20)
    prefer_relationship_restrictions: bool = True
    min_risk_for_action: float = Field(default=30.0, ge=0.0, le=100.0)
    block_edge_risk_threshold: float = Field(default=60.0, ge=0.0, le=100.0)
    isolate_agent_risk_threshold: float = Field(default=80.0, ge=0.0, le=100.0)
    require_approval: Literal[True] = True

    @field_validator("require_approval", mode="before")
    @classmethod
    def _enforce_require_approval(cls, value: Any) -> Literal[True]:
        if value is not True:
            raise ValueError(
                "ContainmentConfig.require_approval must strictly be True (advisory-only invariant)."
            )
        return True

    risk_reduction_weight: float = Field(default=0.45, ge=0.0, le=1.0)
    exposure_reduction_weight: float = Field(default=0.35, ge=0.0, le=1.0)
    collateral_preservation_weight: float = Field(default=0.20, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_weights_and_thresholds(self) -> "ContainmentConfig":
        total_weight = (
            self.risk_reduction_weight
            + self.exposure_reduction_weight
            + self.collateral_preservation_weight
        )
        if abs(total_weight - 1.0) > 0.001:
            raise ValueError(
                f"Sum of containment prioritization weights must equal 1.0, got {total_weight:.4f}"
            )

        if not (self.min_risk_for_action <= self.block_edge_risk_threshold <= self.isolate_agent_risk_threshold):
            raise ValueError(
                "Containment thresholds must satisfy: "
                "min_risk_for_action <= block_edge_risk_threshold <= isolate_agent_risk_threshold"
            )

        return self

    model_config = {"frozen": True}
