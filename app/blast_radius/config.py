"""
CyberSentinel — Blast Radius Configuration

Defines validated configuration parameters and score weights for estimating
the potential scope of impact and system exposure across the security graph.
"""

from pydantic import BaseModel, Field, model_validator
from app.propagation.config import PropagationMode


class BlastRadiusConfig(BaseModel):
    """Configuration options for the Blast-Radius Analysis Engine.

    Quantifies the potential scope of impact based on graph reachability,
    affected entity diversity, sensitive target exposures, and depth.
    """

    default_mode: PropagationMode = PropagationMode.POTENTIAL
    max_depth: int = Field(default=5, ge=1, le=20)
    sensitive_threshold: int = Field(default=80, ge=0, le=100)
    risky_path_threshold: float = Field(default=50.0, ge=0.0, le=100.0)

    # ── Score Weighting Components ──────────────────────────────────────────
    # Total blast radius score operates on a bounded scale of [0.0, 100.0]
    node_coverage_weight: float = Field(default=0.30, ge=0.0, le=1.0)
    sensitive_target_weight: float = Field(default=0.40, ge=0.0, le=1.0)
    depth_weight: float = Field(default=0.15, ge=0.0, le=1.0)
    risky_path_weight: float = Field(default=0.15, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_weights(self) -> "BlastRadiusConfig":
        """Ensure sum of component weights is strictly positive."""
        total_weight = (
            self.node_coverage_weight
            + self.sensitive_target_weight
            + self.depth_weight
            + self.risky_path_weight
        )
        if total_weight <= 0.0:
            raise ValueError(
                "Sum of blast radius component weights (coverage, sensitive_target, depth, risky_path) must be > 0"
            )
        return self
