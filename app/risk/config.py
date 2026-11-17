"""
CyberSentinel — Risk Assessment Configuration

Defines validated configuration parameters, factor weights, and score thresholds
governing deterministic risk scoring across detection, propagation, and authorization evidence.
"""

from pydantic import BaseModel, Field, model_validator
from app.common.enums import RiskLevel


class RiskConfig(BaseModel):
    """Configuration settings and factor weights for the Risk Assessment Engine.

    All scores operate on a strictly bounded scale of [0.0, 100.0].
    Weights determine the relative contribution of each evidence source.
    """

    # ── Score Thresholds for RiskLevel Mapping ──────────────────────────────
    medium_threshold: float = Field(default=30.0, ge=0.0, le=100.0)
    high_threshold: float = Field(default=60.0, ge=0.0, le=100.0)
    critical_threshold: float = Field(default=80.0, ge=0.0, le=100.0)

    # ── Component Contribution Weights ──────────────────────────────────────
    signal_weight: float = Field(default=0.40, ge=0.0, le=1.0)
    propagation_weight: float = Field(default=0.35, ge=0.0, le=1.0)
    authorization_weight: float = Field(default=0.25, ge=0.0, le=1.0)

    # ── Signal Aggregation Parameters ───────────────────────────────────────
    # Primary signal takes 100% of its score; additional distinct signals contribute
    # with diminishing returns to avoid duplicate-evidence inflation.
    signal_diminishing_factor: float = Field(default=0.15, ge=0.0, le=1.0)

    # ── Propagation Exposure Parameters ─────────────────────────────────────
    sensitive_target_weight: float = Field(default=0.50, ge=0.0, le=1.0)
    reachability_weight: float = Field(default=0.25, ge=0.0, le=1.0)
    depth_weight: float = Field(default=0.25, ge=0.0, le=1.0)
    max_reachability_nodes: int = Field(default=10, ge=1)
    depth_proximity_decay: float = Field(default=0.85, ge=0.1, le=1.0)
    sensitive_threshold: int = Field(default=80, ge=0, le=100)

    # ── Authorization Denial Parameters ────────────────────────────────────
    denial_default_score: float = Field(default=60.0, ge=0.0, le=100.0)
    rule_severity_scores: dict[str, float] = Field(
        default_factory=lambda: {
            "R-008": 85.0,  # Sensitive resource trust threshold violation
            "R-003": 75.0,  # Quarantined / disabled source agent
            "R-004": 70.0,  # Target entity disabled
            "R-005": 65.0,  # Missing configured relationship (unauthorized)
            "R-006": 65.0,  # Disabled configured relationship
            "R-007": 55.0,  # Permission mismatch
            "R-009": 60.0,  # Multi-hop indirect path violation
            "R-010": 50.0,  # Default deny
        }
    )

    @model_validator(mode="after")
    def validate_thresholds_and_weights(self) -> "RiskConfig":
        """Ensure threshold ordering and valid weight combinations."""
        if not (self.medium_threshold < self.high_threshold < self.critical_threshold):
            raise ValueError(
                f"Risk thresholds must strictly satisfy medium ({self.medium_threshold}) < "
                f"high ({self.high_threshold}) < critical ({self.critical_threshold})"
            )

        total_component_weight = self.signal_weight + self.propagation_weight + self.authorization_weight
        if total_component_weight <= 0.0:
            raise ValueError("Sum of component weights (signal, propagation, authorization) must be > 0")

        total_propagation_weight = (
            self.sensitive_target_weight + self.reachability_weight + self.depth_weight
        )
        if total_propagation_weight <= 0.0:
            raise ValueError(
                "Sum of propagation sub-weights (sensitive_target, reachability, depth) must be > 0"
            )

        return self

    def score_to_risk_level(self, score: float) -> RiskLevel:
        """Map a numeric score in [0.0, 100.0] to an explainable RiskLevel enum."""
        bounded_score = max(0.0, min(100.0, score))
        if bounded_score >= self.critical_threshold:
            return RiskLevel.CRITICAL
        elif bounded_score >= self.high_threshold:
            return RiskLevel.HIGH
        elif bounded_score >= self.medium_threshold:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
