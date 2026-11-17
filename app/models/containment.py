"""
CyberSentinel — Containment Recommendation Model

Represents a selective containment action recommended by the containment engine.
Containment is simulated/recommended in the MVP — not destructive.

Core principle: Block the smallest dangerous boundary while preserving
the largest safe region.
"""

from pydantic import BaseModel, Field

from app.common.enums import ContainmentAction


class ContainmentRecommendation(BaseModel):
    """A recommended containment action with impact analysis."""

    action: ContainmentAction
    target_id: str
    reason: str
    risk_reduction: float = Field(default=0.0, ge=0.0, le=100.0)
    preserved_nodes: list[str] = Field(default_factory=list)
    blocked_paths: list[str] = Field(default_factory=list)
    reversible: bool = True

    model_config = {"from_attributes": True}
