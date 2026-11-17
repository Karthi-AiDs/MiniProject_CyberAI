"""
CyberSentinel — Risk Assessment Model

Structured output from the risk engine.
Every score exposes its contributing signals.
"""

from pydantic import BaseModel, Field

from app.common.enums import RiskLevel
from app.models.signal import SecuritySignal


class RiskAssessment(BaseModel):
    """Result of a risk evaluation. Score is 0-100 with transparent contributing signals."""

    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    risk_level: RiskLevel = RiskLevel.LOW
    signals: list[SecuritySignal] = Field(default_factory=list)
    evidence: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}
