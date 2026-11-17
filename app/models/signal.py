"""
CyberSentinel — Security Signal Model

Structured evidence produced by detection rules.
Each signal carries a score that feeds into the risk engine.
"""

from datetime import datetime, timezone
from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import SignalCategory, RiskLevel


class SecuritySignal(BaseModel):
    """A detection signal representing a single piece of security evidence."""

    signal_id: str = Field(default_factory=lambda: str(uuid4()))
    rule_id: str
    category: SignalCategory
    severity: RiskLevel
    score: float = Field(ge=0.0, le=100.0)
    description: str
    evidence: dict = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = {"from_attributes": True}
