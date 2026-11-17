"""
CyberSentinel — Risk Assessment Models

Domain schemas for risk assessment requests, factor contributions,
and comprehensive, explainable assessment results.
Reuses and extends existing domain models without duplicate concepts.
"""

from datetime import datetime, timezone
from uuid import uuid4
from pydantic import BaseModel, Field

from app.common.enums import RiskLevel
from app.models.attack_path import AttackPath
from app.models.authorization import AuthorizationResult
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.models import PropagationResult


class RiskFactorContribution(BaseModel):
    """Detailed breakdown of a single evidence factor's contribution to risk.

    Provides explainability by recording raw evaluation, configured weight,
    weighted output, and supporting context.
    """

    factor_name: str
    raw_score: float = Field(ge=0.0, le=100.0)
    weight: float = Field(ge=0.0, le=1.0)
    weighted_score: float = Field(ge=0.0, le=100.0)
    description: str
    evidence: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class RiskAssessmentRequest(BaseModel):
    """Structured input request for evaluating threat risk.

    Allows providing any combination of detection signals, propagation results,
    candidate attack paths, and authorization decisions.
    """

    source_id: str | None = None
    signals: list[SecuritySignal] = Field(default_factory=list)
    propagation: PropagationResult | None = None
    attack_paths: list[AttackPath] = Field(default_factory=list)
    authorization_result: AuthorizationResult | None = None
    context: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class RiskAssessmentResult(RiskAssessment):
    """Comprehensive, explainable output of the Risk Assessment Engine.

    Subclasses RiskAssessment for complete backward compatibility with domain contracts,
    while adding factor breakdown, scored attack path copies, and analytical limitations.
    """

    assessment_id: str = Field(default_factory=lambda: str(uuid4()))
    source_id: str | None = None
    factors: list[RiskFactorContribution] = Field(default_factory=list)
    attack_paths: list[AttackPath] = Field(default_factory=list)
    explanation: str = ""
    limitations: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = {"from_attributes": True}
