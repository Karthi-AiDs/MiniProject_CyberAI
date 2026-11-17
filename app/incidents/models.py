"""
CyberSentinel — Incident Correlation Domain Models

Schemas for timeline entries, correlated incident objects, correlation requests,
and correlation results.
Subclasses and enriches the existing Incident domain contract.
"""

from datetime import datetime, timezone
from pydantic import BaseModel, Field

from app.models.attack_path import AttackPath
from app.models.blast_radius import BlastRadius
from app.models.containment import ContainmentRecommendation
from app.models.event import RuntimeEvent
from app.models.incident import Incident
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.models import PropagationResult
from app.containment.models import ContainmentPlan


class TimelineEntry(BaseModel):
    """An individual ordered chronological event or signal in an incident timeline."""

    timestamp: datetime
    entry_type: str  # "SIGNAL" or "EVENT"
    entry_id: str
    source_id: str
    target_id: str
    description: str
    details: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class CorrelatedIncident(Incident):
    """A comprehensive, correlated security incident.

    Subclasses Incident for 100% backward compatibility, adding timeline tracking,
    multi-source/target mapping, explainable correlation reasons, and cross-phase
    evidence references.
    """

    first_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    signal_ids: list[str] = Field(default_factory=list)
    source_ids: list[str] = Field(default_factory=list)
    target_ids: list[str] = Field(default_factory=list)
    correlation_reasons: list[str] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    signals: list[SecuritySignal] = Field(default_factory=list)

    risk_assessment_id: str | None = None
    containment_recommendation_ids: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class IncidentCorrelationRequest(BaseModel):
    """Structured request for correlating detection signals and telemetry into incidents."""

    signals: list[SecuritySignal] = Field(default_factory=list)
    events: list[RuntimeEvent] = Field(default_factory=list)
    propagation_results: list[PropagationResult] = Field(default_factory=list)
    attack_paths: list[AttackPath] = Field(default_factory=list)
    risk_assessments: list[RiskAssessment] = Field(default_factory=list)
    blast_radius_results: list[BlastRadius] = Field(default_factory=list)
    containment_plans: list[ContainmentPlan] = Field(default_factory=list)
    context: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class IncidentCorrelationResult(BaseModel):
    """Comprehensive output of the Incident Correlation Engine."""

    incidents: list[CorrelatedIncident] = Field(default_factory=list)
    total_incidents: int = 0
    total_signals_correlated: int = 0
    total_events_correlated: int = 0
    unassociated_signals: list[str] = Field(default_factory=list)
    summary: str = ""
    limitations: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = {"from_attributes": True}
