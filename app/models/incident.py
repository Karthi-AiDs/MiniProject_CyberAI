"""
CyberSentinel — Incident Model

Correlated security incident combining multiple events, signals,
attack paths, risk, blast radius, and containment recommendations.
"""

from datetime import datetime, timezone
from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import RiskLevel, IncidentStatus


class Incident(BaseModel):
    """A correlated security incident. Contains all evidence for investigation."""

    incident_id: str = Field(default_factory=lambda: str(uuid4()))
    severity: RiskLevel
    status: IncidentStatus = IncidentStatus.OPEN
    source_id: str
    target_id: str | None = None
    event_ids: list[str] = Field(default_factory=list)
    attack_paths: list[str] = Field(default_factory=list)
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    blast_radius_score: float = Field(default=0.0, ge=0.0, le=100.0)
    detection_reason: str = ""
    containment_status: str = "NONE"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    resolution: str | None = None

    model_config = {"from_attributes": True}


class IncidentUpdate(BaseModel):
    """Schema for updating incident status or resolution."""

    status: IncidentStatus | None = None
    resolution: str | None = None
