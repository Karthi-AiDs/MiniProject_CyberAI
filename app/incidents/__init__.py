"""
CyberSentinel — Incident Correlation Package

Provides the Incident Correlation Engine (Phase 12).
"""

from app.incidents.config import IncidentConfig
from app.incidents.engine import IncidentCorrelationEngine
from app.incidents.models import (
    CorrelatedIncident,
    IncidentCorrelationRequest,
    IncidentCorrelationResult,
    TimelineEntry,
)

__all__ = [
    "CorrelatedIncident",
    "IncidentConfig",
    "IncidentCorrelationEngine",
    "IncidentCorrelationRequest",
    "IncidentCorrelationResult",
    "TimelineEntry",
]
