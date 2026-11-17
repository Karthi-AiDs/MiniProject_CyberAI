"""
CyberSentinel — API Schemas

Thin transport-only schemas for HTTP request validation and response formatting.
"""

from typing import Any
from pydantic import BaseModel, Field

from app.common.enums import IncidentStatus


class HealthResponse(BaseModel):
    """System health check response."""

    status: str = "healthy"
    service: str = "CyberSentinel"
    version: str = "1.0.0"
    schema_version: int = 1


class IncidentStatusUpdate(BaseModel):
    """Explicit request schema for updating incident status."""

    status: IncidentStatus
    resolution: str | None = None


class AnalysisItemResponse(BaseModel):
    """Generic wrapper for analysis results that pair a result ID with domain findings."""

    result_id: str
    result: Any
