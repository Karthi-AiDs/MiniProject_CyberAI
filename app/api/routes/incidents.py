"""
CyberSentinel — Incident Routes

Endpoints for querying, retrieving, and updating the lifecycle status of security incidents.
Preserves enriched CorrelatedIncident fields and enforces explicit status transitions.
"""

from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_incident_repo
from app.api.schemas import IncidentStatusUpdate
from app.api.security import AuthenticatedPrincipal, require_operator
from app.common.enums import IncidentStatus, RiskLevel
from app.incidents.models import CorrelatedIncident
from app.models.incident import Incident
from app.persistence.errors import RecordNotFoundError
from app.persistence.repositories.incident_repo import IncidentRepository

router = APIRouter(prefix="/incidents", tags=["Incidents"])


@router.get("", response_model=list[CorrelatedIncident | Incident])
def list_incidents(
    status: IncidentStatus | None = None,
    severity: RiskLevel | None = None,
    source_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    repo: IncidentRepository = Depends(get_incident_repo),
) -> list[CorrelatedIncident | Incident]:
    """Query stored security incidents with optional filtering and bounded pagination."""
    return repo.list_incidents(
        status=status,
        severity=severity,
        source_id=source_id,
        limit=limit,
        offset=offset,
    )


@router.get("/{incident_id}", response_model=CorrelatedIncident | Incident)
def get_incident(
    incident_id: str,
    repo: IncidentRepository = Depends(get_incident_repo),
) -> CorrelatedIncident | Incident:
    """Retrieve an incident by ID, preserving timeline and cross-phase references."""
    incident = repo.get_by_id(incident_id)
    if incident is None:
        raise RecordNotFoundError(f"Incident with incident_id '{incident_id}' not found.")
    return incident


@router.patch("/{incident_id}/status", response_model=CorrelatedIncident | Incident)
def update_incident_status(
    incident_id: str,
    update: IncidentStatusUpdate,
    principal: AuthenticatedPrincipal = Depends(require_operator),
    repo: IncidentRepository = Depends(get_incident_repo),
) -> CorrelatedIncident | Incident:
    """Update an incident's lifecycle status and optional resolution."""
    return repo.update_status(
        incident_id=incident_id,
        status=update.status,
        resolution=update.resolution,
        actor_origin=principal.actor_origin,
    )
