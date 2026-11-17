"""
CyberSentinel — Audit Trail Routes

Endpoints for querying the immutable, append-only security audit log.
STRICT IMMUTABILITY: No update, modification, or deletion endpoints exist.
"""

from datetime import datetime
from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_audit_repo
from app.common.enums import AuditAction
from app.models.audit import AuditRecord
from app.persistence.errors import RecordNotFoundError
from app.persistence.repositories.audit_repo import AuditRepository

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("", response_model=list[AuditRecord])
def list_audit_records(
    actor_id: str | None = None,
    entity_id: str | None = None,
    action: AuditAction | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    repo: AuditRepository = Depends(get_audit_repo),
) -> list[AuditRecord]:
    """Query immutable audit records with deterministic chronological ordering and pagination."""
    return repo.list_records(
        actor_id=actor_id,
        entity_id=entity_id,
        action=action,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset,
    )


@router.get("/{audit_id}", response_model=AuditRecord)
def get_audit_record(
    audit_id: str,
    repo: AuditRepository = Depends(get_audit_repo),
) -> AuditRecord:
    """Retrieve an audit record by its unique audit_id."""
    record = repo.get_by_id(audit_id)
    if record is None:
        raise RecordNotFoundError(f"AuditRecord with audit_id '{audit_id}' not found.")
    return record
