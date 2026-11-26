"""
CyberSentinel — Runtime Event Routes

Endpoints for ingesting, querying, and retrieving runtime telemetry events.
Storage-only: Ingestion stores events without automatically triggering live threat detection.
"""

from datetime import datetime, timezone
from uuid import uuid4
from fastapi import APIRouter, Body, Depends, Query, Request, status

from app.api.dependencies import get_event_repo
from app.api.security import AuthenticatedPrincipal, require_operator
from app.common.enums import EventStatus
from app.models.event import RuntimeEvent, RuntimeEventCreate
from app.persistence.errors import RecordNotFoundError
from app.persistence.repositories.event_repo import EventRepository

router = APIRouter(prefix="/events", tags=["Events"])


def _to_server_owned_event(event_in: RuntimeEventCreate) -> RuntimeEvent:
    """Construct a RuntimeEvent with server-generated ID, UTC receipt time, and PENDING status."""
    return RuntimeEvent(
        event_id=str(uuid4()),
        timestamp=datetime.now(timezone.utc),
        source_id=event_in.source_id,
        target_id=event_in.target_id,
        source_type=event_in.source_type,
        target_type=event_in.target_type,
        action=event_in.action,
        permission=event_in.permission,
        resource_id=event_in.resource_id,
        parameters=event_in.parameters,
        status=EventStatus.PENDING,
        context=event_in.context,
    )


@router.post("", response_model=RuntimeEvent, status_code=status.HTTP_201_CREATED)
def create_event(
    event_in: RuntimeEventCreate,
    _principal: AuthenticatedPrincipal = Depends(require_operator),
    repo: EventRepository = Depends(get_event_repo),
) -> RuntimeEvent:
    """Ingest and persist a single untrusted runtime telemetry event (storage-only, PENDING)."""
    return repo.save(_to_server_owned_event(event_in))


@router.post("/batch", response_model=list[RuntimeEvent], status_code=status.HTTP_201_CREATED)
def create_events_batch(
    request: Request,
    events_in: list[RuntimeEventCreate] = Body(..., min_length=1, max_length=100),
    _principal: AuthenticatedPrincipal = Depends(require_operator),
    repo: EventRepository = Depends(get_event_repo),
) -> list[RuntimeEvent]:
    """Ingest a batch of untrusted runtime events atomically in a single transaction.

    All items are validated before persistence; any invalid or oversized batch is rejected.
    """
    sec_cfg = getattr(request.app.state, "security_config", None)
    max_items = sec_cfg.max_batch_items if sec_cfg is not None else 100
    if len(events_in) > max_items:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Batch size exceeds maximum of {max_items} items.",
        )
    events = [_to_server_owned_event(item) for item in events_in]
    return repo.save_batch(events)


@router.get("", response_model=list[RuntimeEvent])
def list_events(
    source_id: str | None = None,
    target_id: str | None = None,
    action: str | None = None,
    status: EventStatus | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    repo: EventRepository = Depends(get_event_repo),
) -> list[RuntimeEvent]:
    """Query stored runtime events with deterministic ordering and bounded pagination."""
    return repo.list_events(
        source_id=source_id,
        target_id=target_id,
        action=action,
        status=status,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset,
    )


@router.get("/{event_id}", response_model=RuntimeEvent)
def get_event(
    event_id: str,
    repo: EventRepository = Depends(get_event_repo),
) -> RuntimeEvent:
    """Retrieve a single runtime event by its unique ID."""
    event = repo.get_by_id(event_id)
    if event is None:
        raise RecordNotFoundError(f"RuntimeEvent with event_id '{event_id}' not found.")
    return event
