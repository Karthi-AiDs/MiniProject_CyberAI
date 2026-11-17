"""
CyberSentinel — Runtime Event Routes

Endpoints for ingesting, querying, and retrieving runtime telemetry events.
Storage-only: Ingestion stores events without automatically triggering live threat detection.
"""

from datetime import datetime
from fastapi import APIRouter, Depends, Query, status

from app.api.dependencies import get_event_repo
from app.common.enums import EventStatus
from app.models.event import RuntimeEvent, RuntimeEventCreate
from app.persistence.errors import RecordNotFoundError
from app.persistence.repositories.event_repo import EventRepository

router = APIRouter(prefix="/events", tags=["Events"])


@router.post("", response_model=RuntimeEvent, status_code=status.HTTP_201_CREATED)
def create_event(
    event_in: RuntimeEventCreate | RuntimeEvent,
    repo: EventRepository = Depends(get_event_repo),
) -> RuntimeEvent:
    """Ingest and persist a single runtime telemetry event."""
    if isinstance(event_in, RuntimeEvent):
        event = event_in
    else:
        event = RuntimeEvent(
            source_id=event_in.source_id,
            target_id=event_in.target_id,
            source_type=event_in.source_type,
            target_type=event_in.target_type,
            action=event_in.action,
            permission=event_in.permission,
            resource_id=event_in.resource_id,
            parameters=event_in.parameters,
            context=event_in.context,
        )
    return repo.save(event)


@router.post("/batch", response_model=list[RuntimeEvent], status_code=status.HTTP_201_CREATED)
def create_events_batch(
    events_in: list[RuntimeEventCreate | RuntimeEvent],
    repo: EventRepository = Depends(get_event_repo),
) -> list[RuntimeEvent]:
    """Ingest a batch of runtime events atomically in a single transaction.

    If any event causes an unresolvable conflict, the entire batch rolls back.
    """
    events: list[RuntimeEvent] = []
    for item in events_in:
        if isinstance(item, RuntimeEvent):
            events.append(item)
        else:
            events.append(
                RuntimeEvent(
                    source_id=item.source_id,
                    target_id=item.target_id,
                    source_type=item.source_type,
                    target_type=item.target_type,
                    action=item.action,
                    permission=item.permission,
                    resource_id=item.resource_id,
                    parameters=item.parameters,
                    context=item.context,
                )
            )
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
