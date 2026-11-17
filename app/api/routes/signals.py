"""
CyberSentinel — Security Signal Routes

Endpoints for querying and retrieving stored detection signals.
"""

from datetime import datetime
from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_signal_repo
from app.common.enums import RiskLevel, SignalCategory
from app.models.signal import SecuritySignal
from app.persistence.errors import RecordNotFoundError
from app.persistence.repositories.signal_repo import SignalRepository

router = APIRouter(prefix="/signals", tags=["Signals"])


@router.get("", response_model=list[SecuritySignal])
def list_signals(
    rule_id: str | None = None,
    category: SignalCategory | None = None,
    severity: RiskLevel | None = None,
    event_id: str | None = None,
    source_id: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    repo: SignalRepository = Depends(get_signal_repo),
) -> list[SecuritySignal]:
    """Query stored security signals with filtering and bounded pagination."""
    return repo.list_signals(
        rule_id=rule_id,
        category=category,
        severity=severity,
        event_id=event_id,
        source_id=source_id,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset,
    )


@router.get("/{signal_id}", response_model=SecuritySignal)
def get_signal(
    signal_id: str,
    repo: SignalRepository = Depends(get_signal_repo),
) -> SecuritySignal:
    """Retrieve a single security signal by its unique ID."""
    signal = repo.get_by_id(signal_id)
    if signal is None:
        raise RecordNotFoundError(f"SecuritySignal with signal_id '{signal_id}' not found.")
    return signal
