"""
CyberSentinel — Event Store

In-memory event repository with deterministic ordering and query capabilities.

Responsibilities:
  - Store RuntimeEvent objects
  - Preserve insertion order (matches simulation sequence)
  - Provide query by source_id, target_id, action, time range
  - Provide retrieval by event_id
  - Support reset/clear

Non-responsibilities:
  - Persistence to SQLite (Phase 15)
  - Threat classification
  - Risk scoring
"""

from datetime import datetime
from app.models.event import RuntimeEvent


class EventStore:
    """In-memory event repository preserving deterministic insertion order.

    Events are stored in a list (preserving sequence) and indexed by
    event_id in a dict for O(1) lookup. Query methods filter the
    ordered list, so results always respect the original simulation order.
    """

    def __init__(self):
        self._events: list[RuntimeEvent] = []
        self._index: dict[str, RuntimeEvent] = {}

    # ── Write Operations ─────────────────────────

    def add(self, event: RuntimeEvent) -> RuntimeEvent:
        """Store an event. Rejects duplicates by event_id.

        Args:
            event: A validated RuntimeEvent.

        Returns:
            The stored event.

        Raises:
            ValueError: If an event with the same event_id already exists.
        """
        if event.event_id in self._index:
            raise ValueError(f"Duplicate event_id: {event.event_id}")
        self._events.append(event)
        self._index[event.event_id] = event
        return event

    def clear(self) -> None:
        """Remove all stored events."""
        self._events.clear()
        self._index.clear()

    # ── Read Operations ──────────────────────────

    def get(self, event_id: str) -> RuntimeEvent | None:
        """Retrieve a single event by ID, or None if not found."""
        return self._index.get(event_id)

    def get_all(self) -> list[RuntimeEvent]:
        """Return all events in insertion order."""
        return list(self._events)

    @property
    def count(self) -> int:
        """Number of stored events."""
        return len(self._events)

    @property
    def is_empty(self) -> bool:
        return len(self._events) == 0

    # ── Query Operations ─────────────────────────

    def query_by_source(self, source_id: str) -> list[RuntimeEvent]:
        """Return all events originating from the given source, in order."""
        return [e for e in self._events if e.source_id == source_id]

    def query_by_target(self, target_id: str) -> list[RuntimeEvent]:
        """Return all events targeting the given entity, in order."""
        return [e for e in self._events if e.target_id == target_id]

    def query_by_action(self, action: str) -> list[RuntimeEvent]:
        """Return all events with the given action, in order."""
        return [e for e in self._events if e.action == action]

    def query_by_source_and_target(
        self, source_id: str, target_id: str
    ) -> list[RuntimeEvent]:
        """Return all events between a specific source and target pair."""
        return [
            e for e in self._events
            if e.source_id == source_id and e.target_id == target_id
        ]

    def query_by_time_range(
        self,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> list[RuntimeEvent]:
        """Return events within a time range (inclusive bounds), in order.

        Args:
            start: Include events at or after this time. None = no lower bound.
            end: Include events at or before this time. None = no upper bound.
        """
        result = self._events
        if start is not None:
            result = [e for e in result if e.timestamp >= start]
        if end is not None:
            result = [e for e in result if e.timestamp <= end]
        return result

    def query_latest(self, n: int) -> list[RuntimeEvent]:
        """Return the N most recent events (by insertion order)."""
        if n <= 0:
            return []
        return list(self._events[-n:])
