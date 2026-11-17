"""
CyberSentinel — Event Ingestion

Validates, normalizes, stores, and distributes RuntimeEvent objects.

Responsibilities:
  - Accept RuntimeEvent objects from the RuntimeMonitor
  - Validate event structure and references
  - Reject malformed events
  - Store accepted events in the EventStore
  - Notify registered consumers of new events
  - Maintain deterministic event ordering

Non-responsibilities:
  - Classifying events as malicious (Detection Engine)
  - Scoring risk (Risk Engine)
  - Calculating blast radius (Blast Radius Engine)
  - Recommending containment (Containment Engine)

Consumer Interface:
  Any callable accepting a RuntimeEvent can register as a consumer.
  Consumers are notified synchronously in registration order after
  each event is accepted and stored.

  Future consumers include:
    - Security Graph (build/update graph structure)
    - Threat Detector (evaluate detection rules)
    - Audit Service (append to audit trail)
    - Metrics/Telemetry (counters, dashboards)
    - Incident Correlation (aggregate into incidents)

  The ingestion layer has no knowledge of consumer internals.
"""

from typing import Protocol, Callable
from datetime import datetime, timezone

from app.common.enums import NodeType, EventStatus
from app.common.errors import EntityNotFoundError
from app.models.event import RuntimeEvent
from app.monitoring.event_store import EventStore


# ── Consumer Protocol ────────────────────────────

class EventConsumer(Protocol):
    """Protocol for event consumers.

    Any object with a __call__(RuntimeEvent) -> None signature satisfies
    this protocol. This includes plain functions, lambdas, and objects
    with __call__ methods.
    """

    def __call__(self, event: RuntimeEvent) -> None: ...


# ── Validation Result ────────────────────────────

class ValidationResult:
    """Result of event validation. Carries acceptance/rejection and reason."""

    __slots__ = ("accepted", "reason")

    def __init__(self, accepted: bool, reason: str = ""):
        self.accepted = accepted
        self.reason = reason

    @staticmethod
    def accept() -> "ValidationResult":
        return ValidationResult(True)

    @staticmethod
    def reject(reason: str) -> "ValidationResult":
        return ValidationResult(False, reason)


# ── Entity Resolver Protocol ─────────────────────

class EntityResolver(Protocol):
    """Protocol for resolving entity existence and types.

    The SimulationEnvironment satisfies this protocol naturally.
    """

    def get_node_type(self, entity_id: str) -> NodeType: ...


# ── Event Ingestion ──────────────────────────────

class EventIngestion:
    """Validates, stores, and distributes RuntimeEvent objects.

    The ingestion pipeline:
      1. Validate event structure
      2. Validate entity references (source/target exist, types match)
      3. Store in EventStore (rejects duplicates)
      4. Notify all registered consumers

    Consumer registration:
      ingestion.register_consumer(my_callback)

    Consumers are notified synchronously in registration order.
    """

    def __init__(
        self,
        store: EventStore,
        entity_resolver: EntityResolver | None = None,
    ):
        self._store = store
        self._resolver = entity_resolver
        self._consumers: list[Callable[[RuntimeEvent], None]] = []
        self._rejected: list[tuple[RuntimeEvent, str]] = []

    # ── Consumer Registration ────────────────────

    def register_consumer(self, consumer: Callable[[RuntimeEvent], None]) -> None:
        """Register a consumer to receive accepted events.

        Consumers are called synchronously in registration order.
        """
        self._consumers.append(consumer)

    def unregister_consumer(self, consumer: Callable[[RuntimeEvent], None]) -> None:
        """Remove a previously registered consumer."""
        self._consumers = [c for c in self._consumers if c is not consumer]

    @property
    def consumer_count(self) -> int:
        return len(self._consumers)

    # ── Ingestion ────────────────────────────────

    def ingest(self, event: RuntimeEvent) -> ValidationResult:
        """Validate, store, and distribute a single RuntimeEvent.

        Args:
            event: The RuntimeEvent to ingest.

        Returns:
            ValidationResult indicating acceptance or rejection with reason.
        """
        # Step 1: Validate structure
        validation = self._validate(event)
        if not validation.accepted:
            self._rejected.append((event, validation.reason))
            return validation

        # Step 2: Store (rejects duplicates)
        try:
            self._store.add(event)
        except ValueError as e:
            reason = str(e)
            self._rejected.append((event, reason))
            return ValidationResult.reject(reason)

        # Step 3: Notify consumers
        self._notify_consumers(event)

        return ValidationResult.accept()

    def ingest_batch(self, events: list[RuntimeEvent]) -> list[ValidationResult]:
        """Ingest a batch of events in order. Returns per-event results."""
        return [self.ingest(event) for event in events]

    # ── Rejected Events ──────────────────────────

    @property
    def rejected_events(self) -> list[tuple[RuntimeEvent, str]]:
        """Events that failed validation, with rejection reasons."""
        return list(self._rejected)

    @property
    def rejected_count(self) -> int:
        return len(self._rejected)

    def clear_rejected(self) -> None:
        self._rejected.clear()

    # ── Validation ───────────────────────────────

    def _validate(self, event: RuntimeEvent) -> ValidationResult:
        """Validate a RuntimeEvent for ingestion.

        Checks:
          1. event_id is non-empty
          2. timestamp exists
          3. source_id is non-empty
          4. target_id is non-empty
          5. source_type is a valid NodeType
          6. target_type is a valid NodeType
          7. action is non-empty
          8. status is a valid EventStatus
          9. If entity_resolver is set: source/target exist and types match
        """
        if not event.event_id or not event.event_id.strip():
            return ValidationResult.reject("Missing event_id")

        if event.timestamp is None:
            return ValidationResult.reject("Missing timestamp")

        if not event.source_id or not event.source_id.strip():
            return ValidationResult.reject("Missing source_id")

        if not event.target_id or not event.target_id.strip():
            return ValidationResult.reject("Missing target_id")

        # Validate NodeType enums
        if event.source_type not in NodeType:
            return ValidationResult.reject(
                f"Invalid source_type: {event.source_type}"
            )

        if event.target_type not in NodeType:
            return ValidationResult.reject(
                f"Invalid target_type: {event.target_type}"
            )

        if not event.action or not event.action.strip():
            return ValidationResult.reject("Missing action")

        if event.status not in EventStatus:
            return ValidationResult.reject(
                f"Invalid status: {event.status}"
            )

        # Entity reference validation (if resolver available)
        if self._resolver is not None:
            try:
                actual_source_type = self._resolver.get_node_type(event.source_id)
                if event.source_type != actual_source_type:
                    return ValidationResult.reject(
                        f"source_type mismatch: event says {event.source_type}, "
                        f"registry says {actual_source_type}"
                    )
            except EntityNotFoundError:
                return ValidationResult.reject(
                    f"source_id '{event.source_id}' not found in registry"
                )

            try:
                actual_target_type = self._resolver.get_node_type(event.target_id)
                if event.target_type != actual_target_type:
                    return ValidationResult.reject(
                        f"target_type mismatch: event says {event.target_type}, "
                        f"registry says {actual_target_type}"
                    )
            except EntityNotFoundError:
                return ValidationResult.reject(
                    f"target_id '{event.target_id}' not found in registry"
                )

        return ValidationResult.accept()

    # ── Consumer Notification ────────────────────

    def _notify_consumers(self, event: RuntimeEvent) -> None:
        """Notify all registered consumers of a newly accepted event."""
        for consumer in self._consumers:
            consumer(event)
