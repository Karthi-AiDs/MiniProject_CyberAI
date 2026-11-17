"""
CyberSentinel — Runtime Monitor

Observes interactions produced by the simulation environment and feeds
them through the event ingestion pipeline.

Responsibilities:
  - Bridge between simulation and event ingestion
  - Receive raw events from SimulationEnvironment
  - Feed events through EventIngestion for validation + storage
  - Provide a clean interface for running monitored scenarios
  - Track ingestion statistics

Non-responsibilities:
  - Classifying events as malicious
  - Scoring risk
  - Calculating blast radius
  - Recommending containment
  - Making authorization decisions

The monitor answers: "What happened?"
It does NOT answer: "Was it bad?"
"""

from app.models.event import RuntimeEvent
from app.monitoring.event_store import EventStore
from app.monitoring.ingestion import EventIngestion, ValidationResult
from app.simulation.environment import SimulationEnvironment


class RuntimeMonitor:
    """Observes the simulation environment and ingests events.

    Usage:
        env = build_default_environment()
        monitor = RuntimeMonitor(env)

        # Run a scenario — events flow through ingestion automatically
        events = monitor.run_scenario("NORMAL_OPERATION")

        # Or ingest individual events
        result = monitor.observe(event)

        # Query the event store
        store = monitor.event_store
        all_events = store.get_all()
        agent_events = store.query_by_source("agent-research")
    """

    def __init__(
        self,
        environment: SimulationEnvironment,
        event_store: EventStore | None = None,
        ingestion: EventIngestion | None = None,
    ):
        self._environment = environment
        self._event_store = event_store or EventStore()
        self._ingestion = ingestion or EventIngestion(
            store=self._event_store,
            entity_resolver=self._environment,
        )
        self._accepted_count = 0
        self._rejected_count = 0

    # ── Properties ───────────────────────────────

    @property
    def environment(self) -> SimulationEnvironment:
        return self._environment

    @property
    def event_store(self) -> EventStore:
        return self._event_store

    @property
    def ingestion(self) -> EventIngestion:
        return self._ingestion

    @property
    def accepted_count(self) -> int:
        return self._accepted_count

    @property
    def rejected_count(self) -> int:
        return self._rejected_count

    @property
    def total_observed(self) -> int:
        return self._accepted_count + self._rejected_count

    # ── Observation ──────────────────────────────

    def observe(self, event: RuntimeEvent) -> ValidationResult:
        """Observe a single event and feed it through ingestion.

        The event is validated, stored (if valid), and distributed
        to registered consumers.

        Args:
            event: A RuntimeEvent to observe.

        Returns:
            ValidationResult indicating acceptance or rejection.
        """
        result = self._ingestion.ingest(event)
        if result.accepted:
            self._accepted_count += 1
        else:
            self._rejected_count += 1
        return result

    def observe_batch(self, events: list[RuntimeEvent]) -> list[ValidationResult]:
        """Observe a batch of events in order."""
        return [self.observe(event) for event in events]

    # ── Scenario Execution ───────────────────────

    def run_scenario(self, scenario_name: str) -> list[RuntimeEvent]:
        """Run a named scenario and ingest all generated events.

        Args:
            scenario_name: Name of the scenario (e.g., "NORMAL_OPERATION").

        Returns:
            List of accepted RuntimeEvent objects (in order).

        Raises:
            ValueError: If the scenario name is not recognized.
        """
        from app.simulation.scenarios import run_scenario

        # Run the scenario — this generates events in the environment
        generated_events = run_scenario(self._environment, scenario_name)

        # Feed each generated event through ingestion
        accepted = []
        for event in generated_events:
            result = self.observe(event)
            if result.accepted:
                accepted.append(event)

        return accepted

    # ── Consumer Registration (delegate) ─────────

    def register_consumer(self, consumer) -> None:
        """Register a consumer to receive accepted events.

        Delegates to EventIngestion.register_consumer().
        """
        self._ingestion.register_consumer(consumer)

    def unregister_consumer(self, consumer) -> None:
        """Remove a previously registered consumer."""
        self._ingestion.unregister_consumer(consumer)

    # ── Reset ────────────────────────────────────

    def reset(self) -> None:
        """Clear the event store, rejected events, and counters.

        Does NOT reset the simulation environment — call env.reset()
        separately if needed.
        """
        self._event_store.clear()
        self._ingestion.clear_rejected()
        self._accepted_count = 0
        self._rejected_count = 0
