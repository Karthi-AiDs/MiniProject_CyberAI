"""
CyberSentinel — Graph Builder

Bootstraps the SecurityGraph from the Phase 2 simulation environment
and the Phase 3 event store. Connects to the Phase 3 event consumer
interface for real-time graph updates.

Responsibilities:
  - Build graph from environment entities and relationships
  - Replay existing events from the event store
  - Subscribe as an event consumer for live updates
  - Rebuild graph deterministically from current state

Non-responsibilities:
  - Threat detection, risk scoring, blast radius, containment
"""

from app.graph.engine import SecurityGraph
from app.simulation.environment import SimulationEnvironment
from app.monitoring.event_store import EventStore
from app.monitoring.monitor import RuntimeMonitor
from app.models.event import RuntimeEvent


class GraphBuilder:
    """Builds and maintains a SecurityGraph from the simulation and monitoring layers.

    Usage:
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        builder = GraphBuilder(env, monitor)

        # Build initial graph
        graph = builder.build()

        # Run a scenario — graph updates automatically via consumer
        monitor.run_scenario("NORMAL_OPERATION")

        # Rebuild from scratch
        graph = builder.rebuild()
    """

    def __init__(
        self,
        environment: SimulationEnvironment,
        monitor: RuntimeMonitor | None = None,
    ):
        self._environment = environment
        self._monitor = monitor
        self._graph = SecurityGraph()
        self._consumer_registered = False

    @property
    def graph(self) -> SecurityGraph:
        return self._graph

    @property
    def environment(self) -> SimulationEnvironment:
        return self._environment

    def build(self) -> SecurityGraph:
        """Build the graph from the current environment state.

        Steps:
          1. Add all agents as nodes
          2. Add all tools as nodes
          3. Add all services as nodes
          4. Add all resources as nodes
          5. Add all configured relationships as edges
          6. Replay existing events from the event store (if monitor exists)
          7. Register as consumer for future events (if monitor exists)

        Returns:
            The populated SecurityGraph.
        """
        # Step 1-4: Add all entities as nodes
        for agent in self._environment.agents:
            self._graph.add_node(agent)

        for tool in self._environment.tools:
            self._graph.add_node(tool)

        for service in self._environment.services:
            self._graph.add_node(service)

        for resource in self._environment.resources:
            self._graph.add_node(resource)

        # Step 5: Add configured relationships
        for rel in self._environment.relationships:
            self._graph.add_configured_relationship(rel)

        # Step 6: Replay existing events
        if self._monitor is not None:
            for event in self._monitor.event_store.get_all():
                self._graph.observe_event(event)

            # Step 7: Register as consumer for future events
            self._register_consumer()

        return self._graph

    def rebuild(self) -> SecurityGraph:
        """Reset and rebuild the graph from the current state.

        Produces the same graph structure as build() when called against
        the same environment and event history.
        """
        self._unregister_consumer()
        self._graph.reset()
        return self.build()

    def on_event(self, event: RuntimeEvent) -> None:
        """Event consumer callback. Called by Phase 3 ingestion when
        a new event is accepted.

        This method is registered as a consumer on the monitor.
        It records the event as an observed interaction edge.
        """
        self._graph.observe_event(event)

    # ── Consumer Management ──────────────────────

    def _register_consumer(self) -> None:
        """Register on_event as a consumer with the monitor."""
        if self._monitor is not None and not self._consumer_registered:
            self._monitor.register_consumer(self.on_event)
            self._consumer_registered = True

    def _unregister_consumer(self) -> None:
        """Unregister the consumer from the monitor."""
        if self._monitor is not None and self._consumer_registered:
            self._monitor.unregister_consumer(self.on_event)
            self._consumer_registered = False
