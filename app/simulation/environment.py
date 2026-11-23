"""
CyberSentinel — Simulation Environment

The central registry for the simulated multi-agent environment.
Manages agents, tools, services, resources, and relationships.

This layer creates the environment and generates RuntimeEvents.
It does NOT decide whether behavior is malicious, calculate risk,
assess blast radius, or recommend containment.
"""

from datetime import datetime, timezone, timedelta
from uuid import uuid4

from app.common.enums import (
    AgentType, AgentStatus, NodeType, NodeStatus,
    RelationshipType, EventStatus,
)
from app.common.errors import EntityNotFoundError, DuplicateEntityError
from app.models.agent import Agent
from app.models.tool import Tool
from app.models.service import Service
from app.models.resource import Resource
from app.models.relationship import Relationship
from app.models.event import RuntimeEvent


class SimulationEnvironment:
    """Registry and runtime for the simulated multi-agent environment.

    Responsibilities:
    - Register and retrieve agents, tools, services, resources
    - Create and manage relationships between entities
    - Generate deterministic RuntimeEvent sequences
    - Run named scenarios
    - Reset to clean state

    Non-responsibilities (later phases):
    - Threat detection, risk scoring, blast radius, containment
    """

    def __init__(self):
        self._agents: dict[str, Agent] = {}
        self._tools: dict[str, Tool] = {}
        self._services: dict[str, Service] = {}
        self._resources: dict[str, Resource] = {}
        self._relationships: dict[str, Relationship] = {}
        self._events: list[RuntimeEvent] = []
        self._sim_clock: datetime = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        self._clock_step: timedelta = timedelta(seconds=1)

    # ── Simulation Clock ─────────────────────────

    def _tick(self) -> datetime:
        """Advance the simulation clock by one step and return the new time.

        Using a controllable clock ensures deterministic timestamps
        across scenario runs.
        """
        ts = self._sim_clock
        self._sim_clock += self._clock_step
        return ts

    def advance_clock(self, seconds: int | float = 1) -> datetime:
        """Advance the simulation clock by the specified number of seconds."""
        self._sim_clock += timedelta(seconds=seconds)
        return self._sim_clock

    def reset_clock(self) -> None:
        """Reset the simulation clock to its initial value."""
        self._sim_clock = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    # ── Registration ─────────────────────────────

    def register_agent(self, agent: Agent) -> Agent:
        """Register an agent in the environment. Rejects duplicates."""
        if agent.id in self._agents:
            raise DuplicateEntityError("Agent", agent.id)
        self._agents[agent.id] = agent
        return agent

    def register_tool(self, tool: Tool) -> Tool:
        if tool.id in self._tools:
            raise DuplicateEntityError("Tool", tool.id)
        self._tools[tool.id] = tool
        return tool

    def register_service(self, service: Service) -> Service:
        if service.id in self._services:
            raise DuplicateEntityError("Service", service.id)
        self._services[service.id] = service
        return service

    def register_resource(self, resource: Resource) -> Resource:
        if resource.id in self._resources:
            raise DuplicateEntityError("Resource", resource.id)
        self._resources[resource.id] = resource
        return resource

    def create_relationship(self, relationship: Relationship) -> Relationship:
        """Create a directed relationship between two registered entities."""
        # Validate both endpoints exist
        if not self._entity_exists(relationship.source_id):
            raise EntityNotFoundError("Entity", relationship.source_id)
        if not self._entity_exists(relationship.target_id):
            raise EntityNotFoundError("Entity", relationship.target_id)
        if relationship.id in self._relationships:
            raise DuplicateEntityError("Relationship", relationship.id)
        self._relationships[relationship.id] = relationship
        return relationship

    # ── Retrieval ─────────────────────────────────

    def get_agent(self, agent_id: str) -> Agent:
        if agent_id not in self._agents:
            raise EntityNotFoundError("Agent", agent_id)
        return self._agents[agent_id]

    def get_tool(self, tool_id: str) -> Tool:
        if tool_id not in self._tools:
            raise EntityNotFoundError("Tool", tool_id)
        return self._tools[tool_id]

    def get_service(self, service_id: str) -> Service:
        if service_id not in self._services:
            raise EntityNotFoundError("Service", service_id)
        return self._services[service_id]

    def get_resource(self, resource_id: str) -> Resource:
        if resource_id not in self._resources:
            raise EntityNotFoundError("Resource", resource_id)
        return self._resources[resource_id]

    def get_entity(self, entity_id: str) -> Agent | Tool | Service | Resource:
        """Retrieve any entity by ID, regardless of type."""
        if entity_id in self._agents:
            return self._agents[entity_id]
        if entity_id in self._tools:
            return self._tools[entity_id]
        if entity_id in self._services:
            return self._services[entity_id]
        if entity_id in self._resources:
            return self._resources[entity_id]
        raise EntityNotFoundError("Entity", entity_id)

    def get_node_type(self, entity_id: str) -> NodeType:
        """Determine the NodeType for a registered entity."""
        if entity_id in self._agents:
            return NodeType.AGENT
        if entity_id in self._tools:
            return NodeType.TOOL
        if entity_id in self._services:
            return NodeType.SERVICE
        if entity_id in self._resources:
            return NodeType.RESOURCE
        raise EntityNotFoundError("Entity", entity_id)

    # ── Listing ───────────────────────────────────

    @property
    def agents(self) -> list[Agent]:
        return list(self._agents.values())

    @property
    def tools(self) -> list[Tool]:
        return list(self._tools.values())

    @property
    def services(self) -> list[Service]:
        return list(self._services.values())

    @property
    def resources(self) -> list[Resource]:
        return list(self._resources.values())

    @property
    def relationships(self) -> list[Relationship]:
        return list(self._relationships.values())

    @property
    def events(self) -> list[RuntimeEvent]:
        return list(self._events)

    # ── Event Generation ──────────────────────────

    def emit_event(
        self,
        source_id: str,
        target_id: str,
        action: str,
        *,
        permission: str | None = None,
        resource_id: str | None = None,
        parameters: dict | None = None,
        context: dict | None = None,
    ) -> RuntimeEvent:
        """Create and record a RuntimeEvent between two registered entities.

        Uses the simulation clock for deterministic timestamps.
        Validates that source and target exist and resolves their NodeTypes.
        """
        source_type = self.get_node_type(source_id)
        target_type = self.get_node_type(target_id)

        event = RuntimeEvent(
            event_id=str(uuid4()),
            timestamp=self._tick(),
            source_id=source_id,
            target_id=target_id,
            source_type=source_type,
            target_type=target_type,
            action=action,
            permission=permission,
            resource_id=resource_id,
            parameters=parameters or {},
            status=EventStatus.PENDING,
            context=context or {},
        )
        self._events.append(event)
        return event

    # ── Reset ─────────────────────────────────────

    def reset(self) -> None:
        """Clear all entities, relationships, and events. Reset the clock."""
        self._agents.clear()
        self._tools.clear()
        self._services.clear()
        self._resources.clear()
        self._relationships.clear()
        self._events.clear()
        self.reset_clock()

    # ── Internal ──────────────────────────────────

    def _entity_exists(self, entity_id: str) -> bool:
        return (
            entity_id in self._agents
            or entity_id in self._tools
            or entity_id in self._services
            or entity_id in self._resources
        )
