"""
CyberSentinel — Security Graph Engine

NetworkX MultiDiGraph-based security graph that represents the simulated
multi-agent environment.

Three kinds of information are stored:
  1. Entities (nodes): agents, tools, services, resources
  2. Configured relationships (edges): explicit topology from Phase 2
  3. Observed interactions (edges): runtime events from Phase 3

Design decisions:
  - MultiDiGraph: supports directed edges, multiple edges between same nodes
  - Stable edge keys: 'relationship:<id>' and 'event:<id>' for deduplication
  - Configured vs observed edges are structurally distinct
  - No security intelligence (detection, risk, blast-radius, containment)

Separation of concerns:
  - The graph answers: "What entities exist and how are they connected?"
  - It does NOT answer: "Is this malicious?" or "What is the risk?"
"""

from datetime import datetime
import networkx as nx

from app.common.enums import (
    NodeType, RelationshipType, EdgeKind, EventStatus,
)
from app.common.errors import (
    EntityNotFoundError, DuplicateEntityError, GraphError,
)
from app.models.agent import Agent
from app.models.tool import Tool
from app.models.service import Service
from app.models.resource import Resource
from app.models.relationship import Relationship
from app.models.event import RuntimeEvent


# ── Edge Key Prefixes ────────────────────────────

RELATIONSHIP_KEY_PREFIX = "relationship:"
EVENT_KEY_PREFIX = "event:"


def _relationship_key(relationship_id: str) -> str:
    return f"{RELATIONSHIP_KEY_PREFIX}{relationship_id}"


def _event_key(event_id: str) -> str:
    return f"{EVENT_KEY_PREFIX}{event_id}"


# ── Node Attribute Extraction ────────────────────

def _node_attrs_from_agent(agent: Agent) -> dict:
    return {
        "node_id": agent.id,
        "node_type": NodeType.AGENT,
        "name": agent.name,
        "status": agent.status.value,
        "trust_score": agent.trust_score,
        "capabilities": list(agent.capabilities),
        "agent_type": agent.type.value,
    }


def _node_attrs_from_tool(tool: Tool) -> dict:
    return {
        "node_id": tool.id,
        "node_type": NodeType.TOOL,
        "name": tool.name,
        "status": tool.status.value,
        "sensitivity": tool.sensitivity,
        "tool_type": tool.tool_type,
        "capabilities": list(tool.capabilities),
    }


def _node_attrs_from_service(service: Service) -> dict:
    return {
        "node_id": service.id,
        "node_type": NodeType.SERVICE,
        "name": service.name,
        "status": service.status.value,
        "sensitivity": service.sensitivity,
        "service_type": service.service_type,
    }


def _node_attrs_from_resource(resource: Resource) -> dict:
    return {
        "node_id": resource.id,
        "node_type": NodeType.RESOURCE,
        "name": resource.name,
        "status": resource.status.value,
        "sensitivity": resource.sensitivity,
        "resource_type": resource.resource_type,
        "permissions": list(resource.permissions),
    }


def _entity_to_attrs(entity: Agent | Tool | Service | Resource) -> dict:
    """Convert any entity to graph node attributes."""
    if isinstance(entity, Agent):
        return _node_attrs_from_agent(entity)
    elif isinstance(entity, Tool):
        return _node_attrs_from_tool(entity)
    elif isinstance(entity, Service):
        return _node_attrs_from_service(entity)
    elif isinstance(entity, Resource):
        return _node_attrs_from_resource(entity)
    else:
        raise GraphError(f"Unknown entity type: {type(entity)}")


def _entity_node_type(entity: Agent | Tool | Service | Resource) -> NodeType:
    """Determine NodeType from an entity instance."""
    if isinstance(entity, Agent):
        return NodeType.AGENT
    elif isinstance(entity, Tool):
        return NodeType.TOOL
    elif isinstance(entity, Service):
        return NodeType.SERVICE
    elif isinstance(entity, Resource):
        return NodeType.RESOURCE
    else:
        raise GraphError(f"Unknown entity type: {type(entity)}")


# ── Security Graph ───────────────────────────────

class SecurityGraph:
    """NetworkX MultiDiGraph-based security graph.

    Maintains a projection of the simulated environment:
    - Nodes represent entities (agents, tools, services, resources)
    - CONFIGURED_RELATIONSHIP edges represent the defined topology
    - OBSERVED_INTERACTION edges represent runtime events

    Thread safety: Not thread-safe. All operations are synchronous.
    """

    def __init__(self):
        self._graph: nx.MultiDiGraph = nx.MultiDiGraph()

    @property
    def nx_graph(self) -> nx.MultiDiGraph:
        """Return the underlying NetworkX MultiDiGraph instance."""
        return self._graph

    # ══════════════════════════════════════════════
    # NODE OPERATIONS
    # ══════════════════════════════════════════════

    def add_node(self, entity: Agent | Tool | Service | Resource) -> None:
        """Add an entity as a graph node.

        Raises:
            DuplicateEntityError: If a node with the same ID already exists.
        """
        if self._graph.has_node(entity.id):
            raise DuplicateEntityError("GraphNode", entity.id)
        attrs = _entity_to_attrs(entity)
        self._graph.add_node(entity.id, **attrs)

    def update_node(self, entity: Agent | Tool | Service | Resource) -> None:
        """Update an existing graph node's attributes.

        Raises:
            EntityNotFoundError: If the node does not exist.
            GraphError: If the update would change the node type.
        """
        if not self._graph.has_node(entity.id):
            raise EntityNotFoundError("GraphNode", entity.id)
        existing_type = self._graph.nodes[entity.id].get("node_type")
        new_type = _entity_node_type(entity)
        if existing_type != new_type:
            raise GraphError(
                f"Cannot change node type of '{entity.id}' "
                f"from {existing_type} to {new_type}"
            )
        attrs = _entity_to_attrs(entity)
        self._graph.nodes[entity.id].update(attrs)

    def remove_node(self, node_id: str) -> None:
        """Remove a node and all its attached edges from the graph.

        This removes graph edges but does NOT delete historical events
        from the Phase 3 EventStore.

        Raises:
            EntityNotFoundError: If the node does not exist.
        """
        if not self._graph.has_node(node_id):
            raise EntityNotFoundError("GraphNode", node_id)
        self._graph.remove_node(node_id)

    def get_node(self, node_id: str) -> dict:
        """Retrieve a node's attributes.

        Raises:
            EntityNotFoundError: If the node does not exist.
        """
        if not self._graph.has_node(node_id):
            raise EntityNotFoundError("GraphNode", node_id)
        return dict(self._graph.nodes[node_id])

    def has_node(self, node_id: str) -> bool:
        return self._graph.has_node(node_id)

    def list_nodes(self, node_type: NodeType | None = None) -> list[dict]:
        """List all nodes, optionally filtered by NodeType."""
        nodes = []
        for nid, attrs in self._graph.nodes(data=True):
            if node_type is None or attrs.get("node_type") == node_type:
                nodes.append(dict(attrs))
        return nodes

    @property
    def node_count(self) -> int:
        return self._graph.number_of_nodes()

    # ══════════════════════════════════════════════
    # CONFIGURED RELATIONSHIP OPERATIONS
    # ══════════════════════════════════════════════

    def add_configured_relationship(self, relationship: Relationship) -> None:
        """Add a configured relationship as a directed edge.

        Edge key: 'relationship:<relationship_id>'

        Raises:
            EntityNotFoundError: If source or target node does not exist.
            DuplicateEntityError: If this relationship is already in the graph.
        """
        if not self._graph.has_node(relationship.source_id):
            raise EntityNotFoundError("GraphNode", relationship.source_id)
        if not self._graph.has_node(relationship.target_id):
            raise EntityNotFoundError("GraphNode", relationship.target_id)

        key = _relationship_key(relationship.id)
        if self._graph.has_edge(relationship.source_id, relationship.target_id, key=key):
            raise DuplicateEntityError("ConfiguredRelationship", relationship.id)

        self._graph.add_edge(
            relationship.source_id,
            relationship.target_id,
            key=key,
            edge_kind=EdgeKind.CONFIGURED_RELATIONSHIP,
            relationship_id=relationship.id,
            relationship_type=relationship.relationship_type.value,
            permissions=list(relationship.permissions),
            risk=relationship.risk,
            enabled=relationship.enabled,
            timestamp=relationship.timestamp.isoformat(),
        )

    def update_configured_relationship(self, relationship: Relationship) -> None:
        """Update an existing configured relationship edge.

        Raises:
            GraphError: If the relationship edge does not exist.
        """
        key = _relationship_key(relationship.id)
        if not self._graph.has_edge(relationship.source_id, relationship.target_id, key=key):
            raise GraphError(f"Configured relationship '{relationship.id}' not found in graph")

        edge_data = self._graph[relationship.source_id][relationship.target_id][key]
        edge_data.update({
            "relationship_type": relationship.relationship_type.value,
            "permissions": list(relationship.permissions),
            "risk": relationship.risk,
            "enabled": relationship.enabled,
            "timestamp": relationship.timestamp.isoformat(),
        })

    def enable_configured_relationship(self, relationship_id: str) -> None:
        """Set enabled=True on a configured relationship edge."""
        self._set_relationship_enabled(relationship_id, True)

    def disable_configured_relationship(self, relationship_id: str) -> None:
        """Set enabled=False on a configured relationship edge."""
        self._set_relationship_enabled(relationship_id, False)

    def remove_configured_relationship(self, relationship_id: str) -> None:
        """Remove a configured relationship edge without affecting observed events.

        Raises:
            GraphError: If the relationship edge does not exist.
        """
        key = _relationship_key(relationship_id)
        for u, v, k in list(self._graph.edges(keys=True)):
            if k == key:
                self._graph.remove_edge(u, v, key=key)
                return
        raise GraphError(f"Configured relationship '{relationship_id}' not found in graph")

    def get_configured_relationships(
        self,
        source_id: str | None = None,
        target_id: str | None = None,
    ) -> list[dict]:
        """Get configured relationship edges, optionally filtered by source/target."""
        results = []
        for u, v, k, data in self._graph.edges(keys=True, data=True):
            if data.get("edge_kind") != EdgeKind.CONFIGURED_RELATIONSHIP:
                continue
            if source_id is not None and u != source_id:
                continue
            if target_id is not None and v != target_id:
                continue
            results.append({"source_id": u, "target_id": v, "key": k, **data})
        return results

    def has_configured_relationship(self, relationship_id: str) -> bool:
        key = _relationship_key(relationship_id)
        for _, _, k in self._graph.edges(keys=True):
            if k == key:
                return True
        return False

    # ══════════════════════════════════════════════
    # OBSERVED INTERACTION OPERATIONS
    # ══════════════════════════════════════════════

    def observe_event(self, event: RuntimeEvent) -> None:
        """Record a runtime event as an observed interaction edge.

        Edge key: 'event:<event_id>'

        Idempotent: re-processing the same event_id is a no-op.

        Validates:
          - Source node exists
          - Target node exists
          - Source type matches graph node type
          - Target type matches graph node type

        Does NOT change event status (PENDING stays PENDING).

        Raises:
            EntityNotFoundError: If source or target node does not exist.
            GraphError: If source/target types are inconsistent.
        """
        key = _event_key(event.event_id)

        # Idempotent: skip if already recorded
        if self._graph.has_edge(event.source_id, event.target_id, key=key):
            return

        # Validate source
        if not self._graph.has_node(event.source_id):
            raise EntityNotFoundError("GraphNode", event.source_id)
        source_attrs = self._graph.nodes[event.source_id]
        if source_attrs.get("node_type") != event.source_type:
            raise GraphError(
                f"Source type mismatch for event '{event.event_id}': "
                f"graph has {source_attrs.get('node_type')}, "
                f"event says {event.source_type}"
            )

        # Validate target
        if not self._graph.has_node(event.target_id):
            raise EntityNotFoundError("GraphNode", event.target_id)
        target_attrs = self._graph.nodes[event.target_id]
        if target_attrs.get("node_type") != event.target_type:
            raise GraphError(
                f"Target type mismatch for event '{event.event_id}': "
                f"graph has {target_attrs.get('node_type')}, "
                f"event says {event.target_type}"
            )

        self._graph.add_edge(
            event.source_id,
            event.target_id,
            key=key,
            edge_kind=EdgeKind.OBSERVED_INTERACTION,
            event_id=event.event_id,
            action=event.action,
            permission=event.permission,
            resource_id=event.resource_id,
            timestamp=event.timestamp.isoformat(),
            status=event.status.value,
            source_type=event.source_type.value,
            target_type=event.target_type.value,
        )

    def get_observed_interactions(
        self,
        source_id: str | None = None,
        target_id: str | None = None,
    ) -> list[dict]:
        """Get observed interaction edges, optionally filtered."""
        results = []
        for u, v, k, data in self._graph.edges(keys=True, data=True):
            if data.get("edge_kind") != EdgeKind.OBSERVED_INTERACTION:
                continue
            if source_id is not None and u != source_id:
                continue
            if target_id is not None and v != target_id:
                continue
            results.append({"source_id": u, "target_id": v, "key": k, **data})
        return results

    def has_observed_interaction(self, event_id: str) -> bool:
        key = _event_key(event_id)
        for _, _, k in self._graph.edges(keys=True):
            if k == key:
                return True
        return False

    # ══════════════════════════════════════════════
    # GRAPH QUERIES
    # ══════════════════════════════════════════════

    def get_neighbors(
        self,
        node_id: str,
        direction: str = "out",
        edge_kind: EdgeKind | None = None,
    ) -> list[str]:
        """Get neighbor node IDs.

        Args:
            node_id: The node to query.
            direction: 'out' (successors), 'in' (predecessors), 'both'.
            edge_kind: Filter by edge kind (None = all edges).

        Raises:
            EntityNotFoundError: If the node does not exist.
        """
        if not self._graph.has_node(node_id):
            raise EntityNotFoundError("GraphNode", node_id)

        neighbors = set()

        if direction in ("out", "both"):
            for _, v, data in self._graph.out_edges(node_id, data=True):
                if edge_kind is None or data.get("edge_kind") == edge_kind:
                    neighbors.add(v)

        if direction in ("in", "both"):
            for u, _, data in self._graph.in_edges(node_id, data=True):
                if edge_kind is None or data.get("edge_kind") == edge_kind:
                    neighbors.add(u)

        return sorted(neighbors)

    def get_edges_between(
        self,
        source_id: str,
        target_id: str,
        edge_kind: EdgeKind | None = None,
    ) -> list[dict]:
        """Get all edges between two specific nodes."""
        if not self._graph.has_node(source_id) or not self._graph.has_node(target_id):
            return []

        results = []
        if self._graph.has_edge(source_id, target_id):
            for key, data in self._graph[source_id][target_id].items():
                if edge_kind is None or data.get("edge_kind") == edge_kind:
                    results.append({
                        "source_id": source_id,
                        "target_id": target_id,
                        "key": key,
                        **data,
                    })
        return results

    @property
    def edge_count(self) -> int:
        return self._graph.number_of_edges()

    # ══════════════════════════════════════════════
    # SNAPSHOT
    # ══════════════════════════════════════════════

    def get_graph_snapshot(self) -> dict:
        """Produce a JSON-serializable snapshot of the graph.

        Returns a dict containing:
          - nodes: list of node attribute dicts
          - edges: list of edge attribute dicts
          - statistics: node/edge counts by type
        """
        nodes = []
        for nid in sorted(self._graph.nodes()):
            attrs = dict(self._graph.nodes[nid])
            # Convert NodeType enum to string for serialization
            if "node_type" in attrs and hasattr(attrs["node_type"], "value"):
                attrs["node_type"] = attrs["node_type"].value
            nodes.append(attrs)

        edges = []
        for u, v, k in sorted(self._graph.edges(keys=True)):
            data = dict(self._graph[u][v][k])
            if "edge_kind" in data and hasattr(data["edge_kind"], "value"):
                data["edge_kind"] = data["edge_kind"].value
            edges.append({
                "source_id": u,
                "target_id": v,
                "key": k,
                **data,
            })

        # Statistics
        node_type_counts: dict[str, int] = {}
        for _, attrs in self._graph.nodes(data=True):
            nt = attrs.get("node_type")
            nt_val = str(getattr(nt, "value", nt))
            node_type_counts[nt_val] = node_type_counts.get(nt_val, 0) + 1

        edge_kind_counts: dict[str, int] = {}
        for _, _, data in self._graph.edges(data=True):
            ek = data.get("edge_kind")
            ek_val = str(getattr(ek, "value", ek))
            edge_kind_counts[ek_val] = edge_kind_counts.get(ek_val, 0) + 1

        return {
            "nodes": nodes,
            "edges": edges,
            "statistics": {
                "total_nodes": self._graph.number_of_nodes(),
                "total_edges": self._graph.number_of_edges(),
                "node_types": node_type_counts,
                "edge_kinds": edge_kind_counts,
            },
        }

    # ══════════════════════════════════════════════
    # VALIDATION
    # ══════════════════════════════════════════════

    def validate_graph(self) -> list[dict]:
        """Validate graph structural consistency.

        Returns a list of validation issues. An empty list means the
        graph is structurally valid.

        Checks:
          - Nodes have required attributes (node_id, node_type, name)
          - Node types are valid NodeType enum values
          - Edge source/target nodes exist
          - Edge kinds are valid EdgeKind values
          - Configured relationship edges have relationship_id
          - Observed interaction edges have event_id
          - No duplicate edge keys

        Does NOT check for security threats — a valid graph can
        contain suspicious behavior.
        """
        issues = []

        # Node validation
        for nid, attrs in self._graph.nodes(data=True):
            if "node_type" not in attrs:
                issues.append({
                    "type": "MISSING_NODE_TYPE",
                    "node_id": nid,
                    "message": f"Node '{nid}' is missing node_type attribute",
                })
            elif attrs["node_type"] not in NodeType:
                issues.append({
                    "type": "INVALID_NODE_TYPE",
                    "node_id": nid,
                    "message": f"Node '{nid}' has invalid node_type: {attrs['node_type']}",
                })

            if "name" not in attrs:
                issues.append({
                    "type": "MISSING_NAME",
                    "node_id": nid,
                    "message": f"Node '{nid}' is missing name attribute",
                })

        # Edge validation
        seen_keys = set()
        for u, v, k, data in self._graph.edges(keys=True, data=True):
            # Check endpoints exist (should always be true in NetworkX)
            if not self._graph.has_node(u):
                issues.append({
                    "type": "MISSING_SOURCE_NODE",
                    "edge_key": k,
                    "message": f"Edge '{k}' references missing source node '{u}'",
                })
            if not self._graph.has_node(v):
                issues.append({
                    "type": "MISSING_TARGET_NODE",
                    "edge_key": k,
                    "message": f"Edge '{k}' references missing target node '{v}'",
                })

            # Check edge kind
            edge_kind = data.get("edge_kind")
            if edge_kind is None:
                issues.append({
                    "type": "MISSING_EDGE_KIND",
                    "edge_key": k,
                    "message": f"Edge '{k}' is missing edge_kind attribute",
                })
            elif edge_kind not in EdgeKind:
                issues.append({
                    "type": "INVALID_EDGE_KIND",
                    "edge_key": k,
                    "message": f"Edge '{k}' has invalid edge_kind: {edge_kind}",
                })

            # Kind-specific validation
            if edge_kind == EdgeKind.CONFIGURED_RELATIONSHIP:
                if "relationship_id" not in data:
                    issues.append({
                        "type": "MISSING_RELATIONSHIP_ID",
                        "edge_key": k,
                        "message": f"Configured relationship edge '{k}' missing relationship_id",
                    })
            elif edge_kind == EdgeKind.OBSERVED_INTERACTION:
                if "event_id" not in data:
                    issues.append({
                        "type": "MISSING_EVENT_ID",
                        "edge_key": k,
                        "message": f"Observed interaction edge '{k}' missing event_id",
                    })

            # Duplicate key detection
            full_key = (u, v, k)
            if full_key in seen_keys:
                issues.append({
                    "type": "DUPLICATE_EDGE_KEY",
                    "edge_key": k,
                    "message": f"Duplicate edge key '{k}' between {u} and {v}",
                })
            seen_keys.add(full_key)

        return issues

    # ══════════════════════════════════════════════
    # REBUILD / RESET
    # ══════════════════════════════════════════════

    def reset(self) -> None:
        """Clear the entire graph. Does NOT clear the Phase 3 EventStore."""
        self._graph.clear()

    @property
    def raw_graph(self) -> nx.MultiDiGraph:
        """Access the underlying NetworkX graph (for advanced queries).

        Use with care — direct mutations bypass validation.
        """
        return self._graph

    # ── Internal ─────────────────────────────────

    def _set_relationship_enabled(self, relationship_id: str, enabled: bool) -> None:
        key = _relationship_key(relationship_id)
        for u, v, k in self._graph.edges(keys=True):
            if k == key:
                self._graph[u][v][k]["enabled"] = enabled
                return
        raise GraphError(f"Configured relationship '{relationship_id}' not found in graph")
