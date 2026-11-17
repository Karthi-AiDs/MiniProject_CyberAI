# CyberSentinel — Dynamic Security Graph Engine

## Purpose

The security graph provides a structural projection of the simulated environment.
It answers: **"What entities exist and how are they connected?"**

It does NOT answer:
- "Is this malicious?" (Detection Engine)
- "What is the risk?" (Risk Engine)
- "What could be affected?" (Blast Radius Engine)
- "What should we contain?" (Containment Engine)

## Why MultiDiGraph

The graph uses NetworkX `MultiDiGraph` because:

1. **Directed**: Relationships have a source and target (agent → tool, not bidirectional).
2. **Multi-edge**: Multiple edges can exist between the same two nodes — a configured relationship and an observed interaction between the same pair are distinct facts.
3. **Multiple events**: Several runtime events may occur between the same source and target over time (e.g., multiple READ operations).

## Architecture

```
app/graph/
├── __init__.py     # Package exports
├── engine.py       # SecurityGraph (MultiDiGraph wrapper)
└── builder.py      # GraphBuilder (bootstrap + consumer integration)
```

### Data Flow

```
Phase 2 Environment ─── entities + relationships ──→ GraphBuilder.build()
Phase 3 EventStore  ─── existing events ───────────→    ↓
Phase 3 Consumer    ─── new events ────────────────→ SecurityGraph
```

## Node Types and Attributes

All four `NodeType` values are supported:

| NodeType | Source Model | Key Attributes |
|----------|-------------|----------------|
| AGENT | `Agent` | node_id, name, status, trust_score, agent_type, capabilities |
| TOOL | `Tool` | node_id, name, status, sensitivity, tool_type, capabilities |
| SERVICE | `Service` | node_id, name, status, sensitivity, service_type |
| RESOURCE | `Resource` | node_id, name, status, sensitivity, resource_type, permissions |

- The graph node ID matches the entity's `id` field.
- Conflicting duplicate IDs are rejected (`DuplicateEntityError`).
- Node type cannot change after creation.

## Edge Kinds

### `CONFIGURED_RELATIONSHIP`

Represents an explicitly defined relationship from the Phase 2 topology.

```
Edge key: "relationship:<relationship_id>"
```

Attributes:
- `edge_kind`: `EdgeKind.CONFIGURED_RELATIONSHIP`
- `relationship_id`: Original relationship ID
- `relationship_type`: e.g., DELEGATES_TO, INVOKES, ACCESSES
- `permissions`: List of granted permissions
- `risk`: Risk weight (0.0–100.0)
- `enabled`: Whether the relationship is active
- `timestamp`: When the relationship was created

### `OBSERVED_INTERACTION`

Represents a runtime event observed through Phase 3 monitoring.

```
Edge key: "event:<event_id>"
```

Attributes:
- `edge_kind`: `EdgeKind.OBSERVED_INTERACTION`
- `event_id`: Original RuntimeEvent ID
- `action`: What happened (READ, WRITE, INVOKE, MESSAGE)
- `permission`: Permission used, if applicable
- `resource_id`: Resource reference, if applicable
- `timestamp`: Simulation clock timestamp
- `status`: Event status (remains PENDING)
- `source_type`, `target_type`: NodeType of endpoints

### Key Distinction

These two edge kinds represent fundamentally different facts:

- **A configured relationship does NOT prove that an interaction was observed.**
- **An observed interaction does NOT prove that an authorized relationship exists.**

This separation is critical for later threat detection.

## Stable Edge Keys

Edge keys follow a deterministic format:

| Edge Kind | Key Format | Example |
|-----------|-----------|---------|
| Configured | `relationship:<id>` | `relationship:rel-planner-research` |
| Observed | `event:<id>` | `event:550e8400-e29b-...` |

This ensures:
- No accidental overwrites between edge kinds
- Idempotent event processing (same event_id → same key → no duplicate)
- Removing a configured relationship doesn't remove observed events

## Runtime Event Integration

### Event Replay (at bootstrap)

When `GraphBuilder.build()` is called with a monitor, existing events from the
Phase 3 EventStore are replayed into the graph as observed interaction edges.

### Consumer Subscription (for live updates)

The GraphBuilder registers `on_event()` as a consumer with the Phase 3 monitor.
When new events are accepted by the ingestion pipeline, they automatically
appear as observed interaction edges in the graph.

### Deduplication

`observe_event()` is idempotent. If an event with the same `event_id` has
already been recorded, the call is a no-op. This ensures that:
- Replay + consumer doesn't create duplicates
- Rebuild produces the same graph structure

## Graph Operations

### Node Operations

| Method | Description |
|--------|-------------|
| `add_node(entity)` | Add an entity as a graph node |
| `update_node(entity)` | Update an existing node's attributes |
| `remove_node(node_id)` | Remove a node and its edges |
| `get_node(node_id)` | Retrieve node attributes |
| `has_node(node_id)` | Check if a node exists |
| `list_nodes(node_type?)` | List nodes, optionally filtered by type |

### Configured Relationship Operations

| Method | Description |
|--------|-------------|
| `add_configured_relationship(rel)` | Add a relationship as a directed edge |
| `update_configured_relationship(rel)` | Update edge attributes |
| `enable_configured_relationship(id)` | Set enabled=True |
| `disable_configured_relationship(id)` | Set enabled=False |
| `remove_configured_relationship(id)` | Remove the edge (preserves observed events) |
| `get_configured_relationships(src?, tgt?)` | Query relationships |
| `has_configured_relationship(id)` | Check if a relationship exists |

### Observed Interaction Operations

| Method | Description |
|--------|-------------|
| `observe_event(event)` | Record an event as an edge (idempotent) |
| `get_observed_interactions(src?, tgt?)` | Query observed interactions |
| `has_observed_interaction(event_id)` | Check if an event edge exists |

### Graph Queries

| Method | Description |
|--------|-------------|
| `get_neighbors(id, direction, edge_kind?)` | Get neighbor node IDs |
| `get_edges_between(src, tgt, edge_kind?)` | Get all edges between two nodes |
| `get_graph_snapshot()` | JSON-serializable snapshot |
| `validate_graph()` | Structural consistency check |
| `reset()` | Clear the graph |

## Graph Validation

`validate_graph()` checks structural consistency and returns a list of issues:

| Check | Issue Type |
|-------|-----------|
| Node missing `node_type` | `MISSING_NODE_TYPE` |
| Invalid `node_type` value | `INVALID_NODE_TYPE` |
| Node missing `name` | `MISSING_NAME` |
| Edge references missing source | `MISSING_SOURCE_NODE` |
| Edge references missing target | `MISSING_TARGET_NODE` |
| Edge missing `edge_kind` | `MISSING_EDGE_KIND` |
| Invalid `edge_kind` value | `INVALID_EDGE_KIND` |
| Configured edge missing `relationship_id` | `MISSING_RELATIONSHIP_ID` |
| Observed edge missing `event_id` | `MISSING_EVENT_ID` |
| Duplicate edge key | `DUPLICATE_EDGE_KEY` |

An empty list means the graph is structurally valid.

**Validation is separate from threat detection.** A structurally valid graph
can contain suspicious behavior. A suspicious event does not indicate a
structurally invalid graph.

## Graph Snapshot

`get_graph_snapshot()` returns a JSON-serializable dict:

```python
{
    "nodes": [
        {"node_id": "agent-planner", "node_type": "AGENT", "name": "Planner Agent", ...},
        ...
    ],
    "edges": [
        {"source_id": "agent-planner", "target_id": "agent-research",
         "key": "relationship:rel-planner-research",
         "edge_kind": "CONFIGURED_RELATIONSHIP", ...},
        ...
    ],
    "statistics": {
        "total_nodes": 14,
        "total_edges": 24,
        "node_types": {"AGENT": 4, "TOOL": 4, "SERVICE": 3, "RESOURCE": 3},
        "edge_kinds": {"CONFIGURED_RELATIONSHIP": 9, "OBSERVED_INTERACTION": 15}
    }
}
```

Node and edge ordering is stable (sorted by ID/key) for deterministic test comparisons.

## Bootstrap and Rebuild

### Bootstrap (`build()`)

1. Add all agents, tools, services, resources from the environment
2. Add all configured relationships
3. Replay existing events from the EventStore
4. Register as a consumer for future events

### Rebuild (`rebuild()`)

1. Unregister consumer
2. Clear the graph
3. Run `build()` again

Rebuild produces the same graph state when the environment and event history
are unchanged.

## Semantics

### Node removal
Removing a node removes its graph edges (NetworkX behavior), but does NOT
delete historical events from the Phase 3 EventStore.

### Relationship removal
Removing a configured relationship removes only the `relationship:*` edge.
Observed `event:*` edges between the same nodes are preserved.

### Event status
The graph does NOT change event status. PENDING events remain PENDING.
Status transitions belong to later security evaluation phases.

## Known Limitations

1. **In-memory only** — no persistence to SQLite (Phase 15)
2. **No security intelligence** — no detection, risk, blast radius, or containment
3. **No visualization** — PyVis integration deferred to dashboard phase
4. **Synchronous** — all operations are synchronous (sufficient for prototype)

## Future Integration Points

| Consumer | Purpose | Phase |
|----------|---------|-------|
| Threat Detector | Evaluate rules against graph structure | Phase 5 |
| Authorization Engine | Check policies using graph relationships | Phase 6 |
| Propagation Analyzer | Trace paths through the graph | Phase 7 |
| Risk Scorer | Compute risk using graph topology | Phase 8 |
| Blast Radius Estimator | Estimate impact using reachability | Phase 8 |
| Containment Recommender | Find minimum containment boundary | Phase 9 |
