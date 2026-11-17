# CyberSentinel — Attack Propagation Analysis Engine
## Phase 8 Architecture and Technical Specification

---

## 1. Executive Summary and Role

The **Attack Propagation Analysis Engine** investigates how suspicious activity and potential threats could propagate across a multi-agent system's graph topology. Built as Phase 8 of CyberSentinel, it transforms localized runtime alerts and graph structures into clear, explainable attack trajectories, reachability assessments, sensitive asset exposures, and affected subgraph boundaries.

The engine answers:
> **"If this agent or entity is compromised or displaying anomalous behavior, what nodes can it reach, what attack paths could it traverse, what sensitive targets are exposed, and what is the full affected subgraph?"**

Key Architectural Guarantees:
- **Strictly Read-Only / Zero Side-Effects**: Propagation analysis traverses the graph structure without modifying nodes, edges, simulation states, runtime events, baseline profiles, or authorization results.
- **Topological Determinism**: All traversal orders, path IDs, and target lists are deterministically sorted.
- **Cycle Prevention**: Depth-first and breadth-first algorithms track visited nodes along active traversal branches to prevent infinite recursion on cyclic graphs.
- **Separation of Modes**: Clear operational distinction between prospective architectural paths (`POTENTIAL`) and verified runtime telemetry (`OBSERVED`).
- **Phase Boundary Integrity**: In accordance with the project architecture, propagation analysis discovers structural paths and sets `risk = 0.0`. Numeric risk scoring belongs strictly to Phase 9.

---

## 2. Pipeline Architecture

```
Simulated Multi-Agent Environment
        ↓
Runtime Monitor & Event Ingestion (Phase 3)
        ↓
Dynamic Security Graph (Phase 4) + Behavior Baseline (Phase 5) + Authorization (Phase 6)
        ↓
Rule-Based Threat Detection (Phase 7) ──► SecuritySignal
                                               │
                                               ▼
                              ┌─────────────────────────────────┐
                              │  Phase 8 — Propagation Engine   │
                              │       (PropagationEngine)       │
                              └────────────────┬────────────────┘
                                               │
                       ┌───────────────────────┼───────────────────────┐
                       ▼                       ▼                       ▼
              ┌──────────────────┐    ┌──────────────────┐    ┌──────────────────┐
              │  Mode A:         │    │  Mode B:         │    │ Sensitive Target │
              │  POTENTIAL Paths │    │  OBSERVED Paths  │    │ Identification   │
              └────────┬─────────┘    └────────┬─────────┘    └────────┬─────────┘
                       │                       │                       │
                       └───────────────────────┼───────────────────────┘
                                               │
                                               ▼
                                      PropagationResult
                                  - paths: list[AttackPath]
                                  - reachable_nodes: list[str]
                                  - sensitive_targets: list[dict]
                                  - affected_subgraph: dict
                                  - max_depth: int
                                  - is_truncated: bool
                                               │
                                               ▼
                                 Phase 9 — Risk Assessment (planned)
```

---

## 3. Analysis Traversal Modes

The engine provides two distinct traversal modes that prevent conflation between prospective security policy and observed behavior:

| Mode | Edge Kind Traversed | Filter Criteria | Purpose |
|---|---|---|---|
| **`POTENTIAL`** *(default)* | `CONFIGURED_RELATIONSHIP` | `enabled is True` | Evaluates where an attack *could* propagate based on established permissions, delegations, and access relationships. Disabled edges are ignored. |
| **`OBSERVED`** *(forensic)* | `OBSERVED_INTERACTION` | All recorded interaction edges | Evaluates where an attack *actually* propagated during runtime execution based on ingested telemetry events. |

Edges are identified and differentiated by structured keys:
- Configured edges: `relationship:<id>`
- Observed edges: `event:<id>`

Parallel edges between the same node pair (e.g. multiple distinct configured relationships or repeated interactions) are preserved and explored as separate paths.

---

## 4. Core Propagation Capabilities

### 4.1 Path Discovery (`find_attack_paths`)
- **Signature**:
  ```python
  def find_attack_paths(
      source_id: str,
      target_id: str | None = None,
      mode: PropagationMode | None = None,
      max_depth: int | None = None,
      max_paths: int | None = None,
  ) -> tuple[list[AttackPath], bool]
  ```
- Uses depth-first search (DFS) with per-branch cycle prevention (`visited_nodes_in_branch`).
- If `target_id` is omitted, discovers all paths from `source_id` to all reachable nodes within `max_depth`.
- Discovered paths are sorted deterministically: `depth ASC`, `target_id ASC`, `edges ASC`.
- Yields a tuple `(paths, is_truncated)`. When discovered paths reach `max_paths`, search terminates safely and sets `is_truncated = True`.

### 4.2 Reachable Nodes (`find_reachable_nodes`)
- **Signature**:
  ```python
  def find_reachable_nodes(
      source_id: str,
      mode: PropagationMode | None = None,
      max_depth: int | None = None,
      include_source: bool = False,
  ) -> list[str]
  ```
- Uses breadth-first search (BFS) over traversable edges.
- Returns all uniquely reachable node identifiers within `max_depth`, sorted alphabetically.

### 4.3 Sensitive Target Identification (`find_sensitive_targets`)
- **Signature**:
  ```python
  def find_sensitive_targets(
      source_id: str,
      mode: PropagationMode | None = None,
      max_depth: int | None = None,
  ) -> list[dict[str, Any]]
  ```
- Identifies all reachable nodes whose `sensitivity >= config.sensitive_threshold` (default `80`).
- Each entry contains: `node_id`, `node_type`, `name`, `sensitivity`, and `shortest_depth`.
- Returns results deterministically sorted by `sensitivity DESC`, `shortest_depth ASC`, `node_id ASC`.

### 4.4 Propagation Depth (`calculate_propagation_depth`)
- **Signature**:
  ```python
  def calculate_propagation_depth(
      source_id: str,
      target_id: str | None = None,
      mode: PropagationMode | None = None,
      max_depth: int | None = None,
  ) -> int
  ```
- **Depth Convention**: Edge-count convention:
  - Direct connection (1 edge): depth = 1.
  - Two hops (2 consecutive edges): depth = 2.
  - Three hops: depth = 3.
  - Unreachable / isolated / target == source: depth = 0.
- When `target_id` is `None`, returns the maximum shortest-path depth across all reachable nodes.

### 4.5 Affected Subgraph (`identify_affected_subgraph`)
- **Signature**:
  ```python
  def identify_affected_subgraph(
      source_id: str,
      mode: PropagationMode | None = None,
      max_depth: int | None = None,
  ) -> dict[str, Any]
  ```
- Extracts a complete, self-contained JSON-serializable subgraph representing the blast perimeter.
- Contains:
  - `source_id`: Source entity ID.
  - `mode`: Traversal mode string.
  - `nodes`: List of node attribute dictionaries for all affected nodes (including source).
  - `edges`: List of traversable edges connecting affected nodes, including attributes.
  - `statistics`: `total_nodes`, `total_edges`, `max_depth`.

### 4.6 Orchestration & Convenience Methods
- `analyze(request: PropagationRequest) -> PropagationResult`: High-level entry point validating constraints, executing path discovery, reachable node resolution, sensitive target identification, and subgraph extraction.
- `analyze_signal(signal: SecuritySignal, ...) -> PropagationResult`: Convenience method binding the signal's source entity to an attack propagation analysis.
- `analyze_event(event: RuntimeEvent, ...) -> PropagationResult`: Convenience method initiating propagation analysis from a runtime event's source entity.

---

## 5. Domain Models and Contracts

### 5.1 Configuration (`PropagationConfig`)
Located in `app/propagation/config.py`:
- `max_depth: int = 5` (1 to 20)
- `max_paths: int = 50` (1 to 500)
- `sensitive_threshold: int = 80` (0 to 100)
- `default_mode: PropagationMode = PropagationMode.POTENTIAL`

### 5.2 Request & Result Models (`PropagationRequest`, `PropagationResult`)
Located in `app/propagation/models.py`:
- `PropagationRequest`: Captures `source_id`, optional `target_id`, optional `signal` or `event`, traversal mode override, and depth/path limits.
- `PropagationResult`: Carries discovered `paths: list[AttackPath]`, `reachable_nodes`, `sensitive_targets`, `max_depth`, `affected_nodes`, `affected_edges`, `is_truncated`, and supporting evidence.
- `AttackPath`: Standard domain contract (`app/models/attack_path.py`), containing:
  - `path_id`: Deterministic hash `path:<source>:<target>:<edge_hash>`.
  - `nodes`: Sequential list of node IDs.
  - `edges`: Sequential list of edge keys traversed.
  - `depth`: Number of traversed edges.
  - `sensitive_targets`: Sensitive node IDs found along the path.
  - `risk`: Preserved at neutral default `0.0` (evaluated in Phase 9).

---

## 6. Default Multi-Agent Topology Walkthrough

In CyberSentinel's baseline multi-agent environment (4 agents, 4 tools, 3 services, 3 resources):

```
agent-planner (trust 80)
   ├──► agent-research (trust 60)
   │       └──► tool-search
   │               └──► service-knowledge-api (sens 30)
   │                       └──► resource-knowledge-db (sens 40)
   ├──► agent-analysis (trust 70)
   │       └──► tool-analysis
   └──► agent-finance (trust 90)
           └──► service-finance-api (sens 80, SENSITIVE)
                   └──► resource-financial-db (sens 95, SENSITIVE)

[Isolated / Unconnected by default]
resource-credential-store (sens 100, SENSITIVE)
```

### Analysis Traversal Insights:
1. **From `agent-planner`**:
   - Reachable nodes: 8 downstream entities.
   - Discovered sensitive targets:
     - `service-finance-api` (depth 2, sensitivity 80)
     - `resource-financial-db` (depth 3, sensitivity 95)
   - Maximum depth: 3 hops.
2. **From `agent-finance`**:
   - Reachable nodes: `service-finance-api` (depth 1), `resource-financial-db` (depth 2).
   - Sensitive targets: both reached.
3. **From `agent-research`**:
   - Reachable nodes: `tool-search` (depth 1), `service-knowledge-api` (depth 2), `resource-knowledge-db` (depth 3).
   - Sensitive targets: none (`0` sensitive targets, highest sensitivity is 40).
4. **Target `resource-credential-store`**:
   - Sensitivity 100.
   - Has no incoming configured edges in default topology; depth = 0 and paths = [] from all entities.

---

## 7. Verification and Testing

The Phase 8 test suite (`tests/unit/test_propagation.py`) provides exhaustive verification across 34 test cases:

```powershell
python -m pytest tests/unit/test_propagation.py -v --tb=short
```

### Test Coverage Breakdown:
1. **Config & Input Validation (6 tests)**: Default configurations, unknown entity rejection (`EntityNotFoundError`), limit bounds, identical source/target handling.
2. **Directed Path Discovery (8 tests)**: Single-hop direct paths, 3-hop multi-hop paths, reverse direction verification (directed edges cannot be traversed backwards), unreachable targets, isolated nodes, disabled relationship filtering, cycle prevention without repeating nodes, and parallel edge discrimination.
3. **Edge Kind Separation (3 tests)**: Complete isolation between `POTENTIAL` and `OBSERVED` modes, verified edge key integrity (`relationship:` vs `event:`).
4. **Propagation Depth (4 tests)**: Depth equals edge-count convention, multi-hop verification, maximum reachable depth, and unreachable depth = 0.
5. **Sensitive Targets (4 tests)**: Threshold-based filtering, planner reachability, finance reachability, research lack of sensitive targets, and path annotations.
6. **Bounded Traversal & Determinism (3 tests)**: Strict `max_depth` pruning, `max_paths` truncation with flag assertion, and deterministic ordering across repeated runs.
7. **Affected Subgraph (1 test)**: Self-contained structural dictionary extraction, statistics validation.
8. **High-Level Integration & Serialization (4 tests)**: Full `PropagationRequest` lifecycle, `analyze_signal`, `analyze_event`, and Pydantic JSON/dict serialization.
9. **Immutability & Zero Side-Effects (1 test)**: Verification that simulation environment and security graph node/edge counts remain completely unaltered before and after extensive analysis.

---

## 8. Summary of Completed Phases

| Phase | Component | Tests Passing | Status |
|---|---|---:|:---:|
| Phase 1 | Domain Models and Contracts | 128 | Complete |
| Phase 2 | Simulated Environment & Scenarios | 84 | Complete |
| Phase 3 | Runtime Monitoring & Ingestion | 75 | Complete |
| Phase 4 | Dynamic Security Graph | 90 | Complete |
| Phase 5 | Normal-Behavior Baseline | 56 | Complete |
| Phase 6 | Authorization & Policy Engine | 32 | Complete |
| Phase 7 | Rule-Based Threat Detection | 33 | Complete |
| **Phase 8** | **Attack Propagation Analysis** | **34** | **Complete** |
| **Total** | **Full CyberSentinel Test Suite** | **532** | **All Passing** |
