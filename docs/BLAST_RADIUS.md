# CyberSentinel — Blast-Radius Analysis Engine

## Overview & Objective

The **Blast-Radius Analysis Engine** (Phase 10) provides a deterministic, explainable, and reproducible measurement of the potential scope of exposure across the simulated multi-agent environment when one or more entities are suspicious, compromised, or under investigation.

In multi-agent architectures, threats can cascade through tool invocations, agent delegation chains, service APIs, and sensitive data stores. Estimating blast radius answers the critical operational question:

> **"If this entity is compromised, how much of the environment could potentially be impacted or reached?"**

The engine quantifies:
1. **Downstream Reachability:** The exact set of unique downstream entities topologically reachable from the source(s).
2. **Entity Classification:** Affected entities categorized by type (`AGENT`, `TOOL`, `SERVICE`, `RESOURCE`).
3. **Sensitive Target Exposure:** High-value databases and APIs reachable along directed paths, annotated with sensitivity levels and minimum hop distance.
4. **Depth Distribution & Maximum Depth:** How exposure spreads across propagation hops (depth 1 direct, depth 2+, with source at depth 0).
5. **Graph Coverage:** Normalized percentage of the non-source graph perimeter exposed to the origin.
6. **Composite Blast Radius Score:** A normalized 0–100 score reflecting coverage, sensitive targets, depth, and risky paths.

---

## Architectural Principles & Separation of Concerns

### 1. Blast Radius vs. Threat Risk (Phase 9)
Blast radius and risk score are **strictly orthogonal dimensions**:
- **Threat Risk (Phase 9):** Evaluates the **severity and plausibility** of malicious behavior based on observed rule violations, authorization denials, and evidence confidence. A benign agent running normal operations has a Risk Score of **0.0 (LOW)**.
- **Blast Radius (Phase 10):** Measures the **scope of architectural impact or reachability perimeter**. An authorized finance agent connected to sensitive financial databases has a significant blast radius score (~76.0) due to its high-privilege connectivity, even when its threat risk is zero.
- **Rule of Separation:** The engine never multiplies risk by entity count, never overwrites risk scores, and preserves both metrics as distinct analytical properties.

### 2. Potential Reachability vs. Observed Interaction Connectivity vs. Confirmed Compromise
- **`POTENTIAL` Mode:** Traverses enabled `CONFIGURED_RELATIONSHIP` edges. It represents **structural/architectural exposure**—what *could* be reached according to configured permissions and system topology. It does *not* imply runtime traffic or active exploitation.
- **`OBSERVED` Mode:** Traverses `OBSERVED_INTERACTION` edges recorded from runtime telemetry events. It represents **demonstrated interaction connectivity** observed during execution. It does *not* prove causal compromise unless confirmed by investigative evidence.
- **Confirmed Compromise:** Neither traversal mode constitutes proof of compromise. The engine generates exposure assessments, not verdicts of adversary control.

### 3. Reuse of Existing Phase 8 Propagation Engine
The Blast-Radius Engine does **not** implement a competing graph traversal algorithm. Instead, it delegates reachability queries to `PropagationEngine`, ensuring uniform cycle detection, depth limiting, and traversal invariants across all phases.

### 4. Zero Side-Effects (Read-Only Guarantee)
The engine is strictly non-mutating:
- Does not add, modify, or delete graph nodes or edges.
- Does not advance the simulation clock or modify runtime events.
- Does not alter baseline profiles or authorization rules.
- Does not change entity lifecycle states or trigger containment.

---

## Core Definitions & Metric Conventions

### 1. Affected Entities & Source Exclusion
- An **affected entity** is any downstream graph node reachable via directed traversal from the analyzed source(s).
- **Source Exclusion:** The source entity is depth 0 and is **excluded** from `affected_nodes`, `affected_count`, and `affected_by_type`. A node is not downstream of itself.
- **Unique Entity Deduplication:** Reachability is counted per **unique entity ID**, not per path. If node $D$ is reachable from $S$ via 10 distinct paths, it increments `affected_count` by exactly 1.

### 2. Multi-Source Union Deduplication
When analyzing multiple sources simultaneously (`analyze_sources(...)`):
- `affected_nodes`: Deduplicated union of all downstream entities reachable from any of the sources.
- Sources themselves are excluded from downstream affected sets.
- `multi_source_breakdown`: A map preserving the per-source reachability list so reviewers can identify which source reached which entity.
- If an entity is reached by 3 sources, it is counted once in the overall union, but attributed to all 3 sources in the breakdown.

### 3. Depth Conventions
- Direct downstream neighbor ($S \to A$): **Depth 1**.
- Two consecutive hops ($S \to A \to B$): **Depth 2**.
- Source itself ($S$): **Depth 0** (excluded from downstream metrics).
- Unreachable node ($S \not\to X$): **Not reachable** (omitted from depth distribution).
- Minimum depth: When a node is reachable via multiple paths of differing lengths, its recorded exposure depth is the **minimum known depth** (shortest path).

### 4. Graph Coverage & Denominator
Graph coverage represents the proportion of available non-source nodes exposed:
$$\text{Denominator} = \text{Total Graph Nodes} - |\text{Source Nodes}|$$
$$\text{Graph Coverage \%} = \frac{\text{Count of Unique Affected Downstream Nodes}}{\text{Denominator}} \times 100$$
- If the graph has 14 nodes and 1 source is evaluated, the denominator is $14 - 1 = 13$.
- If 9 unique entities are reachable, coverage is $\frac{9}{13} \times 100 = 69.23\%$.
- For an isolated node with 0 outgoing edges, coverage is $0.0\%$.

### 5. Sensitive Target Exposure
Nodes with sensitivity $\ge \text{threshold}$ (default: 80/100, reusing Phase 8 config) are classified as sensitive targets:
- `resource-financial-db` (sensitivity: 95)
- `service-finance-api` (sensitivity: 85)
- `resource-credential-store` (sensitivity: 100, isolated)

Each reachable sensitive target is captured in a structured `SensitiveTargetExposure` model with `node_id`, `name`, `node_type`, `sensitivity`, and `min_depth`.

---

## Configuration & Scoring Formula

Configured via `BlastRadiusConfig` (`app/blast_radius/config.py`):

| Setting | Default | Rationale |
|---|---|---|
| `default_mode` | `PropagationMode.POTENTIAL` | Architectural exposure baseline |
| `max_depth` | `5` | Aligned with Phase 8 traversal ceiling |
| `sensitive_threshold` | `80` | Aligned with Phase 8 sensitive asset threshold |
| `risky_path_threshold` | `50.0` | Path risk score ceiling for high-risk categorization |
| `node_coverage_weight` | `0.30` | Weight for proportion of graph exposed |
| `sensitive_target_weight` | `0.40` | Weight for high-value asset exposure |
| `depth_weight` | `0.15` | Weight for propagation reach depth |
| `risky_path_weight` | `0.15` | Weight for high-risk propagation paths |

### Blast Radius Score Formulation
$$\text{Score} = w_{\text{cov}} \cdot S_{\text{cov}} + w_{\text{sens}} \cdot S_{\text{sens}} + w_{\text{depth}} \cdot S_{\text{depth}} + w_{\text{risk}} \cdot S_{\text{risk}}$$
Where:
- $S_{\text{cov}} = \min(100.0, \text{Graph Coverage \%})$
- $S_{\text{sens}} = \min(100.0, \frac{\text{Reachable Sensitive Count}}{\text{Total Graph Sensitive Count}} \times 100)$
- $S_{\text{depth}} = \min(100.0, \frac{\text{Max Observed Depth}}{\text{Max Configured Depth}} \times 100)$
- $S_{\text{risk}} = \min(100.0, \frac{\text{Risky Path Count}}{\max(1, \text{Total Paths})} \times 100)$
- Clamped strictly to $[0.0, 100.0]$ and rounded to 1 decimal place.

---

## Public API Reference

The engine provides a clean, backward-compatible API via `BlastRadiusEngine`:

```python
class BlastRadiusEngine:
    def __init__(
        self,
        graph: SecurityGraph,
        propagation_engine: PropagationEngine | None = None,
        risk_engine: RiskEngine | None = None,
        config: BlastRadiusConfig | None = None,
    ): ...

    def analyze(
        self,
        request: BlastRadiusRequest | None = None,
        *,
        source_id: str | None = None,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
        include_paths: bool = True,
        risk_context: RiskAssessment | None = None,
    ) -> BlastRadiusResult: ...

    def analyze_signal(
        self,
        signal: SecuritySignal,
        *,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> BlastRadiusResult: ...

    def analyze_event(
        self,
        event: RuntimeEvent,
        *,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> BlastRadiusResult: ...

    def analyze_sources(
        self,
        source_ids: list[str],
        *,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> BlastRadiusResult: ...
```

---

## Worked Examples from Simulated Environment

### Example 1: Isolated Node (`resource-credential-store`)
- **Incoming/Outgoing Edges:** 0 outgoing edges.
- **Affected Count:** 0
- **Affected Nodes:** `[]`
- **Blast Radius Score:** `0.0 / 100.0`
- **Graph Coverage:** `0.0%`
- **Explanation:** `"Blast Radius Score: 0.0/100.0 (POTENTIAL mode). Source entity 'resource-credential-store' is isolated; zero downstream entities are exposed."`

### Example 2: Finance Agent (`agent-finance`)
- **Downstream Reachable Nodes:**
  - `service-finance-api` (Depth 1, Sensitivity: 85)
  - `resource-financial-db` (Depth 2, Sensitivity: 95)
- **Affected Count:** 2 unique entities.
- **Affected by Type:** `{"SERVICE": 1, "RESOURCE": 1}`
- **Sensitive Targets Exposed:** 2 of 3 in environment (`service-finance-api`, `resource-financial-db`).
- **Graph Coverage:** $\frac{2}{13} = 15.38\%$
- **Blast Radius Score:** ~52.8 / 100.0

### Example 3: Orchestrator Planner Agent (`agent-planner`)
- **Downstream Reachable Nodes (9 unique entities):**
  - Agents: `agent-research`, `agent-analysis`, `agent-finance` (3)
  - Tools: `tool-search`, `tool-analysis` (2)
  - Services: `service-knowledge-api`, `service-finance-api` (2)
  - Resources: `resource-knowledge-db`, `resource-financial-db` (2)
- **Isolated / Unreachable Nodes:** `resource-credential-store`, `tool-admin`, `tool-database`, `service-notification-service`.
- **Max Path Depth:** 4 hops ($Planner \to Research \to Search \to KnowledgeAPI \to KnowledgeDB$)
- **Graph Coverage:** $\frac{9}{13} = 69.23\%$
- **Blast Radius Score:** 76.1 / 100.0

---

## Limitations and Evidence Truncation

1. **Path-Count & Depth Truncation:** When graph traversals exceed `max_paths` (default 50) or `max_depth` (default 5), the underlying propagation engine marks `is_truncated = True`. The blast radius engine flags this condition in `result.is_truncated` and appends an explicit limitation note: `"Traversal limits were reached; downstream exposure may be partially truncated."`
2. **Missing Node Attributes:** If external or dynamically added nodes lack standard attributes like `node_type` or `sensitivity`, the engine gracefully categorizes them as `"UNKNOWN"` and assumes sensitivity 0.0 without failing.
3. **Directed Topology Sensitivity:** Reachability strictly obeys directed edge semantics. Upstream dependencies cannot be reached via reverse traversal.

---

## Verification & Test Results

The engine is validated by 25 dedicated unit and regression tests in `tests/unit/test_blast_radius.py`, covering:
- Empty requests, nonexistent sources, and isolated nodes.
- Unique entity deduplication and source exclusion.
- Entity type grouping (`AGENT`, `TOOL`, `SERVICE`, `RESOURCE`, `UNKNOWN`).
- Sensitive target identification and exposure metadata.
- Depth distribution and shortest-path depth assignment.
- Traversal mode separation (`POTENTIAL` vs `OBSERVED`).
- Direction-aware edge traversal and cycle handling.
- Multi-source union deduplication and per-source breakdowns.
- Graph coverage denominator normalization.
- Deterministic execution across repeated runs.
- Complete dictionary and JSON serialization.
- Strict separation from Phase 9 RiskEngine scores.
- Immutability guarantees across all inputs and simulation states.

**Regression Status:** **583 tests passing, 0 failures, 0 skipped.**
