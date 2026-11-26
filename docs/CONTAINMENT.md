# CyberSentinel — Selective Containment Recommendation Engine

## Overview & Objective

The **Selective Containment Recommendation Engine** (Phase 11) generates explainable, deterministic, and prioritized containment recommendations for the simulated multi-agent environment.

When suspicious behavior or cascading attack propagation is detected, naïve security measures often isolate entire agents, prematurely halting mission-critical operations and causing severe collateral damage. CyberSentinel implements the core security philosophy:

> **"Block the smallest dangerous boundary while preserving the largest safe region."**

The engine synthesizes evidence across the detection, authorization, propagation, risk, and blast-radius phases to propose surgical restrictions (such as blocking a specific directed relationship or revoking an exploited tool) that neutralize threat exposure while allowing unaffected agent workflows to continue operating safely.

---

## Strict Safety & Immutability Guarantee

### 1. Recommendation-Only Architecture
- **Zero Destructive Actions:** The engine is **recommendation-only**. It never disables agents, never removes graph edges, never alters simulation parameters, and never executes destructive containment commands.
- **Human-in-the-Loop (Boundary-Enforced Invariant — H02):** Every `ContainmentConfig` enforces `require_approval: Literal[True] = True`, and every `ContainmentPlan` enforces `is_executed: Literal[False] = False` and `requires_approval: Literal[True] = True` at construction, validation (`model_validate` / `model_validate_json`), and attribute assignment (`validate_assignment=True`), rejecting non-boolean coercions.
- **Persistence & API Integrity:** `AnalysisResultRepository.save_containment_plan()` rejects any tampered/unsafe plan (including `model_construct` bypasses) before writing. Read paths (`get_containment_plan()`, `list_containment_plans()`) and FastAPI `GET /api/v1/containment` endpoints verify both indexed columns (`requires_approval=1`, `is_executed=0`) and `raw_payload` without silently sanitizing corrupted records, raising `DeserializationError` (HTTP 500 `InternalSerializationError`) on integrity violations.

### 2. Read-Only State Preservation
- **Immutability:** Containment analysis produces independent, immutable output objects. It leaves unchanged:
  - `SecurityGraph` nodes, edges, attributes, and lifecycle flags.
  - `SimulationEnvironment` agents, tools, services, resources, and event stores.
  - Baseline profiles, authorization results, detection signals, attack paths, risk assessments, and blast radius results.
- **Analytical Simulation:** Projected reachability and exposure reductions are evaluated analytically using isolated NetworkX views without altering the live graph.

---

## Multi-Phase Evidence Synthesis

The engine consumes findings from earlier pipeline phases without recalculating or modifying their outputs:

| Phase | Evidence Contributed | Role in Containment Decision |
|---|---|---|
| **Phase 6: Authorization** | `AuthorizationResult` (`DENY`, rule ID, matched relationship) | Identifies rejected access attempts and target assets |
| **Phase 7: Detection** | `SecuritySignal` (rule ID, severity, category, evidence) | Pinpoints specific suspicious actions, tools, or relationships |
| **Phase 8: Propagation** | `PropagationResult` (paths, reachable nodes, sensitive targets) | Reveals multi-hop traversal paths and downstream exposure |
| **Phase 9: Risk Assessment** | `RiskAssessment` (risk score 0–100, risk level) | Quantifies threat severity to determine if active containment is justified |
| **Phase 10: Blast Radius** | `BlastRadius` (coverage %, affected entities, depth) | Establishes the architectural impact perimeter to reduce |

### Clear Separation of Security Dimensions
- **Threat Risk (Phase 9):** How dangerous and plausible is the observed threat?
- **Blast Radius (Phase 10):** How much of the simulated topology is exposed?
- **Containment (Phase 11):** What is the smallest boundary to restrict to sever the threat while preserving healthy components?

---

## Supported Containment Actions & Scope Levels

The engine recommends actions from the `ContainmentAction` domain contract:

```
NARROW (Targeted, minimal collateral impact)
  ├── MONITOR: Continuous observation; zero disruption (used for low risk / normal operations)
  ├── RESTRICT_EDGE: Tighten permissions or rate limits on a directed relationship edge
  ├── BLOCK_EDGE: Disable a specific directed relationship edge between two nodes
  └── REVOKE_TOOL: Revoke an agent's access to an anomalous or abused tool

BROAD (Fail-safe, high collateral impact)
  └── ISOLATE_AGENT: Sever all inbound and outbound communications of the agent
```

### Action Selection Matrix

| Action | Target Type | Scope Level | When Recommended | Collateral Impact |
|---|---|---|---|---|
| `MONITOR` | Agent / Resource | Narrow | Risk < 30.0 (LOW), normal operations, or isolated source | Zero disruption; all workflows continue |
| `BLOCK_EDGE` | Relationship | Narrow | Specific outbound edge leads to sensitive targets or malicious activity | Blocks only the dangerous path; preserves sibling relationships |
| `REVOKE_TOOL` | Tool | Narrow | Suspicious tool invocation pattern or unexpected tool use | Disables tool usage; preserves agent-to-agent delegation |
| `ISOLATE_AGENT` | Agent | Broad | Widespread compromise (risk $\ge 80.0$) across all outbound edges | High disruption; completely severs agent from environment |

---

## Prioritization & Selective Recommendation Logic

### 1. Narrow vs. Broad Preference
When `prefer_relationship_restrictions = True` (the default):
- If a narrow restriction (`BLOCK_EDGE` or `REVOKE_TOOL`) successfully severs the attack path reaching sensitive targets, it is prioritized above `ISOLATE_AGENT`.
- `ISOLATE_AGENT` is reserved as a secondary fail-safe recommendation, becoming primary only if **widespread compromise** is detected across all outbound relationships under CRITICAL risk ($\ge 80.0$).

### 2. Prioritization Scoring Formulation
For each candidate action, the engine computes a deterministic priority score ($0.0 \le S \le 100.0$):
$$S = w_{\text{risk}} \cdot R_{\text{risk}} + w_{\text{exp}} \cdot R_{\text{exp}} + w_{\text{pres}} \cdot P_{\text{ratio}} + B_{\text{narrow}} + B_{\text{sens}}$$
Where:
- $R_{\text{risk}}$: Projected risk reduction percentage ($0–100$).
- $R_{\text{exp}}$: Projected blast-radius exposure reduction percentage ($0–100$).
- $P_{\text{ratio}} = \frac{|\text{Preserved Nodes}|}{\max(1, |\text{Total Reachable}|)} \times 100$: Proportion of healthy downstream nodes preserved.
- $B_{\text{narrow}} = 15.0$: Bonus awarded to narrow edge/tool restrictions when `prefer_relationship_restrictions = True`.
- $B_{\text{sens}} = 10.0$: Bonus awarded when the action directly protects reachable sensitive targets.
- Configured weights (default):
  - $w_{\text{risk}} = 0.45$
  - $w_{\text{exp}} = 0.35$
  - $w_{\text{pres}} = 0.20$

### 3. Deterministic Ordering
Candidate recommendations are sorted by:
1. `Scope Tier`: Tier 0 for narrow actions (when narrow containment is preferred), Tier 1 for broad actions.
2. `Priority Score`: Highest $S$ first.
3. `Target ID`: Lexicographical tie-breaker.
The result is capped at `max_recommendations` (default: 5).

---

## Healthy-Component Preservation

For every candidate recommendation, the engine analytically computes:
- `blocked_paths`: Specific attack paths severed by the restriction.
- `protected_sensitive_targets`: High-value assets ($sensitivity \ge 80$) shielded from the source.
- `protected_entities`: All downstream entities severed from the threat source.
- `preserved_nodes`: Legitimate downstream components that remain accessible via healthy outbound relationships.
- `disrupted_relationships`: Specific edges proposed for restriction.
- `disrupted_nodes`: Components rendered unreachable by the action.

---

## Worked Simulation Examples

### Example 1: Normal Operation (`NORMAL_OPERATION` scenario)
- **Context:** 15 legitimate runtime events executed by `agent-planner`. Zero threat signals, risk score 0.0.
- **Containment Plan:**
  - `status`: `"NO_ACTION_REQUIRED"`
  - `primary_action`: `ContainmentAction.MONITOR`
  - `projected_risk_reduction`: `0.0%`
  - `preserved_healthy_nodes`: All 9 downstream entities preserved without disruption.
  - `disrupted_nodes`: `[]`
  - `disrupted_relationships`: `[]`
  - `summary`: `"No active containment required for 'agent-planner' (Risk: 0.0/100.0). Activity is consistent with normal baseline; continuous MONITOR recommended."`

### Example 2: Selective Containment of Orchestrator Planner (`agent-planner`)
- **Context:** Threat signal flags unauthorized attempt by `agent-planner` targeting `service-finance-api` via `rel-planner-finance` (Risk: 83.2, High severity).
- **Outbound Topology:** Planner has 3 outbound relationships:
  1. `rel-planner-finance` $\to$ `agent-finance` $\to$ `service-finance-api` $\to$ `resource-financial-db`
  2. `rel-planner-research` $\to$ `agent-research` $\to$ `tool-search` $\to$ `service-knowledge-api` $\to$ `resource-knowledge-db`
  3. `rel-planner-analysis` $\to$ `agent-analysis` $\to$ `tool-analysis`
- **Candidate Evaluation:**
  - `BLOCK_EDGE` on `rel-planner-finance`:
    - Blocks paths to `resource-financial-db` and `service-finance-api`.
    - **Preserves 6 healthy nodes:** `agent-research`, `agent-analysis`, `tool-search`, `tool-analysis`, `service-knowledge-api`, `resource-knowledge-db`.
    - Disrupted nodes: 3 (`agent-finance`, `service-finance-api`, `resource-financial-db`).
    - Scope: `NARROW`. Priority Score: ~68.7.
  - `ISOLATE_AGENT` on `agent-planner`:
    - Blocks all paths, but severs all 3 channels.
    - **Preserves 0 nodes.** Disrupts all 9 downstream components.
    - Scope: `BROAD`. Priority Score: ~72.4.
- **Outcome:** Under `prefer_relationship_restrictions = True`, `BLOCK_EDGE` on `rel-planner-finance` is selected as the **Primary Recommendation** (Priority 1), while `ISOLATE_AGENT` is retained as a fail-safe (Priority 2).

### Example 3: Widespread Compromise
- **Context:** `agent-planner` exhibits critical unauthorized activity across ALL 3 outbound relationships simultaneously (finance, research, analysis) with risk $\ge 80.0$.
- **Outcome:** Narrow containment cannot isolate the threat without severing every individual channel. `ISOLATE_AGENT` is selected as the **Primary Recommendation** to prevent uncontrolled propagation.

---

## Insufficient Evidence & Edge Cases

1. **Missing Source Entity:**
   - If no source can be identified from the request or evidence, returns `status = "INSUFFICIENT_EVIDENCE"` with `primary_action = MONITOR` and explicit limitation notes.
2. **Topologically Isolated Node:**
   - If the source has 0 outgoing edges (e.g. `resource-credential-store`), returns `status = "NO_ACTION_REQUIRED"` with `primary_action = MONITOR` and summary explaining zero propagation reach.
3. **Unknown Entity:**
   - If the source ID does not exist in the security graph, raises `EntityNotFoundError("GraphNode", source_id)`.

---

## Verification & Test Results

The engine is verified by 20 comprehensive unit tests in [`tests/unit/test_containment.py`](file:///c:/Users/admin/Desktop/CyberSentinel/tests/unit/test_containment.py):
- Config bounds and weight validation.
- Missing source, unknown source, and isolated source handling.
- Normal-operation baseline verification (zero false-positive restrictions).
- Selective edge-level vs agent-level preference and healthy node preservation.
- Tool revocation on tool targets.
- Multi-phase evidence synthesis (Authorization + Detection + Propagation + Risk + Blast Radius).
- Recommendation count capping (`max_recommendations`).
- Duplicate signal deduplication.
- Zero mutation of graph, environment, events, baselines, signals, and risk objects.
- Read-only execution safety (`is_executed = False`, `requires_approval = True`).
- Deterministic JSON and dictionary serialization.

**Regression Status:** **603 tests passing, 0 failures, 0 skipped.**
