# CyberSentinel — Incident Correlation Engine

## Overview & Objective

The **Incident Correlation Engine** (Phase 12) groups related security signals and supporting runtime telemetry events into cohesive, explainable **security incidents**.

In a multi-agent system, a single anomalous activity or cascading attack often generates a flurry of downstream alerts: unauthorized access attempts, policy violations, tool deviations, and graph anomaly detections. Analyzing these alerts individually overwhelms security operators and obscures the broader attack context.

The Incident Correlation Engine answers the critical operational question:

> **"Which distinct security signals describe the same underlying suspicious activity, how are they connected, and what is the chronological progression of events?"**

An incident is an **analytical grouping of evidence**. Correlation provides structural and temporal context; it does **not** prove that an attack succeeded or that an agent is definitively compromised.

---

## Architectural Principles & Strict Boundaries

### 1. Separation of Concerns
- **Detection (Phase 7):** Identifies suspicious runtime events and rule violations.
- **Propagation (Phase 8):** Explores topological reachability and attack paths.
- **Risk Assessment (Phase 9):** Quantifies threat severity.
- **Blast Radius (Phase 10):** Measures the architectural scope of exposure.
- **Selective Containment (Phase 11):** Proposes minimal disruptive restrictions.
- **Incident Correlation (Phase 12):** Synthesizes and clusters all previous evidence into chronological investigation units.

The correlation engine never reruns earlier engines and never recalculates or modifies their scores.

### 2. In-Memory Operation Only
- Phase 12 operates entirely **in-memory**.
- Database schemas, SQLite tables, migrations, and repository persistence are strictly reserved for Phase 13.
- API endpoints and HTTP controllers are strictly reserved for Phase 14.

### 3. Read-Only State Preservation
- Zero mutations to `SecurityGraph`, simulation state, baseline profiles, authorization results, detection signals, propagation results, risk assessments, or containment plans.

---

## Supported Correlation Rules

Pairwise signals are evaluated against five deterministic correlation rules. Alerts are **never** grouped merely because they share the same severity or rule identifier; they must exhibit concrete entity, event, or topological connections.

```
Incoming Security Signals & Telemetry Events
        │
        ├── Rule 1: Shared Runtime Event ID (s_i.event_id == s_j.event_id)
        │
        ├── Rule 2: Shared Source Entity within Time Window (s_i.source == s_j.source, dt <= window)
        │
        ├── Rule 3: Shared Target Entity within Time Window (s_i.target == s_j.target, dt <= window)
        │
        ├── Rule 4: Shared Propagation Path / Sensitive Target Overlap
        │
        └── Rule 5: Causal Delegation Chain (s_i.target == s_j.source within window)
        │
        ▼
Undirected Graph (Connected Components) ──> Unified Chronological Timeline ──> CorrelatedIncident
```

### Rule Definitions

1. **Shared Runtime Event (`enable_shared_event`):**
   - Correlates signals triggered by the exact same underlying `RuntimeEvent` (matching `event_id`).
   - Example: An event generates both `DET-001` (Unauthorized Access) and `DET-008` (Behavior Deviation).
2. **Shared Source Entity (`enable_shared_source`):**
   - Correlates signals originating from the same source agent within `time_window_seconds` (default: 300s / 5 minutes).
   - Example: `agent-planner` attempts unauthorized calls to multiple distinct endpoints within a short duration.
3. **Shared Target Entity (`enable_shared_target`):**
   - Correlates signals targeting the same resource, service, or tool within the temporal window.
   - Example: Multiple agents independently attempt unauthorized access to `resource-financial-db`.
4. **Shared Propagation Overlap (`enable_propagation_overlap`):**
   - Correlates signals whose sources and targets lie along an overlapping `AttackPath` discovered in Phase 8.
   - Example: A reconnaissance alert at the entry agent and a subsequent data-access alert at the downstream database.
5. **Causal Delegation Chain:**
   - Correlates signals where entity $A$ invokes entity $B$ and entity $B$ subsequently performs a suspicious action within the temporal window.

---

## Grouping, Transitivity, & Over-Merging Protection

### 1. Transitive Grouping
Signals form vertices in an undirected graph where edges represent validated correlation rule matches. Connected components define candidate incident groups.
- If Signal $A$ links to Signal $B$ (shared source), and Signal $B$ links to Signal $C$ (shared target), all three signals are transitively clustered into one incident.

### 2. Protection Against Accidental Over-Merging
- **Temporal Enforcement:** Shared source or target rules are strictly bounded by `time_window_seconds`. Alerts occurring hours apart remain separate incidents even if they involve the same entity.
- **No Severity-Only Merging:** Two `HIGH` severity signals with unrelated sources and targets are never linked.
- **No Rule-Only Merging:** Two `DET-001` signals occurring on different components are never linked.

---

## Deterministic Incident ID & Timeline Ordering

### 1. Deterministic Incident ID Generation
Incident IDs are derived from a SHA-256 hash of canonical sorted evidence identifiers:
$$\text{Canonical String} = \text{sorted(signal\_ids)} \parallel \text{sorted(event\_ids)} \parallel \text{first\_seen.isoformat()}$$
$$\text{Incident ID} = \text{"inc-" } + \text{SHA256}(\text{Canonical String})[:12]$$
This guarantees that evaluating identical evidence across multiple runs produces the exact same incident ID.

### 2. Chronological Timeline Construction
Each incident aggregates member signals and matching telemetry events into an ordered timeline (`TimelineEntry`):
- Entries are sorted strictly by `(timestamp, type_order, entry_id)`.
- `first_seen`: Earliest timestamp among timeline entries.
- `last_seen`: Latest timestamp among timeline entries.
- Timeline ordering reflects recorded timestamps; it does not constitute proof of causal ordering.

---

## Cross-Phase Evidence Synthesis

The engine embeds contextual references from preceding phases without recalculation:
- **Severity:** Derived as the maximum severity among member signals (`CRITICAL > HIGH > MEDIUM > LOW`).
- **Risk Score:** Matched from `RiskAssessment` results associated with the primary source, or the maximum score of member signals.
- **Blast Radius Score:** Matched from `BlastRadius` results for the primary source.
- **Containment Status:** Matched from `ContainmentPlan` (e.g. `"RECOMMENDED"` or `"NO_ACTION_REQUIRED"`).
- **Containment Recommendations:** Lists specific recommendation target IDs proposed for the source.
- **Attack Paths:** Enumerates matching attack path IDs from propagation analysis.

---

## Worked Simulation Examples

### Example 1: Normal Operation (`NORMAL_OPERATION` scenario)
- **Telemetry:** 15 legitimate runtime events across 4 workflows.
- **Signals:** 0 security signals generated.
- **Correlation Output:** `0` incidents.
- **Summary:** `"No signals or events provided for incident correlation."`
- **Result:** Legitimate normal operation does not generate false incidents.

### Example 2: Correlated Multi-Signal Incident (`agent-planner`)
- **Signals:**
  1. `sig-planner-1`: `DET-001` (Unauthorized Access to `service-finance-api` at `T + 0s`)
  2. `sig-planner-2`: `DET-008` (Behavior Deviation targeting `agent-finance` at `T + 120s`)
- **Correlation:** Matched under Rule 2 (`enable_shared_source` on `agent-planner`, $\Delta t = 120s \le 300s$).
- **Incident Output:**
  - `incident_id`: `inc-b472e9a0f12c`
  - `source_id`: `agent-planner`
  - `severity`: `HIGH`
  - `status`: `OPEN`
  - `signal_ids`: `["sig-planner-1", "sig-planner-2"]`
  - `correlation_reasons`: `["Shared source entity 'agent-planner' within temporal window (120.0s)"]`
  - `timeline`: 2 chronological entries spanning 120 seconds.
  - `risk_score`: 83.2 / 100.0 (from Phase 9)
  - `blast_radius_score`: 76.1 / 100.0 (from Phase 10)
  - `containment_status`: `"RECOMMENDED"` (from Phase 11)

### Example 3: Unrelated Alerts Remaining Independent
- **Signal A:** `FINANCE_ID` accessing `FINANCIAL_DB_ID` at `T + 0s`.
- **Signal B:** `RESEARCH_ID` invoking `SEARCH_TOOL_ID` at `T + 10s`.
- **Result:** Evaluated as 2 distinct incidents (`inc-1` and `inc-2`). Distinct sources and distinct targets prevent erroneous merging.

---

## Verification & Test Results

The engine is validated by 18 unit and integration tests in [`tests/unit/test_incidents.py`](file:///c:/Users/admin/Desktop/CyberSentinel/tests/unit/test_incidents.py):
- Shared source and shared target temporal correlation.
- Shared runtime event ID linking.
- Propagation path overlap correlation.
- Transitive grouping across 3+ linked signals.
- Temporal window cutoff preventing merging of distant signals.
- Protection against over-merging on rule ID or severity alone.
- Duplicate signal and event deduplication.
- Chronological timeline sorting and deterministic tie-breaking.
- Deterministic incident ID repeatability.
- Multi-phase evidence synthesis (Risk, Blast Radius, Containment).
- Immutability of input objects.
- Zero-incident generation during normal operations.

**Regression Status:** **621 tests passing, 0 failures, 0 skipped.**
