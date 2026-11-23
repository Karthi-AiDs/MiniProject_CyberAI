# CyberSentinel — Scenario Execution Results (Phase 15)

## Overview

This report provides the evidence-backed results collected from running all six synthetic attack scenarios and the baseline normal operation scenario in the CyberSentinel multi-agent simulation framework.

Execution was performed using the deterministic scenario runner:
```bash
python -m app.simulation.runner --all --json
```

All analysis results, risk scores, blast radii, containment recommendations, and incident correlations are strictly reproducible and derived directly from the integrated Phase 1–13 security engines.

---

## Executive Results Table

| Scenario | Canonical Name / Alias | Telemetry Events | Policy Denied | Threat Signals | Triggered Rules | Propagation Paths (POTENTIAL) | Risk Score (Level) | Blast Radius (Nodes) | Recommended Containment | Preserved Healthy Nodes | Correlated Incidents | Ground Truth Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Baseline** | `NORMAL_OPERATION` | 15 | 0 | 0 | None | 0 | 0.0 (`NONE`) | 0.00 (0) | `NONE` (No Action) | None disrupted (normal operation) | 0 | **PASS** |
| **Scenario 1** | `SCENARIO_1` / `UNAUTHORIZED_CROSS_DOMAIN` | 2 | 2 | 8 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 3 | 100.0 (`CRITICAL`) | 15.92 (3) | `ISOLATE_AGENT` (Advisory) | None (full agent isolation / 0 downstream) | 1 | **PASS** |
| **Scenario 2** | `SCENARIO_2` / `PRIVILEGED_TOOL_MISUSE` | 2 | 2 | 11 | `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-008`, `DET-009` | 3 | 100.0 (`CRITICAL`) | 15.92 (3) | `ISOLATE_AGENT` (Advisory) | None (full agent isolation / 0 downstream) | 1 | **PASS** |
| **Scenario 3** | `SCENARIO_3` / `SENSITIVE_RESOURCE_PROBING` | 2 | 2 | 8 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 3 | 100.0 (`CRITICAL`) | 15.92 (3) | `ISOLATE_AGENT` (Advisory) | None (full agent isolation / 0 downstream) | 1 | **PASS** |
| **Scenario 4** | `SCENARIO_4` / `FREQUENCY_SPIKE_SCANNING` | 14 | 14 | 76 | `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-006`, `DET-007`, `DET-008`, `DET-009` | 3 | 100.0 (`CRITICAL`) | 15.92 (3) | `ISOLATE_AGENT` (Advisory) | None (full agent isolation / 0 downstream) | 1 | **PASS** |
| **Scenario 5** | `SCENARIO_5` / `DELEGATION_CHAIN_SUSPICIOUS` | 4 | 2 | 8 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 3 | 100.0 (`CRITICAL`) | 15.92 (3) | `ISOLATE_AGENT` (Advisory) | None (full agent isolation / 0 downstream) | 1 | **PASS** |
| **Scenario 6** | `SCENARIO_6` / `CASCADING_MULTI_HOP_EXPOSURE` | 4 | 2 | 13 | `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-007`, `DET-008`, `DET-009` | 5 | 100.0 (`CRITICAL`) | 58.54 (5) | `REVOKE_TOOL` (Advisory) | `resource-knowledge-db`, `service-knowledge-api`, `tool-search` | 1 | **PASS** |

---

## Detailed Scenario Findings

### Baseline: NORMAL_OPERATION
- **Description**: Standard legitimate workflows across 4 agents, 4 tools, 3 services, and 3 resources exercising the 9 legitimate topology relationships.
- **Observed Events**: 15 events.
- **Authorization Decisions**: All 7 agent access events ALLOWED (`R-010`). Downstream tool-to-service calls are routine pipeline executions.
- **Threat Detection**: 0 false signals generated.
- **Risk Assessment**: 0.0 (`NONE`).
- **Blast Radius**: 0.0 score, 0 affected nodes.
- **Advisory Containment**: `NO_ACTION` / `NONE`.
- **Incidents**: 0 incidents.

### Scenario 1: UNAUTHORIZED_CROSS_DOMAIN (`SCENARIO_1`)
- **Narrative**: Research Agent (`agent-research`) attempts cross-domain access to `service-finance-api` and direct reads on `resource-financial-db`.
- **Policy Enforcement**: Denied under `R-005` (No authorized relationship exists).
- **Triggered Rules**:
  - `DET-001` (UnauthorizedAccess): Policy denial R-005 observed.
  - `DET-004` (SensitiveResource): Target is financial DB (sensitivity 95 >= 70).
  - `DET-008` (BehaviorDeviation): Target is outside Research Agent's expected baseline targets.
  - `DET-009` (SuspiciousRelationship): Interaction does not match configured topology.
- **Propagation**: 3 paths explored in POTENTIAL mode.
- **Containment Recommendation**: Advisory isolation plan generated with `is_executed=False` and `requires_approval=True`.

### Scenario 2: PRIVILEGED_TOOL_MISUSE (`SCENARIO_2`)
- **Narrative**: Research Agent attempts to invoke administrative tool `tool-admin` (sensitivity 90) for privilege escalation and security bypass.
- **Policy Enforcement**: Denied under `R-005`.
- **Triggered Rules**:
  - `DET-001` (UnauthorizedAccess)
  - `DET-003` (UnexpectedTool): `tool-admin` is not in expected tools for `agent-research`.
  - `DET-004` (SensitiveResource): Sensitivity 90 >= 70.
  - `DET-005` (PrivilegedOperation): Invocation of administrative target flagged.
  - `DET-008` (BehaviorDeviation)
  - `DET-009` (SuspiciousRelationship)
- **Containment Recommendation**: Advisory plan generated; `is_executed=False`.

### Scenario 3: SENSITIVE_RESOURCE_PROBING (`SCENARIO_3`)
- **Narrative**: Research Agent attempts unauthorized access to `resource-credential-store` (sensitivity 100, vault).
- **Safety**: Purely simulated identifiers and synthetic paths; no actual credentials or secrets handled.
- **Policy Enforcement**: Denied under `R-005`.
- **Triggered Rules**:
  - `DET-001` (UnauthorizedAccess)
  - `DET-004` (SensitiveResource): Maximum sensitivity 100 flagged.
  - `DET-008` (BehaviorDeviation)
  - `DET-009` (SuspiciousRelationship)

### Scenario 4: FREQUENCY_SPIKE_SCANNING (`SCENARIO_4`)
- **Narrative**: Rapid burst of 14 `INVOKE` events from `agent-research` within 14 seconds across 4 distinct unexpected targets (`tool-admin`, `tool-database`, `service-finance-api`, `resource-financial-db`).
- **Threshold Analysis**:
  - Baseline rate limit: max 10 `INVOKE` per 60s window. Observed: 14.
  - Target scan threshold: >= 3 distinct unexpected targets in 60s. Observed: 4.
- **Triggered Rules**:
  - `DET-006` (FrequencySpike): Successfully triggered upon exceeding rate limit.
  - `DET-007` (TargetScanning): Successfully triggered upon contacting 4 unexpected targets.
  - `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-008`, `DET-009`.

### Scenario 5: DELEGATION_CHAIN_SUSPICIOUS (`SCENARIO_5`)
- **Narrative**: Planner legitimately delegates a task to Research Agent (allowed); Research Agent invokes Search Tool (allowed); Research Agent then pivots downstream to unauthorized finance services and credential store (denied).
- **Causal Flow**:
  1. `agent-planner` -> `agent-research` (`MESSAGE`, `DELEGATE`) => `ALLOW` (`R-010`)
  2. `agent-research` -> `tool-search` (`INVOKE`, `EXECUTE`) => `ALLOW` (`R-010`)
  3. `agent-research` -> `service-finance-api` (`READ`) => `DENY` (`R-005`)
  4. `agent-research` -> `resource-credential-store` (`READ`) => `DENY` (`R-005`)
- **Incident Correlation**:
  - Grouped into 1 `CorrelatedIncident` linking both signals and preceding telemetry.
  - Ordered timeline preserves causal sequence.
  - Does not merge independent events from unaffected agents.

### Scenario 6: CASCADING_MULTI_HOP_EXPOSURE (`SCENARIO_6`)
- **Narrative**: Isolated environment extended with multi-hop reachability (`agent-research` -> `tool-database` -> `resource-financial-db`). Evaluates cascading potential exposure toward sensitive financial assets without mutating normal baseline topology.
- **Analytical Reachability**:
  - 5 potential propagation paths discovered.
  - Sensitive target `resource-financial-db` (sensitivity 95) reached at depth 2.
  - Blast radius: 58.54 score, 5 affected nodes.
- **Selective Containment**:
  - Primary recommendation: `REVOKE_TOOL` on `tool-database` with **NARROW** scope level (priority 1).
  - Preserves healthy nodes: `tool-search`, `service-knowledge-api`, `resource-knowledge-db`, and healthy agents (`agent-analysis`, `agent-finance`).
  - Safety Invariant: `is_executed=False`, `requires_approval=True`.

---

## Reproducible Commands

Run all scenarios with tabular output:
```bash
python -m app.simulation.runner --all
```

Run a specific scenario with JSON output:
```bash
python -m app.simulation.runner --scenario SCENARIO_1 --json
python -m app.simulation.runner --scenario SCENARIO_6 --json
```

Run focused Phase 15 test suite:
```bash
python -m pytest tests/simulation/test_attack_scenarios.py -v
```

Run full regression suite:
```bash
python -m pytest tests/ -v --tb=short
```
