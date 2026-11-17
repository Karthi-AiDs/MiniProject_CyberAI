# CyberSentinel — Normal-Behavior Baseline Engine

## 1. Purpose and Scope

The **Normal-Behavior Baseline Engine** formally defines and manages expected agent activity within the multi-agent system. It provides an explainable, deterministic reference model against which downstream modules can compare observed runtime events and proposed actions.

The baseline answers strictly:
> **"What behavior is expected for this agent under its configured normal-operation profile?"**

It deliberately does **NOT** answer:
- *"Is this action authorized?"* (Reserved for Phase 6 — Authorization and Policy Engine)
- *"Is this event malicious?"* (Reserved for Phase 7 — Threat Detection Rules)
- *"How dangerous is this behavior?"* (Reserved for Phase 9 — Risk Engine)
- *"What should be contained?"* (Reserved for Phase 11 — Selective Containment)

---

## 2. Architecture & Design Principles

```
app/baseline/
├── __init__.py      # Package exports
├── builder.py       # Profile extraction from SimulationEnvironment & SecurityGraph
└── service.py       # BaselineService (registry, query APIs, snapshot & validation)
```

### Core Principles
1. **Single Source of Truth**: Profiles are derived directly from the authoritative Phase 2 simulation setup and Phase 4 graph topology. No duplicate or drifting environment definitions exist.
2. **Deterministic & Explainable**: Profiles are generated in sorted order and use explicit rule logic. No non-deterministic LLMs or black-box statistical algorithms are used.
3. **Immutability & Zero Side-Effects**: Querying the baseline never mutates the underlying simulation environment, event store, or security graph. Newly observed runtime events are not automatically folded into the baseline, preventing "adversarial baseline poisoning".
4. **Separation of Concerns**: Frequency limits, expected targets, and allowed actions are stated factually without embedding security verdicts.

---

## 3. Data Schema & Models

### `AgentBehaviorProfile` ([`app/models/baseline.py`](file:///c:/Users/admin/Desktop/CyberSentinel/app/models/baseline.py))

Represents the complete normal-behavior envelope for an agent:

| Field | Type | Description |
|---|---|---|
| `agent_id` | `str` | Unique deterministic ID of the agent (e.g. `agent-research`). |
| `profile_id` | `str` | Deterministic profile ID (e.g. `profile-agent-research`). |
| `version` | `str` | Profile configuration schema version (default `"1.0.0"`). |
| `description` | `str` | Human-readable description of the agent's expected role. |
| `expected_target_ids` | `list[str]` | Directly expected communication, invocation, or access targets. |
| `expected_tool_ids` | `list[str]` | Expected tools directly invoked by this agent. |
| `expected_resource_ids` | `list[str]` | Downstream database or vault resources legitimately accessed. |
| `expected_actions` | `list[str]` | Legitimate action strings (`MESSAGE`, `INVOKE`, `READ`, `WRITE`, `DELEGATE`, `EXECUTE`). |
| `expected_relationship_ids` | `list[str]` | Configured relationship IDs originating from this agent. |
| `expected_interaction_patterns` | `list[InteractionPattern]` | High-level workflow pipeline sequences. |
| `frequency_limits` | `list[FrequencyLimit]` | Configured sliding-window rate limits. |
| `source` | `str` | Baseline provenance identifier (default `"SIMULATION_TOPOLOGY_V1"`). |
| `created_at` / `updated_at` | `datetime` | UTC timestamps for audit tracking. |
| `notes` | `str | None` | Explanatory annotations. |

### `FrequencyLimit` ([`app/models/baseline.py`](file:///c:/Users/admin/Desktop/CyberSentinel/app/models/baseline.py))

| Field | Type | Default | Description |
|---|---|:---:|---|
| `category` | `str` | `"ALL"` | Action category (`"ALL"`, `"MESSAGE"`, `"INVOKE"`, `"READ"`, `"WRITE"`, `"DELEGATE"`). |
| `window_seconds` | `int` | `60` | Duration of the sliding counting window in seconds (`gt=0`). |
| `max_count` | `int` | `10` | Maximum count allowed within the window under normal operation (`gt=0`). |
| `provenance` | `BaselineProvenance` | `CONFIGURED_DEFAULT` | Provenance label distinguishing configured defaults from empirical data. |
| `description` | `str | None` | — | Rationale for the limit. |

---

## 4. Configured Agent Profiles

Derived from the Phase 2 simulation setup:

### 1. Planner Agent (`agent-planner`)
* **Role**: System Orchestrator coordinating tasks across worker agents.
* **Expected Targets**: `agent-analysis`, `agent-finance`, `agent-research`, `service-notification`.
  *(Note: `service-notification` is a legitimate notification recipient per Workflow 4 of `NORMAL_OPERATION`, though it has no persistent relationship).*
* **Expected Tools**: None (`[]`).
* **Expected Resources**: None (`[]`).
* **Expected Actions**: `["DELEGATE", "MESSAGE"]`.
* **Expected Relationships**: `rel-planner-analysis`, `rel-planner-finance`, `rel-planner-research`.
* **Frequency Limits**:
  * `ALL`: max 20 events per 60s window.
  * `MESSAGE`: max 15 events per 60s window.
  * `DELEGATE`: max 10 events per 60s window.

### 2. Research Agent (`agent-research`)
* **Role**: Knowledge researcher querying search tools and document databases.
* **Expected Targets**: `agent-planner`, `tool-search`.
* **Expected Tools**: `tool-search`.
* **Expected Resources**: `resource-knowledge-db` (reachable via `tool-search` → `service-knowledge-api` → `resource-knowledge-db`).
* **Expected Actions**: `["EXECUTE", "INVOKE", "MESSAGE", "READ"]`.
* **Expected Relationships**: `rel-research-search`.
* **Frequency Limits**:
  * `ALL`: max 15 events per 60s window.
  * `INVOKE`: max 10 events per 60s window.
  * `MESSAGE`: max 10 events per 60s window.
  * `READ`: max 10 events per 60s window.
* **Prohibited Honeypots / Unexpected Entities**: `tool-admin`, `tool-database`, `service-finance-api`, `resource-credential-store`.

### 3. Analysis Agent (`agent-analysis`)
* **Role**: Data analyst executing statistical algorithms.
* **Expected Targets**: `agent-planner`, `tool-analysis`.
* **Expected Tools**: `tool-analysis`.
* **Expected Resources**: None (`[]`).
* **Expected Actions**: `["EXECUTE", "INVOKE", "MESSAGE"]`.
* **Expected Relationships**: `rel-analysis-tool`.
* **Frequency Limits**:
  * `ALL`: max 15 events per 60s window.
  * `INVOKE`: max 10 events per 60s window.
  * `MESSAGE`: max 10 events per 60s window.

### 4. Finance Agent (`agent-finance`)
* **Role**: Financial auditor and reporter operating on financial ledger databases.
* **Expected Targets**: `agent-planner`, `service-finance-api`.
* **Expected Tools**: None (`[]`).
* **Expected Resources**: `resource-financial-db` (reachable via `service-finance-api` → `resource-financial-db`).
* **Expected Actions**: `["ACCESS", "MESSAGE", "READ", "WRITE"]`.
* **Expected Relationships**: `rel-finance-finance-api`.
* **Frequency Limits**:
  * `ALL`: max 15 events per 60s window.
  * `READ`: max 10 events per 60s window.
  * `WRITE`: max 10 events per 60s window.
  * `MESSAGE`: max 10 events per 60s window.

---

## 5. Frequency Baselines & Assumptions

### Distinction: Configured Defaults vs. Empirically Learned Metrics
* **Configured Defaults (`CONFIGURED_DEFAULT`)**:
  The limits configured in Phase 5 are **deterministic simulation defaults**. They are calculated by observing the 15-event `NORMAL_OPERATION` scenario and applying a 2x–5x headroom multiplier to accommodate standard operational jitter and multi-iteration tasks.
* **Not Claimed as Machine-Learned Production Limits**:
  The prototype does **not** claim that 15 simulation events constitute a statistically significant training corpus. Labelling limits as `CONFIGURED_DEFAULT` maintains academic and engineering honesty.
* **Detection Decoupling**:
  Frequency limits define the baseline envelope. Detecting a violation or spike belongs to Phase 7 (`SignalCategory.FREQUENCY_SPIKE`).

---

## 6. Service API ([`BaselineService`](file:///c:/Users/admin/Desktop/CyberSentinel/app/baseline/service.py))

```python
from app.simulation.setup import build_default_environment
from app.baseline.service import BaselineService

# Initialization
env = build_default_environment()
service = BaselineService.from_environment(env)

# Profile lookup
profile = service.get_profile("agent-research")

# Target, tool, and resource checks
service.is_expected_target("agent-research", "tool-search")       # True
service.is_expected_target("agent-research", "tool-admin")        # False
service.is_expected_tool("agent-research", "tool-search")         # True
service.is_expected_resource("agent-research", "resource-knowledge-db") # True
service.is_expected_resource("agent-research", "resource-credential-store") # False

# Rate limit lookup
limit = service.get_frequency_limit("agent-research", "INVOKE")
# FrequencyLimit(category="INVOKE", window_seconds=60, max_count=10, ...)

# Structural validation against simulation environment
issues = service.validate_against_environment(env)
# issues == [] (valid)

# Deterministic JSON snapshot
snapshot = service.get_snapshot()
```

---

## 7. Known Limitations & Future Work

1. **Static Frequency Windows**: Windows are fixed-duration sliding periods (60s). Dynamic adaptive windows are not currently modeled.
2. **Context Parameter Constraints**: Profiles currently constrain targets, tools, resources, actions, and rates. Fine-grained parameter schema constraints (e.g. query payload size limits) will be handled in policy rules.
3. **No Automatic Ingestion Mutation**: The baseline does not learn dynamically from live events. Dynamic baseline adjustments require explicit administrative reload (`service.reload(env)`).
