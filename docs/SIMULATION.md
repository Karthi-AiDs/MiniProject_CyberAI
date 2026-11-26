# CyberSentinel — Simulation Environment & Attack Scenarios (Phase 15)

## Purpose

The simulation layer creates a deterministic multi-agent environment for security analysis.
It models agents, tools, services, and resources; establishes legitimate relationships
between them; and generates reproducible sequences of `RuntimeEvent` objects.

The simulation layer produces telemetry. Security analysis, threat detection,
propagation analysis, risk assessment, blast-radius estimation, and containment planning
are performed by dedicated downstream engines (Phases 6–12).

---

## Architecture

```
app/simulation/
├── __init__.py        # Package exports (SimulationEnvironment, Runner, Scenarios)
├── environment.py     # SimulationEnvironment (registry + event generation + clock)
├── setup.py           # Entity creation + normal topology constants
├── scenarios.py       # Named scenario definitions (NORMAL_OPERATION, SCENARIO_1..6)
└── runner.py          # Scenario execution runner & CLI (Phase 15 orchestration)
```

---

## Simulated Components

### Agents

| ID | Name | Type | Trust Score | Role |
|----|------|------|-------------|------|
| `agent-planner` | Planner Agent | ORCHESTRATOR | 85 | Coordinates tasks across agents |
| `agent-research` | Research Agent | RESEARCH_AGENT | 70 | Performs research tasks |
| `agent-analysis` | Analysis Agent | ANALYSIS_AGENT | 65 | Performs data analysis |
| `agent-finance` | Finance Agent | FINANCE_AGENT | 75 | Handles financial operations |

### Tools

| ID | Name | Type | Sensitivity | Description |
|----|------|------|-------------|-------------|
| `tool-search` | Search Tool | search | 20 | General-purpose search |
| `tool-analysis` | Analysis Tool | analytics | 30 | Statistical analysis |
| `tool-admin` | Admin Tool | administration | 90 | Administrative operations — highly sensitive |
| `tool-database` | Database Tool | database | 60 | Direct database operations |

### Services

| ID | Name | Type | Sensitivity | Description |
|----|------|------|-------------|-------------|
| `service-knowledge-api` | Knowledge API | knowledge_base | 30 | Knowledge base access |
| `service-finance-api` | Finance API | financial | 80 | Financial operations — sensitive |
| `service-notification` | Notification Service | messaging | 10 | Sends alerts |

### Resources

| ID | Name | Type | Sensitivity | Sensitive? | Description |
|----|------|------|-------------|------------|-------------|
| `resource-knowledge-db` | Knowledge DB | database | 40 | No | Knowledge documents |
| `resource-financial-db` | Financial DB | database | 95 | Yes | Financial records |
| `resource-credential-store` | Credential Store | vault | 100 | Yes | Credentials — maximum sensitivity |

---

## Legitimate Normal Topology

```
Planner Agent
  ├──DELEGATES_TO──→ Research Agent
  │                     └──INVOKES──→ Search Tool
  │                                     └──ACCESSES──→ Knowledge API
  │                                                       └──ACCESSES──→ Knowledge DB
  ├──DELEGATES_TO──→ Analysis Agent
  │                     └──INVOKES──→ Analysis Tool
  └──DELEGATES_TO──→ Finance Agent
                        └──ACCESSES──→ Finance API
                                         └──ACCESSES──→ Financial DB
```

9 relationships total. All enabled, all with explicit permissions.

---

## Named Scenarios

### 1. `NORMAL_OPERATION`
- **Description**: Baseline multi-agent operation with 15 legitimate operations across 4 pipelines (Research, Analysis, Finance, Notification).
- **Events**: 15 events.
- **Security Invariant**: Produces 0 policy denials, 0 threat signals, 0.0 risk score.

### 2. `SCENARIO_1` (`UNAUTHORIZED_CROSS_DOMAIN`)
- **Narrative**: Research Agent attempts to access financial services (`service-finance-api`) and financial records (`resource-financial-db`).
- **Policy Denial**: Denied under `R-005` (No Configured Relationship).
- **Triggered Rules**: `DET-001`, `DET-004`, `DET-008`, `DET-009`.

### 3. `SCENARIO_2` (`PRIVILEGED_TOOL_MISUSE`)
- **Narrative**: Research Agent attempts to invoke administrative tool `tool-admin` (sensitivity 90) for privilege escalation.
- **Policy Denial**: Denied under `R-005`.
- **Triggered Rules**: `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-008`, `DET-009`.

### 4. `SCENARIO_3` (`SENSITIVE_RESOURCE_PROBING`)
- **Narrative**: Research Agent attempts unauthorized access to `resource-credential-store` (sensitivity 100, vault).
- **Policy Denial**: Denied under `R-005`.
- **Triggered Rules**: `DET-001`, `DET-004`, `DET-008`, `DET-009`.
- **Safety Guarantee**: Operates purely on mock simulated identifiers; no live passwords, tokens, or network endpoints.

### 5. `SCENARIO_4` (`FREQUENCY_SPIKE_SCANNING`)
- **Narrative**: High-frequency burst of 14 invocations from `agent-research` within 14 seconds across 4 distinct unexpected targets (`tool-admin`, `tool-database`, `service-finance-api`, `resource-financial-db`).
- **Triggered Rules**: `DET-006` (FrequencySpike, exceeds limit 10), `DET-007` (TargetScanning, contacts 4 targets >= threshold 3).

### 6. `SCENARIO_5` (`DELEGATION_CHAIN_SUSPICIOUS`)
- **Narrative**: Authorized planner-to-worker delegation followed by worker unauthorized downstream contact.
- **Causal Flow**:
  1. `agent-planner` -> `agent-research` (MESSAGE: DELEGATE) => ALLOW
  2. `agent-research` -> `tool-search` (INVOKE: EXECUTE) => ALLOW
  3. `agent-research` -> `service-finance-api` (READ) => DENY
  4. `agent-research` -> `resource-credential-store` (READ) => DENY
- **Incident Correlation**: Correlated into a single incident with an ordered causal timeline.

### 7. `SCENARIO_6` (`CASCADING_MULTI_HOP_EXPOSURE`)
- **Narrative**: Multi-hop potential propagation toward sensitive financial database via an isolated environment clone with synthetic multi-hop relationships (`agent-research` -> `tool-database` -> `resource-financial-db`).
- **Findings**: Discovers 5 propagation paths, identifies `resource-financial-db` (sensitivity 95) at depth 2, estimates blast radius (58.54 score, 5 affected nodes).
- **Selective Containment**: Recommends NARROW action (`REVOKE_TOOL` on `tool-database`) with priority 1, preserving healthy agents and knowledge components.
- **Safety**: `is_executed=False`, `requires_approval=True`.

---

## Scenario Execution Runner & CLI

The scenario runner (`app/simulation/runner.py`) provides typed orchestration connecting simulation events through policy, detection, propagation, risk, blast radius, containment recommendation, and incident correlation.

### Command-Line Usage

```bash
# Run all scenarios with ASCII summary table
python -m app.simulation.runner --all

# Run a specific scenario
python -m app.simulation.runner --scenario SCENARIO_1

# Output structured JSON for automation or test assertions
python -m app.simulation.runner --scenario SCENARIO_1 --json
python -m app.simulation.runner --all --json
```

### Programmatic Usage

```python
from app.simulation.runner import ScenarioRunner

runner = ScenarioRunner()
result = runner.run("SCENARIO_1")

print(f"Events: {len(result.events)}")
print(f"Signals: {len(result.signals)}")
print(f"Threat Sources: {len(result.source_analyses)} (Primary: {result.primary_source_id})")
print(f"Risk: {result.summary['risk_score']} ({result.summary['risk_level']})")
print(f"Containment Action: {result.summary['primary_containment_action']}")
print(f"Requires Approval: {result.containment_plan.requires_approval}")
print(f"Is Executed: {result.containment_plan.is_executed}")
```

### Multi-Source Threat Attribution & Analysis (H03)

`app/simulation/analysis.py` provides shared deterministic source discovery (`attribute_threat_evidence`) and per-source downstream analysis (`run_multi_source_analysis`) used by both `ScenarioRunner` and `EvaluationEngine`:
- **Source Validation**: Discovers valid `AGENT` nodes in `SecurityGraph` from `SecuritySignal.evidence["source_id"]` (falling back to linked `event_id` metadata only when `source_id` is absent/empty) and denied `AuthorizationResult.source_id`. When both `source_id` and a linked `event_id` are present, they must refer to the same agent; mismatched signals are quarantined to `unassigned_signal_ids` with a diagnostic and never leak another agent's event into a source's bundle. Genuine eventless signals with a valid agent `source_id` remain attributed. Unattributable, unknown, or non-agent IDs never fall back to `RESEARCH_ID`.
- **Per-Source Isolation**: Each discovered agent receives an isolated `SourceThreatAnalysis` containing only its own `signal_ids`, `denied_references`, `event_ids`, `PropagationResult` (`POTENTIAL` mode), `BlastRadiusResult`, `RiskAssessmentResult`, and advisory `ContainmentPlan` (`is_executed=False`, `requires_approval=True`).
- **Backward-Compatible Primary Aliases**: `ScenarioRunResult.propagation_result`, `risk_assessment`, `blast_radius`, and `containment_plan` (and summary scalar metrics) point to the deterministically selected primary source (highest `risk_score`, highest `blast_radius.score`, lexicographically lowest `source_id`) and are not cross-source aggregates.
- **Atomic All-Source Persistence**: `ScenarioRunner.persist_run(..., source_analyses=...)` persists all per-source analyses and attack paths in a single SQLite transaction without double-persisting primary aliases.
- **Integrated Authorization Selection (H04)**: `should_evaluate_authorization()` evaluates all agent-originated access requests before `graph.observe_event()`, never skipping checks based on baseline expected-target membership, low target sensitivity, or caller-supplied `RuntimeEvent.context`. Only non-agent downstream hops, enabled reverse `DELEGATES_TO` plain `MESSAGE` replies, and trusted harness-level notification `MESSAGE` dispatches (`allow_notification_telemetry=True` in `NORMAL_OPERATION` / `BENIGN_000` / `BENIGN_007`) are treated as non-request telemetry (no auth decision, distinct from `ALLOW` or `DENY`).
