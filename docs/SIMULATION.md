# CyberSentinel — Simulation Environment

## Purpose

The simulation layer creates a deterministic multi-agent environment for security analysis.
It models agents, tools, services, and resources; establishes legitimate relationships
between them; and generates reproducible sequences of `RuntimeEvent` objects.

The simulation layer does **NOT** perform threat detection, risk scoring, blast-radius
estimation, or containment. It only creates the world and produces telemetry.

## Architecture

```
app/simulation/
├── __init__.py        # Package exports
├── environment.py     # SimulationEnvironment (registry + event generation)
├── setup.py           # Entity creation + normal topology
└── scenarios.py       # Named scenario execution (NORMAL_OPERATION)
```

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

### Relationships NOT present in normal topology

These paths do not exist and would be suspicious if observed:

- Research Agent → Finance API (**cross-domain**)
- Research Agent → Admin Tool (**privilege escalation**)
- Research Agent → Financial DB (**unauthorized data access**)
- Any Agent → Credential Store (**no direct agent access**)
- Analysis Agent → Finance API (**cross-domain**)

## Normal Workflows

### NORMAL_OPERATION Scenario

The scenario generates **15 deterministic RuntimeEvent objects** across 4 workflows:

#### Workflow A — Research Pipeline (5 events)

| Step | Source | Target | Action | Permission |
|------|--------|--------|--------|------------|
| 1 | Planner | Research Agent | MESSAGE | DELEGATE |
| 2 | Research Agent | Search Tool | INVOKE | EXECUTE |
| 3 | Search Tool | Knowledge API | READ | READ |
| 4 | Knowledge API | Knowledge DB | READ | READ |
| 5 | Research Agent | Planner | MESSAGE | MESSAGE |

#### Workflow B — Analysis Pipeline (3 events)

| Step | Source | Target | Action | Permission |
|------|--------|--------|--------|------------|
| 6 | Planner | Analysis Agent | MESSAGE | DELEGATE |
| 7 | Analysis Agent | Analysis Tool | INVOKE | EXECUTE |
| 8 | Analysis Agent | Planner | MESSAGE | MESSAGE |

#### Workflow C — Finance Pipeline (6 events)

| Step | Source | Target | Action | Permission |
|------|--------|--------|--------|------------|
| 9 | Planner | Finance Agent | MESSAGE | DELEGATE |
| 10 | Finance Agent | Finance API | READ | READ |
| 11 | Finance API | Financial DB | READ | READ |
| 12 | Finance Agent | Finance API | WRITE | WRITE |
| 13 | Finance API | Financial DB | WRITE | WRITE |
| 14 | Finance Agent | Planner | MESSAGE | MESSAGE |

#### Workflow D — Notification (1 event)

| Step | Source | Target | Action |
|------|--------|--------|--------|
| 15 | Planner | Notification Service | MESSAGE |

## Runtime Event Generation

Every interaction produces a `RuntimeEvent` conforming to the Phase 1 model:

```python
RuntimeEvent(
    event_id=str(uuid4()),        # Unique per event
    timestamp=sim_clock.tick(),    # Deterministic simulation time
    source_id="agent-research",   # Registered entity ID
    target_id="tool-search",      # Registered entity ID
    source_type=NodeType.AGENT,   # Auto-resolved from registry
    target_type=NodeType.TOOL,    # Auto-resolved from registry
    action="INVOKE",              # Action type
    permission="EXECUTE",         # Permission used
    parameters={...},             # Action-specific data
    status=EventStatus.PENDING,   # Always PENDING at generation
    context={"workflow": "...", "step": N},
)
```

Key properties:
- `source_type` and `target_type` are auto-resolved from the environment registry using `NodeType` enum
- All source/target IDs are validated against registered entities
- Events are generated with `PENDING` status (not yet evaluated by security engines)
- Every event includes workflow context (`workflow` name and `step` number)

## Deterministic Simulation Design

### Simulation Clock

The environment uses a controllable simulation clock instead of wall-clock time:

- **Start**: `2026-01-01T00:00:00Z`
- **Step**: 1 second per event
- **Result**: Event N gets timestamp `2026-01-01T00:00:N`

This ensures:
- Timestamps are monotonically increasing
- The same scenario produces identical timestamps across runs
- Tests can assert exact timestamp values

### Entity IDs

All entities use deterministic string IDs (e.g., `agent-planner`, `tool-search`) instead
of random UUIDs. This ensures:
- Tests can reference entities directly
- Scenarios produce identical source/target sequences
- Event ordering is fully reproducible

### Event IDs

Event IDs remain random UUIDs (they identify individual event instances, not scenario
structure). The scenario's *behavior* — actions, sources, targets, timestamps, parameters —
is fully deterministic.

## Reset Behavior

`SimulationEnvironment.reset()` clears:
- All registered agents, tools, services, resources
- All relationships
- All accumulated events
- Resets the simulation clock to `2026-01-01T00:00:00Z`

After reset, `build_default_environment()` can be called to reconstruct the identical
initial state.

## Usage

```python
from app.simulation import build_default_environment, run_scenario

# Build the environment
env = build_default_environment()

# Run NORMAL_OPERATION
events = run_scenario(env, "NORMAL_OPERATION")

# Inspect results
for event in events:
    print(f"{event.source_id} → {event.target_id}: {event.action}")

# Reset and re-run (deterministic)
env.reset()
env = build_default_environment()
events2 = run_scenario(env, "NORMAL_OPERATION")
# events2 will have same actions, sources, targets, timestamps as events
```
