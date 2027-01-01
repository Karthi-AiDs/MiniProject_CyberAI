# CyberSentinel — Backend-First Implementation Plan v2

## Project Definition

**CyberSentinel** is a graph-based runtime security system for multi-agent environments.

Its purpose is to:

1. Observe runtime interactions.
2. Represent agents, tools, services, and resources as a dynamic security graph.
3. Detect suspicious behavior using explainable rules.
4. Trace possible attack propagation paths.
5. Estimate blast radius.
6. Calculate threat risk.
7. Recommend selective containment.
8. Preserve unaffected components.
9. Maintain complete event and audit history.

The project is a controlled simulation/prototype. It does not control real vehicles, real ECUs, production infrastructure, or perform destructive real-world security operations.

The core product is the **security engine**, not the dashboard.

---

# 1. Technology Stack

The implementation must align with the project's documented stack.

| Layer | Technology |
|---|---|
| Language | Python |
| API | FastAPI |
| Data validation / contracts | Pydantic |
| Security graph | NetworkX |
| Persistence | SQLite |
| Testing | pytest |
| Graph visualization | PyVis |
| Dashboard | Streamlit |

Do not replace this stack with Node.js/TypeScript/Express unless an explicit architectural decision is made later.

Do not introduce microservices, Kubernetes, Neo4j, cloud infrastructure, ML pipelines, or other production infrastructure during the MVP.

---

# 2. Core Security Workflow

The backbone of CyberSentinel is:

```text
Simulated Multi-Agent Environment
                ↓
          Runtime Monitor
                ↓
          Event Ingestion
                ↓
       ┌────────┼────────┐
       ↓        ↓        ↓
   Behavior  Policy   Context
   Analysis  Checks   Signals
       └────────┼────────┘
                ↓
       Dynamic Security Graph
             NetworkX
                ↓
         Threat Detection
                ↓
     Attack Propagation Analysis
                ↓
       Risk + Blast Radius
                ↓
      Selective Containment
                ↓
       ┌────────┼────────┐
       ↓        ↓        ↓
     Events   Incidents  Audit
                ↓
        FastAPI / Dashboard
```

The most important conceptual pipeline is:

```text
DETECT
   ↓
TRACE
   ↓
ASSESS
   ↓
CONTAIN
   ↓
CONTINUE SAFELY
```

The project should demonstrate that an incident can be contained without unnecessarily shutting down unaffected agents.

---

# 3. Architecture Principles

## 3.1 Security engine first

The backend security engine must be complete and testable before significant dashboard development.

## 3.2 Deterministic security decisions

Authorization, risk, propagation, blast radius, and containment recommendations must be explainable and reproducible.

Do not use an LLM as the authoritative security decision-maker.

## 3.3 Separation of concerns

Keep these responsibilities separate:

```text
Graph
    = What is connected?

Monitoring
    = What happened?

Detection
    = Is this behavior suspicious?

Authorization / Policy
    = Is this action allowed?

Propagation
    = Where could the threat move?

Risk
    = How dangerous is it?

Blast Radius
    = How much could be affected?

Containment
    = What is the smallest practical boundary to restrict?
```

## 3.4 Auditability

Every security-significant event and state-changing action must leave an auditable record.

## 3.5 Safe prototype behavior

Containment actions are initially recommendations/simulations.

The MVP must not perform destructive real-world actions.

---

# 4. Domain Model

The graph must represent more than agents.

## 4.1 Agent

```python
Agent(
    id: str,
    name: str,
    type: AgentType,
    status: AgentStatus,
    trust_score: int,
    capabilities: list[str],
    metadata: dict,
    created_at: datetime,
    updated_at: datetime
)
```

Example types:

```text
ORCHESTRATOR
DATA_AGENT
ANALYSIS_AGENT
RESEARCH_AGENT
FINANCE_AGENT
USER_AGENT
```

Statuses:

```text
ACTIVE
SUSPENDED
QUARANTINED
DISABLED
```

Trust score:

```text
0–100
```

---

## 4.2 Tool

```python
Tool(
    id: str,
    name: str,
    tool_type: str,
    sensitivity: int,
    capabilities: list[str],
    status: str,
    metadata: dict
)
```

Examples:

```text
Search Tool
Admin Tool
File Tool
Database Tool
```

---

## 4.3 Service / API

```python
Service(
    id: str,
    name: str,
    service_type: str,
    sensitivity: int,
    status: str,
    metadata: dict
)
```

Examples:

```text
Knowledge API
Finance API
Notification Service
Authentication Service
```

---

## 4.4 Resource

```python
Resource(
    id: str,
    name: str,
    resource_type: str,
    sensitivity: int,
    permissions: list[str],
    metadata: dict
)
```

Examples:

```text
Knowledge DB
Financial DB
Credential Store
Private Files
```

---

## 4.5 Relationship

Relationships represent observed or configured communication, trust, invocation, access, or data flow.

```python
Relationship(
    id: str,
    source_id: str,
    target_id: str,
    relationship_type: str,
    permissions: list[str],
    risk: float,
    enabled: bool,
    timestamp: datetime,
    metadata: dict
)
```

Relationship types may include:

```text
COMMUNICATES_WITH
INVOKES
ACCESSES
TRUSTS
DELEGATES_TO
DATA_FLOW
```

The existence of a graph edge must not automatically imply unrestricted authorization.

---

## 4.6 Runtime Event

This is the raw security telemetry object.

```python
RuntimeEvent(
    event_id: str,
    timestamp: datetime,
    source_id: str,
    target_id: str,
    source_type: str,
    target_type: str,
    action: str,
    permission: str | None,
    resource_id: str | None,
    parameters: dict,
    status: str,
    context: dict
)
```

Examples of actions:

```text
MESSAGE
INVOKE
READ
WRITE
EXECUTE
DELETE
DELEGATE
```

---

## 4.7 Security Signal

Every detection rule should produce structured evidence.

```python
SecuritySignal(
    signal_id: str,
    rule_id: str,
    category: str,
    severity: str,
    score: float,
    description: str,
    evidence: dict,
    timestamp: datetime
)
```

---

## 4.8 Attack Path

```python
AttackPath(
    path_id: str,
    source_id: str,
    target_id: str,
    nodes: list[str],
    edges: list[str],
    depth: int,
    sensitive_targets: list[str],
    risk: float
)
```

---

## 4.9 Blast Radius

```python
BlastRadius(
    score: float,
    affected_nodes: list[str],
    affected_resources: list[str],
    max_path_depth: int,
    risky_path_count: int,
    explanation: str
)
```

---

## 4.10 Incident

```python
Incident(
    incident_id: str,
    severity: str,
    status: str,
    source_id: str,
    target_id: str | None,
    event_ids: list[str],
    attack_paths: list[str],
    risk_score: float,
    blast_radius_score: float,
    detection_reason: str,
    containment_status: str,
    created_at: datetime,
    updated_at: datetime,
    resolution: str | None
)
```

Incident statuses:

```text
OPEN
INVESTIGATING
RESOLVED
DISMISSED
```

---

## 4.11 Containment Recommendation

```python
ContainmentRecommendation(
    action: str,
    target_id: str,
    reason: str,
    risk_reduction: float,
    preserved_nodes: list[str],
    blocked_paths: list[str],
    reversible: bool
)
```

Possible actions:

```text
MONITOR
RESTRICT_EDGE
BLOCK_EDGE
REVOKE_TOOL
ISOLATE_AGENT
```

---

## 4.12 Audit Record

```python
AuditRecord(
    audit_id: str,
    timestamp: datetime,
    actor_id: str,
    action: str,
    entity_type: str,
    entity_id: str,
    before: dict | None,
    after: dict | None,
    metadata: dict
)
```

Audit history should be append-only.

---

# 5. Security Graph

Use NetworkX as the graph engine.

## Nodes

The graph must support:

```text
AGENT
TOOL
SERVICE
RESOURCE
```

## Edges

Edges may represent:

```text
communication
invocation
access
trust
delegation
data flow
```

## Node attributes

At minimum:

```text
type
status
sensitivity
risk
permissions
trust
```

## Edge attributes

At minimum:

```text
relationship
permission
risk
timestamp
enabled
```

## Graph responsibilities

Implement:

```text
add_node()
remove_node()
add_edge()
remove_edge()
get_neighbors()
get_relationship()
has_relationship()
find_path()
find_all_paths()
reachable_nodes()
get_subgraph()
find_sensitive_targets()
```

The graph engine must only provide structural information.

It must not make the final threat or containment decision.

---

# 6. Runtime Monitor

Create a runtime monitoring component that converts simulated actions into structured events.

Responsibilities:

```text
observe interaction
↓
normalize action
↓
validate event schema
↓
emit RuntimeEvent
↓
update graph state
↓
send event to detection pipeline
```

The monitor must capture:

```text
source
destination
action
permission
resource
timestamp
status
parameters/context
```

This is the project's telemetry layer.

---

# 7. Normal Behavior Baseline

Before attack simulations, define normal behavior.

For each agent, record a lightweight baseline:

```text
normal targets
normal tools
normal resources
normal actions
normal request frequency
normal relationships
```

Example:

```text
Research Agent

Normal:
Search Tool
Knowledge API
Knowledge DB

Unexpected:
Admin Tool
Finance API
Credential Store
```

The baseline should be simple, explainable and deterministic.

Avoid ML for the MVP.

---

# 8. Authorization / Policy Engine

Authorization is one security signal within the larger threat pipeline.

Create a separate policy engine.

Policy evaluation should answer:

```text
Who is requesting?
Who is being targeted?
What action is requested?
What permission is granted?
What resource is involved?
Is the relationship enabled?
Is the operation permitted by policy?
```

Rules should be independently testable.

Minimum rules:

```text
R-001 Unknown source → DENY
R-002 Unknown target → DENY
R-003 Disabled/quarantined source → DENY
R-004 Disabled/quarantined target → DENY
R-005 No authorized relationship → DENY
R-006 Disabled relationship → DENY
R-007 Permission not granted → DENY
R-008 Sensitive resource + insufficient trust → DENY
R-009 Path access without explicit policy → DENY
R-010 Valid request → ALLOW
```

Every denial should include a human-readable explanation and structured evidence.

---

# 9. Threat Detection Engine

Implement rule-based detection first.

Create independent rules:

```text
UnauthorizedAccessRule
PermissionViolationRule
UnexpectedToolRule
SensitiveResourceRule
PrivilegedOperationRule
FrequencySpikeRule
TargetScanningRule
BehaviorDeviationRule
SuspiciousRelationshipRule
```

Each rule returns zero or more `SecuritySignal` objects.

Example:

```json
{
  "rule_id": "UNEXPECTED_ADMIN_TOOL",
  "category": "BEHAVIOR_DEVIATION",
  "severity": "HIGH",
  "score": 25,
  "description": "Research Agent invoked an administrative tool outside its baseline",
  "evidence": {
    "agent": "research-agent",
    "tool": "admin-tool"
  }
}
```

Do not label every unusual event as malicious.

The system must support false-positive testing.

---

# 10. Attack Propagation Engine

This is a first-class backend module.

Responsibilities:

```text
identify suspicious source
↓
traverse directed graph
↓
discover reachable nodes
↓
discover paths to sensitive nodes/resources
↓
calculate propagation depth
↓
identify affected subgraph
```

Required capabilities:

```text
find_attack_paths()
find_reachable_nodes()
find_sensitive_targets()
calculate_propagation_depth()
identify_affected_subgraph()
```

Example:

```text
Research Agent
      ↓
Search Tool
      ↓
Knowledge API
      ↓
Finance API
      ↓
Financial DB
```

The engine must report the exact path rather than only saying “high risk.”

---

# 11. Blast Radius Engine

Blast radius must remain distinct from risk.

Risk answers:

> How dangerous is the behavior?

Blast radius answers:

> How much of the connected system could potentially be affected?

Use measurable graph properties.

Candidate inputs:

```text
number of reachable nodes
number of affected agents
number of affected tools/services
number of sensitive resources
maximum propagation depth
number of risky paths
sensitivity of reachable resources
```

Output:

```text
affected_nodes
affected_resources
max_path_depth
risky_path_count
blast_radius_score
explanation
```

Example:

```text
Affected agents: 2
Affected services: 1
Sensitive resources: 1
Max path depth: 4
Risky paths: 3

Blast Radius: 72/100
```

The formula must be documented and tested.

---

# 12. Risk Engine

Risk combines evidence from multiple parts of the system.

Inputs may include:

```text
behavior anomaly
permission violation
privileged action
sensitive resource
trust level
propagation depth
affected nodes
risky paths
request frequency
```

Return:

```text
risk_score: 0–100
risk_level
signals
evidence
```

Risk levels:

```text
LOW       0–29
MEDIUM   30–59
HIGH     60–79
CRITICAL 80–100
```

Every risk score must expose its contributing signals.

Example:

```text
Unauthorized access     +30
Privilege escalation    +25
Sensitive resource      +20
Repeated attempts       +15

Total = 90 → CRITICAL
```

Weights must be configurable.

---

# 13. Selective Containment Engine

This is one of the project's main differentiators.

Do NOT implement:

```text
Threat detected
→ shut down everything
```

Instead:

```text
Threat detected
↓
Affected subgraph identified
↓
Potential containment boundaries evaluated
↓
Smallest practical dangerous boundary selected
↓
Healthy components preserved
```

Containment actions:

```text
MONITOR
RESTRICT_EDGE
BLOCK_EDGE
REVOKE_TOOL
ISOLATE_AGENT
```

The engine should return a recommendation such as:

```json
{
  "action": "BLOCK_EDGE",
  "target_id": "researcher->finance-api",
  "reason": "This edge is the highest-risk propagation boundary",
  "risk_reduction": 41,
  "preserved_nodes": [
    "planner",
    "search-tool",
    "knowledge-db"
  ],
  "reversible": true
}
```

Containment is simulated/recommended in the MVP.

---

# 14. Incident Correlation

Detection events should be correlated into incidents.

One incident may contain:

```text
multiple runtime events
multiple security signals
multiple attack paths
one risk assessment
one blast-radius assessment
one containment recommendation
```

The incident record should allow investigation later without reconstructing everything from raw logs manually.

---

# 15. Persistence

Use SQLite.

Recommended tables:

```text
agents
tools
services
resources
relationships
policies
runtime_events
security_signals
attack_paths
incidents
containment_actions
audit_records
```

Requirements:

- repositories/interfaces around persistence
- parameterized queries
- schema migrations
- indexes for common security queries
- append-only audit records
- persistence separate from domain logic

Unit tests should still be able to use in-memory repositories/fakes.

---

# 16. FastAPI

The API exposes backend capabilities.

Minimum endpoints:

## System

```text
GET /api/health
GET /api/metrics
```

## Agents

```text
GET /api/agents
GET /api/agents/{id}
POST /api/agents
PATCH /api/agents/{id}
```

## Tools / Services / Resources

```text
GET /api/tools
GET /api/services
GET /api/resources
```

## Relationships

```text
GET /api/relationships
POST /api/relationships
GET /api/relationships/{id}
DELETE /api/relationships/{id}
```

## Runtime Events

```text
POST /api/events
GET /api/events
GET /api/events/{id}
```

## Security Graph

```text
GET /api/graph
```

## Incidents

```text
GET /api/incidents
GET /api/incidents/{id}
PATCH /api/incidents/{id}
GET /api/incidents/{id}/attack-paths
GET /api/incidents/{id}/blast-radius
```

## Simulation

```text
POST /api/simulation/{scenario}
```

## Containment

```text
POST /api/containment/recommend
POST /api/containment/simulate
```

## Audit

```text
GET /api/audit
```

All request bodies must be validated using Pydantic.

---

# 17. Simulation Environment

Build a deterministic simulated environment.

Suggested components:

```text
Planner Agent
Research Agent
Analysis Agent
Finance Agent
```

Tools:

```text
Search Tool
Admin Tool
Database Tool
```

Services:

```text
Knowledge API
Finance API
```

Resources:

```text
Knowledge DB
Financial DB
Credential Store
```

Normal interactions should establish the legitimate graph.

---

# 18. Attack Scenarios

Implement at least these scenarios.

## Scenario 1 — Unauthorized Access

A suspicious agent accesses a target outside its authorized relationship.

Expected:

```text
detection
denial
risk signal
event
possible incident
```

## Scenario 2 — Privilege Escalation

An agent with READ access attempts WRITE/DELETE/EXECUTE.

Expected:

```text
permission violation
increased risk
incident candidate
```

## Scenario 3 — Unauthorized Path Abuse

Example:

```text
A → B → C
```

A attempts to directly access C without an explicit policy.

Expected:

```text
path analysis
policy violation
event
```

## Scenario 4 — Repeated Attempts

A suspicious agent repeatedly requests unauthorized access.

Expected:

```text
repeated-access signal
increased risk
incident
```

## Scenario 5 — Sensitive Resource Abuse

A low-trust or unexpected agent accesses a sensitive resource.

Expected:

```text
sensitive-resource signal
high risk
possible containment
```

## Scenario 6 — Cascading Attack

This is the flagship scenario.

A compromised agent uses a legitimate connection to reach additional components.

Expected complete flow:

```text
Normal
 ↓
Compromise
 ↓
Suspicious Behavior
 ↓
Detection
 ↓
Graph Analysis
 ↓
Attack Path
 ↓
Blast Radius
 ↓
Risk
 ↓
Selective Containment
 ↓
Healthy Components Continue
```

---

# 19. Flagship Cascading Attack

Build one deterministic scenario that clearly demonstrates CyberSentinel's core innovation.

Initial graph:

```text
Planner
   ↓
Research Agent
   ↓
Search Tool
   ↓
Knowledge API
   ↓
Knowledge DB

Finance Agent
   ↓
Finance API
   ↓
Financial DB
```

Attack:

```text
Research Agent
       ↓
Finance API
```

Detection:

```text
unexpected service access
permission violation
sensitive resource exposure
```

Propagation:

```text
Research Agent
       ↓
Finance API
       ↓
Financial DB
```

Blast radius:

```text
Research Agent
Finance API
Financial DB
```

Containment recommendation:

```text
BLOCK Research Agent → Finance API
```

Preserved:

```text
Planner
Search Tool
Knowledge API
Knowledge DB
Finance Agent
```

The implementation must demonstrate that the healthy region continues operating.

---

# 20. Testing Strategy

Testing is mandatory.

## Unit tests

### Graph

```text
node creation
edge creation
node removal
edge removal
neighbors
direct relationships
path finding
reachable nodes
sensitive targets
subgraph extraction
```

### Detection

```text
unauthorized access
privilege escalation
unexpected tool
sensitive resource
frequency spike
target scanning
behavior deviation
```

### Authorization

Test every rule independently and in combinations.

### Risk

```text
individual signals
combined signals
weight calculations
score cap
severity mapping
```

### Blast radius

Test:

```text
zero affected nodes
single path
multiple paths
different depths
sensitive resources
```

### Containment

Test:

```text
monitor
restrict edge
block edge
revoke tool
isolate agent
healthy-node preservation
```

---

# 21. Integration Tests

Test the full pipeline:

```text
Runtime Event
→ Detection
→ Graph
→ Propagation
→ Risk
→ Blast Radius
→ Containment
→ Incident
→ Persistence
→ Audit
```

Also test:

```text
normal event
attack event
repeated attack
cascading attack
```

---

# 22. False Positive Testing

Create legitimate unusual behavior.

Example:

```text
Research Agent performs many Search Tool requests
```

The system should distinguish:

```text
high frequency
```

from:

```text
malicious behavior
```

based on the rest of the available evidence.

Do not automatically classify every unusual event as an attack.

---

# 23. Observability

Expose metrics such as:

```text
total runtime events
allowed events
denied events
security signals
incidents
critical incidents
average processing latency
detection count by rule
average risk
average blast radius
containment recommendations
```

Structured logs should include fields such as:

```text
timestamp
event_id
source
target
action
decision
risk
severity
rule
incident_id
```

---

# 24. Documentation

Create:

```text
docs/
├── ARCHITECTURE.md
├── DOMAIN_MODEL.md
├── GRAPH_MODEL.md
├── RUNTIME_MONITORING.md
├── DETECTION.md
├── AUTHORIZATION.md
├── PROPAGATION.md
├── RISK_MODEL.md
├── BLAST_RADIUS.md
├── CONTAINMENT.md
├── ATTACK_SCENARIOS.md
├── API.md
├── TESTING.md
└── DECISIONS.md
```

Document why architectural decisions were made.

---

# 25. Recommended Repository Structure

```text
cybersentinel/
│
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
│
├── app/
│   ├── main.py
│   │
│   ├── api/
│   │   ├── agents.py
│   │   ├── tools.py
│   │   ├── services.py
│   │   ├── resources.py
│   │   ├── relationships.py
│   │   ├── events.py
│   │   ├── graph.py
│   │   ├── incidents.py
│   │   ├── simulations.py
│   │   ├── containment.py
│   │   └── audit.py
│   │
│   ├── models/
│   │   ├── agent.py
│   │   ├── tool.py
│   │   ├── service.py
│   │   ├── resource.py
│   │   ├── relationship.py
│   │   ├── event.py
│   │   ├── signal.py
│   │   ├── attack_path.py
│   │   ├── blast_radius.py
│   │   ├── incident.py
│   │   └── containment.py
│   │
│   ├── monitoring/
│   │   ├── runtime_monitor.py
│   │   ├── event_ingestion.py
│   │   └── baseline.py
│   │
│   ├── graph/
│   │   ├── security_graph.py
│   │   ├── graph_builder.py
│   │   └── traversal.py
│   │
│   ├── authorization/
│   │   ├── policy_engine.py
│   │   ├── permission_engine.py
│   │   └── rules.py
│   │
│   ├── detection/
│   │   ├── detector.py
│   │   ├── rules.py
│   │   └── signals.py
│   │
│   ├── propagation/
│   │   ├── attack_path.py
│   │   ├── affected_subgraph.py
│   │   └── propagation_engine.py
│   │
│   ├── risk/
│   │   ├── risk_engine.py
│   │   ├── risk_model.py
│   │   └── risk_config.py
│   │
│   ├── blast_radius/
│   │   └── calculator.py
│   │
│   ├── containment/
│   │   ├── containment_engine.py
│   │   ├── actions.py
│   │   └── policies.py
│   │
│   ├── incidents/
│   │   └── incident_service.py
│   │
│   ├── audit/
│   │   └── audit_service.py
│   │
│   ├── simulation/
│   │   ├── environment.py
│   │   ├── normal.py
│   │   └── attacks.py
│   │
│   ├── persistence/
│   │   ├── database.py
│   │   ├── repositories.py
│   │   └── migrations.py
│   │
│   └── common/
│       ├── enums.py
│       ├── errors.py
│       ├── config.py
│       └── logging.py
│
├── tests/
│   ├── unit/
│   │   ├── test_graph.py
│   │   ├── test_detection.py
│   │   ├── test_authorization.py
│   │   ├── test_propagation.py
│   │   ├── test_risk.py
│   │   ├── test_blast_radius.py
│   │   └── test_containment.py
│   │
│   ├── integration/
│   │   ├── test_pipeline.py
│   │   ├── test_incidents.py
│   │   └── test_persistence.py
│   │
│   └── scenarios/
│       ├── test_normal.py
│       ├── test_unauthorized_access.py
│       ├── test_privilege_escalation.py
│       ├── test_lateral_movement.py
│       ├── test_sensitive_resource.py
│       └── test_cascading_attack.py
│
├── data/
│   └── cybersentinel.db
│
└── docs/
    ├── ARCHITECTURE.md
    ├── DOMAIN_MODEL.md
    ├── GRAPH_MODEL.md
    ├── RUNTIME_MONITORING.md
    ├── DETECTION.md
    ├── AUTHORIZATION.md
    ├── PROPAGATION.md
    ├── RISK_MODEL.md
    ├── BLAST_RADIUS.md
    ├── CONTAINMENT.md
    ├── ATTACK_SCENARIOS.md
    ├── API.md
    ├── TESTING.md
    └── DECISIONS.md
```

---

# 26. Implementation Order

Do not implement everything at once.

## Phase 1 — Architecture and domain contracts

Deliver:

```text
models
enums
schemas
interfaces
architecture documentation
```

No dashboard.

---

## Phase 2 — Simulated environment

Deliver:

```text
3–5 agents
tools
services
resources
normal relationships
normal interactions
```

---

## Phase 3 — Runtime telemetry

Deliver:

```text
RuntimeEvent
runtime monitor
event ingestion
event persistence
```

---

## Phase 4 — Dynamic security graph

Deliver:

```text
NetworkX graph
node/edge metadata
graph synchronization
path/reachability operations
```

---

## Phase 5 — Normal behavior baseline

Deliver:

```text
agent profiles
normal targets
normal resources
normal actions
frequency baselines
```

---

## Phase 6 — Authorization and policy

Deliver:

```text
policy engine
permission evaluation
explainable decisions
authorization tests
```

---

## Phase 7 — Detection

Deliver:

```text
rule-based detector
security signals
behavior deviation detection
attack indicators
```

---

## Phase 8 — Propagation analysis

Deliver:

```text
attack paths
reachable nodes
affected subgraph
sensitive targets
propagation depth
```

---

## Phase 9 — Risk engine

Deliver:

```text
weighted risk score
severity mapping
evidence
configurable weights
```

---

## Phase 10 — Blast radius

Deliver:

```text
affected nodes
affected resources
path depth
risky path count
blast radius score
```

---

## Phase 11 — Selective containment

Deliver:

```text
containment engine
minimum-boundary logic
recommendations
preserved-node calculation
simulated actions
```

---

## Phase 12 — Incident correlation

Deliver:

```text
incident creation
incident lifecycle
event association
signal association
path association
risk association
containment association
```

---

## Phase 13 — SQLite persistence

Finalize persistence for all domain data.

---

## Phase 14 — FastAPI

Expose all stable backend capabilities through REST APIs.

---

## Phase 15 — Attack simulation

Implement deterministic scenarios.

The cascading attack must be the primary demo.

---

## Phase 16 — Automated testing

Complete:

```text
unit
integration
scenario
false-positive
```

tests.

---

## Phase 17 — Observability

Add:

```text
structured logging
metrics
processing latency
security statistics
```

---

## Phase 18 — Backend hardening

Add:

```text
input validation
safe error handling
configuration
rate limiting where appropriate
safe logging
secret handling
```

---

## Phase 19 — Dashboard

Only after the security engine is stable.

Use:

```text
Streamlit
PyVis
```

The dashboard should consume backend APIs/state.

---

## Phase 20 — Browser verification

Use Playwright MCP to validate complete user workflows.

Examples:

```text
Create / load environment
      ↓
Run normal scenario
      ↓
Run cascading attack
      ↓
Open incident
      ↓
Inspect attack path
      ↓
Inspect blast radius
      ↓
Inspect containment recommendation
      ↓
Verify safe agents remain active
```

---

# 27. Definition of Done

The backend is MVP-complete when this flow works end-to-end:

```text
1. Start simulated environment

2. Establish normal graph

3. Execute normal interactions

4. Runtime Monitor records events

5. Graph updates

6. Launch controlled attack

7. Threat detector generates signals

8. Propagation engine discovers attack path

9. Blast Radius engine identifies affected region

10. Risk engine calculates threat severity

11. Containment engine recommends minimum practical containment

12. Incident is created

13. All evidence is persisted

14. Audit trail records security actions

15. Healthy components continue

16. Automated tests verify the entire flow
```

---

# 28. Success Metrics

Measure actual results from the implementation.

## Detection

```text
Detection rate
False positive rate
Detection latency
```

## Graph / propagation

```text
Attack-path identification accuracy
Reachability correctness
Propagation depth
```

## Blast radius

```text
Affected nodes identified correctly
Sensitive resources identified correctly
Blast-radius estimation consistency
```

## Containment

```text
Dangerous path blocked
Healthy components preserved
Containment effectiveness
```

## Performance

```text
Event processing latency
Average authorization latency
Average graph analysis latency
```

Do not invent performance or detection values for the presentation. Generate them from actual experiments.

---

# 29. Future Extensions — Not MVP

Potential future work:

```text
LLM-based incident summaries
Adaptive trust management
Advanced anomaly detection
Neo4j / graph database
Event streaming
Real-time graph updates
SIEM integration
Automated response
Cloud deployment
Distributed agents
Threat intelligence
```

An LLM may later summarize structured evidence, but must remain separated from authoritative security policy and privileged execution.

---

# 30. Important Non-Goals

Do not claim:

```text
production-grade cybersecurity
guaranteed attack prevention
real-world autonomous attack prevention
real vehicle control
real ECU control
full ML detection
enterprise SOC/SIEM integration
production cloud deployment
```

This is a controlled, explainable security prototype.

---

# 31. Engineering Workflow for Antigravity

Act as an engineering agent, not a one-shot code generator.

For each phase:

1. Inspect the current repository.
2. Identify existing implementation.
3. Make only the changes required for the current phase.
4. Preserve stable contracts.
5. Run tests.
6. Fix failures.
7. Review security boundaries.
8. Update documentation.
9. Summarize what changed.
10. Stop at the phase boundary.

Do not:

```text
rewrite working modules unnecessarily
introduce unrelated dependencies
create premature abstractions
build the frontend before backend stability
use ML before the deterministic pipeline works
use an LLM for authoritative security decisions
```

---

# 32. Architectural Invariants

These must remain true throughout the project.

```text
1. Runtime activity is observable.

2. Security-relevant interactions are represented in the graph.

3. The graph is separate from policy decisions.

4. Detection is separate from authorization.

5. Risk is separate from blast radius.

6. Blast radius is derived from graph reachability and sensitivity.

7. Containment is based on the affected graph region.

8. Containment should preserve unaffected components whenever possible.

9. Every important security decision is explainable.

10. Every important security action is auditable.

11. Security rules are independently testable.

12. Normal and malicious behavior are reproducible.

13. LLMs are not authoritative security decision-makers.

14. MVP containment is simulated/recommended.

15. The same scenario should produce consistent results.
```

---

# 33. Final Product Narrative

The final demonstration should communicate this story:

```text
A multi-agent system is operating normally.

        ↓

One agent begins suspicious behavior.

        ↓

CyberSentinel observes the runtime event.

        ↓

The security graph reveals what the suspicious
agent can communicate with and reach.

        ↓

Threat detection identifies suspicious behavior.

        ↓

Propagation analysis traces the possible attack path.

        ↓

Blast-radius analysis estimates the affected region.

        ↓

Risk analysis determines severity.

        ↓

Selective containment identifies the smallest
practical dangerous boundary.

        ↓

The dangerous path is blocked / agent isolated.

        ↓

Healthy agents continue operating.
```

Core product principle:

> **Do not simply detect the compromised agent. Understand where the threat can propagate and contain the smallest dangerous boundary while preserving the largest safe region.**
