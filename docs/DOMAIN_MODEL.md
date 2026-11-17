# CyberSentinel — Domain Model

## Overview

The security graph contains four types of nodes and directed relationship edges.
Every entity has a Pydantic model for validation and serialization.

All models are defined in `app/models/` with corresponding `Create`/`Update` schemas
for API input validation.

## Graph Nodes

### Agent (`app/models/agent.py`)
Autonomous software agents with identity, type, trust score, and lifecycle status.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| id | str | No | UUID4 | | Unique identity |
| name | str | Yes | | | Human-readable name |
| type | AgentType | Yes | | enum | ORCHESTRATOR, DATA_AGENT, ANALYSIS_AGENT, RESEARCH_AGENT, FINANCE_AGENT, USER_AGENT |
| status | AgentStatus | No | ACTIVE | enum | ACTIVE, SUSPENDED, QUARANTINED, DISABLED |
| trust_score | int | No | 50 | 0–100 | Numeric trust level |
| capabilities | list[str] | No | [] | | What the agent can do |
| metadata | dict | No | {} | | Extensible metadata |
| created_at | datetime | No | now(UTC) | | Creation timestamp |
| updated_at | datetime | No | now(UTC) | | Last update timestamp |

Derived properties:
- `trust_level` → LOW (0–29), MEDIUM (30–59), HIGH (60–79), VERY_HIGH (80–100)
- `is_active` → True only when status == ACTIVE
- `is_restricted` → True for SUSPENDED, QUARANTINED, DISABLED

### Tool (`app/models/tool.py`)
Invokable tools with sensitivity ratings (Search Tool, Admin Tool, Database Tool).

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| id | str | No | UUID4 | | Unique identity |
| name | str | Yes | | | Human-readable name |
| tool_type | str | Yes | | | Classification of tool |
| sensitivity | int | No | 0 | 0–100 | How sensitive this tool is |
| capabilities | list[str] | No | [] | | What the tool can do |
| status | NodeStatus | No | ACTIVE | enum | ACTIVE, RESTRICTED, DISABLED |
| metadata | dict | No | {} | | Extensible metadata |

### Service (`app/models/service.py`)
External services/APIs (Knowledge API, Finance API).

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| id | str | No | UUID4 | | Unique identity |
| name | str | Yes | | | Human-readable name |
| service_type | str | Yes | | | Classification of service |
| sensitivity | int | No | 0 | 0–100 | How sensitive this service is |
| status | NodeStatus | No | ACTIVE | enum | ACTIVE, RESTRICTED, DISABLED |
| metadata | dict | No | {} | | Extensible metadata |

### Resource (`app/models/resource.py`)
Data stores with sensitivity levels and permission requirements.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| id | str | No | UUID4 | | Unique identity |
| name | str | Yes | | | Human-readable name |
| resource_type | str | Yes | | | Classification of resource |
| sensitivity | int | No | 0 | 0–100 | How sensitive this resource is |
| permissions | list[str] | No | [] | | Required permissions to access |
| status | NodeStatus | No | ACTIVE | enum | ACTIVE, RESTRICTED, DISABLED |
| metadata | dict | No | {} | | Extensible metadata |

Derived: `is_sensitive` → True when sensitivity ≥ 70

## Graph Edges

### Relationship (`app/models/relationship.py`)
Directed edge connecting any two nodes. Carries explicit permissions.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| id | str | No | UUID4 | | Unique identity |
| source_id | str | Yes | | | Origin node ID |
| target_id | str | Yes | | | Destination node ID |
| relationship_type | RelationshipType | Yes | | enum | COMMUNICATES_WITH, INVOKES, ACCESSES, TRUSTS, DELEGATES_TO, DATA_FLOW |
| permissions | list[str] | No | [] | | Explicitly granted permissions |
| risk | float | No | 0.0 | 0.0–100.0 | Risk weight of this edge |
| enabled | bool | No | True | | Whether this relationship is active |
| timestamp | datetime | No | now(UTC) | | When the relationship was established |
| metadata | dict | No | {} | | Extensible metadata |

**Invariant**: The existence of an edge does NOT imply unrestricted access.

## Security Domain Objects

### RuntimeEvent (`app/models/event.py`)
Raw telemetry from observed interactions. Primary input to the security pipeline.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| event_id | str | No | UUID4 | | Unique event identity |
| timestamp | datetime | No | now(UTC) | | When the event occurred |
| source_id | str | Yes | | | Source node ID |
| target_id | str | Yes | | | Target node ID |
| source_type | NodeType | Yes | | enum | AGENT, TOOL, SERVICE, RESOURCE |
| target_type | NodeType | Yes | | enum | AGENT, TOOL, SERVICE, RESOURCE |
| action | str | Yes | | | Action performed |
| permission | str | No | None | | Permission used (if applicable) |
| resource_id | str | No | None | | Resource involved (if applicable) |
| parameters | dict | No | {} | | Action parameters |
| status | EventStatus | No | PENDING | enum | PENDING, ALLOWED, DENIED, FLAGGED |
| context | dict | No | {} | | Additional context |

### SecuritySignal (`app/models/signal.py`)
Structured evidence from detection rules. Carries category, severity, score, and evidence.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| signal_id | str | No | UUID4 | | Unique signal identity |
| rule_id | str | Yes | | | Detection rule that produced this signal |
| category | SignalCategory | Yes | | enum | 9 categories (see enums.py) |
| severity | RiskLevel | Yes | | enum | LOW, MEDIUM, HIGH, CRITICAL |
| score | float | Yes | | 0.0–100.0 | Score contribution from this signal |
| description | str | Yes | | | Human-readable explanation |
| evidence | dict | No | {} | | Supporting evidence |
| timestamp | datetime | No | now(UTC) | | When the signal was generated |

### AttackPath (`app/models/attack_path.py`)
Discovered propagation path through the graph.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| path_id | str | No | UUID4 | | Unique path identity |
| source_id | str | Yes | | | Origin of the path |
| target_id | str | Yes | | | Destination of the path |
| nodes | list[str] | No | [] | | Ordered list of node IDs |
| edges | list[str] | No | [] | | Edge IDs traversed |
| depth | int | No | 0 | | Number of hops |
| sensitive_targets | list[str] | No | [] | | Sensitive nodes reachable |
| risk | float | No | 0.0 | 0.0–100.0 | Aggregate path risk |

### BlastRadius (`app/models/blast_radius.py`)
Impact assessment — distinct from risk. Answers "how much could be affected?"

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| score | float | No | 0.0 | 0.0–100.0 | Overall blast radius score |
| affected_nodes | list[str] | No | [] | | All reachable node IDs |
| affected_resources | list[str] | No | [] | | Sensitive resources reachable |
| max_path_depth | int | No | 0 | | Deepest propagation path |
| risky_path_count | int | No | 0 | | Number of risky paths found |
| explanation | str | No | "" | | Human-readable summary |

### AuthorizationResult (`app/models/authorization.py`)
Full decision with rule chain evidence.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| decision | AuthDecision | Yes | | enum | ALLOW, DENY |
| reason | str | Yes | | | Why this decision was made |
| rule_id | str | Yes | | | Which rule was decisive |
| triggered_rules | list[str] | No | [] | | All rules that evaluated |
| source_id | str | No | "" | | Requesting node |
| target_id | str | No | "" | | Targeted node |
| requested_permission | str | No | "" | | What was requested |
| allowed_permissions | list[str] | No | [] | | What was available |
| matched_relationship_id | str | No | None | | Relationship evaluated |
| path_info | dict | No | None | | Path-related data |
| risk_score | float | No | 0.0 | 0.0–100.0 | Associated risk |
| severity | RiskLevel | No | LOW | enum | Risk severity level |
| decision_timestamp | datetime | No | now(UTC) | | When the decision was made |

### RiskAssessment (`app/models/risk.py`)
Aggregated risk score with transparent contributing signals.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| risk_score | float | No | 0.0 | 0.0–100.0 | Overall risk score |
| risk_level | RiskLevel | No | LOW | enum | Severity classification |
| signals | list[SecuritySignal] | No | [] | | Contributing signals |
| evidence | dict | No | {} | | Summary evidence |

### Incident (`app/models/incident.py`)
Correlated investigation unit.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| incident_id | str | No | UUID4 | | Unique incident identity |
| severity | RiskLevel | Yes | | enum | LOW, MEDIUM, HIGH, CRITICAL |
| status | IncidentStatus | No | OPEN | enum | OPEN, INVESTIGATING, RESOLVED, DISMISSED |
| source_id | str | Yes | | | Primary source of the incident |
| target_id | str | No | None | | Primary target (if applicable) |
| event_ids | list[str] | No | [] | | Associated event IDs |
| attack_paths | list[str] | No | [] | | Associated attack path IDs |
| risk_score | float | No | 0.0 | 0.0–100.0 | Aggregate risk score |
| blast_radius_score | float | No | 0.0 | 0.0–100.0 | Impact assessment |
| detection_reason | str | No | "" | | Why this was flagged |
| containment_status | str | No | "NONE" | | Current containment state |
| created_at | datetime | No | now(UTC) | | Creation timestamp |
| updated_at | datetime | No | now(UTC) | | Last update timestamp |
| resolution | str | No | None | | Resolution notes |

### ContainmentRecommendation (`app/models/containment.py`)
Recommended action with impact analysis.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| action | ContainmentAction | Yes | | enum | MONITOR, RESTRICT_EDGE, BLOCK_EDGE, REVOKE_TOOL, ISOLATE_AGENT |
| target_id | str | Yes | | | What to contain |
| reason | str | Yes | | | Why this action is recommended |
| risk_reduction | float | No | 0.0 | 0.0–100.0 | Estimated risk reduction |
| preserved_nodes | list[str] | No | [] | | Nodes that remain unaffected |
| blocked_paths | list[str] | No | [] | | Paths that would be blocked |
| reversible | bool | No | True | | Whether the action can be undone |

### AuditRecord (`app/models/audit.py`)
Immutable, append-only log entry.

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| audit_id | str | No | UUID4 | | Unique audit identity |
| timestamp | datetime | No | now(UTC) | | When the action occurred |
| actor_id | str | Yes | | | Who performed the action |
| action | AuditAction | Yes | | enum | 16 auditable actions |
| entity_type | str | Yes | | | Type of entity affected |
| entity_id | str | Yes | | | ID of entity affected |
| before | dict | No | None | | State before the action |
| after | dict | No | None | | State after the action |
| metadata | dict | No | {} | | Additional context |

