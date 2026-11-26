# CyberSentinel — SQLite Persistence Layer

## Purpose

The **SQLite Persistence Layer** (Phase 13) provides reliable, testable storage and retrieval of runtime telemetry, security signals, correlated incidents, and cross-phase analysis results across application restarts.

CyberSentinel is a controlled simulation and research prototype. The persistence layer operates strictly on simulation data, ensuring domain boundary isolation and deterministic reconstruction without executing actions or modifying graph topology.

---

## Architectural Principles & Boundaries

1. **Separation of Storage from Analysis**:
   - The persistence layer saves and retrieves analytical outputs; it **never recalculates** threat scores, propagation paths, blast radii, or incident groupings.
   - Persistence operations do not trigger detection rules, policy evaluations, or containment execution.

2. **Strict Recommendation-Only Invariant (H02 & H08 Schema V2)**:
   - Persisting containment data represents advisory measures only.
   - Any attempt to save a containment plan with `is_executed = True` or `requires_approval = False` is rejected at Pydantic, repository, and **SQLite Schema V2 `CHECK` constraint** levels (`requires_approval = 1`, `is_executed = 0`, `json_valid(raw_payload) = 1`, and `json_extract` parity).
   - V1→V2 migration validates all existing `containment_plans` rows inside `BEGIN IMMEDIATE` and **fails closed** (`DatabaseInitializationError`) without modifying or deleting unsafe historical evidence.
   - `DatabaseManager` serializes shared `:memory:` connections/transactions via `threading.RLock` and uses `BEGIN IMMEDIATE` for write transactions. Multi-process/distributed deployments require an external RDBMS.

3. **Deterministic Serialization & Reconstruction**:
   - Domain objects are serialized using Pydantic's `model_dump(mode="json")` and sorted JSON formatting.
   - Objects are reconstructed using original domain classes (`RuntimeEvent`, `SecuritySignal`, `Incident`, `CorrelatedIncident`, `AttackPath`, `PropagationResult`, `RiskAssessmentResult`, `BlastRadiusResult`, `ContainmentPlan`, `AuditRecord`).
   - Timezone-aware UTC datetimes, enums, nested models, and optional fields are preserved exactly.

4. **Idempotency & Predictable Conflict Handling**:
   - Re-saving an identical record produces an idempotent success without duplicate rows.
   - Saving a different record with an existing ID raises an explicit `RecordConflictError`.
   - Batch writes execute within an atomic transaction: any failure rolls back the entire batch.
   - **Trusted Replay vs. Public Ingestion (H06)**: `EventRepository.save()` and `save_batch()` are trusted in-process replay interfaces that preserve historical `event_id`, UTC `timestamp`, and computed `EventStatus` (`ALLOWED`/`DENIED`). Public REST `POST /api/v1/events` and `/batch` enforce `RuntimeEventCreate` (`extra="forbid"`), rejecting caller-supplied ID/timestamp/status with HTTP 422 and assigning server-owned ID, UTC time, and `PENDING` status.

5. **Input Immutability**:
   - Storage and query operations never mutate caller Pydantic models.

6. **Atomic Incident Lifecycle Auditing (H05)**:
   - `AuditRepository.save(record, cursor=...)` supports participating in a caller-held SQLite transaction cursor without opening a new connection or committing independently.
   - `IncidentRepository.update_status(...)` appends one immutable `AuditAction.INCIDENT_UPDATED` (`entity_type="incident"`) `AuditRecord` in the **same SQLite transaction** as the incident `UPDATE`. If either write fails, both roll back atomically.
   - **No-op idempotence**: Updating an incident with an unchanged `status` and unchanged `resolution` does not mutate `updated_at` and does not emit a misleading transition audit record. A resolution-only change with unchanged status *is* audited.
   - **Scalar-only audit diffs & actor origin**: Audit `before` and `after` capture only `status`, `resolution`, and `updated_at` (never full incident payloads or timelines). API calls record `actor_id="api-unauthenticated"` (request-origin category, not an authenticated identity — authentication is deferred to H07).

---

## Package Architecture

```
app/persistence/
├── __init__.py               # Public package exports
├── config.py                 # PersistenceConfig (validated SQLite settings)
├── errors.py                 # Exception hierarchy (PersistenceError, RecordConflictError, etc.)
├── database.py               # DatabaseManager (connection pooling, PRAGMA setup, transactions)
├── schema.py                 # Schema DDL, table definitions, indexing, idempotent migrations
└── repositories/
    ├── __init__.py           # Repository exports
    ├── base.py               # BaseRepository with serialization & timestamp helpers
    ├── event_repo.py         # EventRepository (RuntimeEvent)
    ├── signal_repo.py        # SignalRepository (SecuritySignal)
    ├── incident_repo.py      # IncidentRepository (Incident, CorrelatedIncident)
    ├── analysis_repo.py      # AnalysisResultRepository (Propagation, Risk, Blast, Containment)
    └── audit_repo.py         # AuditRepository (AuditRecord, append-only)
```

---

## Configuration (`PersistenceConfig`)

Configured via `PersistenceConfig`:

| Parameter | Type | Default | Description |
|---|---|---|---|
| `db_path` | `str` | `"data/cybersentinel.db"` | Path to SQLite file or `":memory:"` |
| `timeout` | `float` | `30.0` | Connection busy timeout in seconds |
| `journal_mode` | `str` | `"WAL"` | SQLite journal mode (`WAL`, `DELETE`, `MEMORY`, etc.) |
| `synchronous` | `str` | `"NORMAL"` | Disk synchronization mode |
| `foreign_keys` | `bool` | `True` | Enforce foreign key constraints |
| `auto_init_schema` | `bool` | `True` | Automatically run migrations on startup |

```python
from app.persistence.config import PersistenceConfig

# Local file database
config = PersistenceConfig(db_path="data/cybersentinel.db")

# Isolated in-memory database for testing
mem_config = PersistenceConfig.in_memory()
```

---

## Database Schema & Key Relationships

```
┌────────────────────────────────────────────────────────────────────────┐
│                              schema_version                            │
│  version (PK) | applied_at | description                               │
└────────────────────────────────────────────────────────────────────────┘

┌──────────────────────────┐           ┌──────────────────────────┐
│      runtime_events      │           │     security_signals     │
│  event_id (PK)           │           │  signal_id (PK)          │
│  timestamp, source, target│           │  rule_id, category, score│
│  action, status, payload │           │  event_id, payload       │
└────────────┬─────────────┘           └────────────┬─────────────┘
             │                                      │
             ▼                                      ▼
┌──────────────────────────┐           ┌──────────────────────────┐
│     incident_events      │           │     incident_signals     │
│  incident_id, event_id   │           │  incident_id, signal_id  │
└────────────┬─────────────┘           └────────────┬─────────────┘
             │                                      │
             └───────────────────┬──────────────────┘
                                 │
                                 ▼
                    ┌──────────────────────────┐
                    │        incidents         │
                    │  incident_id (PK)        │
                    │  severity, status        │
                    │  source_id, target_id    │
                    │  risk_score, blast_score │
                    │  risk_assessment_id      │
                    │  raw_payload             │
                    └────────────┬─────────────┘
                                 │
                                 ▼
                    ┌──────────────────────────┐
                    │ incident_containment_refs│
                    │  incident_id, rec_ref    │
                    └──────────────────────────┘

┌──────────────────────────┐           ┌──────────────────────────┐
│       attack_paths       │           │   propagation_results    │
│  path_id (PK), source    │           │  result_id (PK), source  │
│  target, depth, risk     │           │  mode, max_depth, payload│
└──────────────────────────┘           └──────────────────────────┘

┌──────────────────────────┐           ┌──────────────────────────┐
│     risk_assessments     │           │   blast_radius_results   │
│  assessment_id (PK)      │           │  analysis_id (PK)        │
│  source_id, score, level │           │  source, score, affected │
└──────────────────────────┘           └──────────────────────────┘

┌──────────────────────────┐           ┌──────────────────────────┐
│    containment_plans     │           │      audit_records       │
│  plan_id (PK), source    │           │  audit_id (PK), actor_id │
│  status, is_executed (0) │           │  action, timestamp       │
└──────────────────────────┘           └──────────────────────────┘
```

---

## Phase 12 Identifier Consistency & Discrepancy Note

In Phase 12, `CorrelatedIncident` references containment recommendations via:
`containment_recommendation_ids: list[str]`.

In the Phase 12 engine implementation:
`containment_rec_ids = [r.target_id for r in matched_containment.recommendations]`

- **Domain Model Specification**: `containment_recommendation_ids` contains reference identifiers.
- **Engine Implementation**: For edge restrictions, `target_id` represents the relationship ID (e.g., `rel-agent-research-tool-query`), while for agent isolation, it represents the agent ID.
- **Persistence Handling**: The persistence layer stores these references faithfully in the `incident_containment_refs` junction table without mutating or misattributing IDs. When reconstructing `CorrelatedIncident`, the exact list is preserved.

---

## Repositories & Public APIs

### 1. `EventRepository`
- `save(event: RuntimeEvent) -> RuntimeEvent`
- `save_batch(events: list[RuntimeEvent]) -> list[RuntimeEvent]`
- `get_by_id(event_id: str) -> RuntimeEvent | None`
- `list_events(...) -> list[RuntimeEvent]` (supports source, target, action, status, time filtering)
- `count(source_id: str | None = None) -> int`

### 2. `SignalRepository`
- `save(signal: SecuritySignal) -> SecuritySignal`
- `save_batch(signals: list[SecuritySignal]) -> list[SecuritySignal]`
- `get_by_id(signal_id: str) -> SecuritySignal | None`
- `list_signals(...) -> list[SecuritySignal]` (supports rule_id, category, severity, event_id filtering)
- `count(rule_id: str | None = None) -> int`

### 3. `IncidentRepository`
- `save(incident: Incident | CorrelatedIncident) -> Incident | CorrelatedIncident`
- `save_batch(...) -> list[Incident | CorrelatedIncident]`
- `get_by_id(incident_id: str) -> Incident | CorrelatedIncident | None`
- `update_status(incident_id: str, status: IncidentStatus, resolution: str | None = None) -> Incident | CorrelatedIncident`
- `list_incidents(...) -> list[Incident | CorrelatedIncident]`
- `list_by_signal_id(signal_id: str) -> list[Incident | CorrelatedIncident]`
- `list_by_event_id(event_id: str) -> list[Incident | CorrelatedIncident]`
- `count(status: IncidentStatus | None = None) -> int`

### 4. `AnalysisResultRepository`
- **Attack Paths**: `save_attack_path()`, `save_attack_paths()`, `get_attack_path()`, `list_attack_paths()`
- **Propagation**: `save_propagation()`, `get_propagation()`, `list_propagations()`
- **Risk**: `save_risk_assessment()`, `get_risk_assessment()`, `list_risk_assessments()`
- **Blast Radius**: `save_blast_radius()`, `get_blast_radius()`, `list_blast_radius()`
- **Containment**: `save_containment_plan()`, `get_containment_plan()`, `list_containment_plans()`

### 5. `AuditRepository`
- `save(record: AuditRecord) -> AuditRecord`
- `get_by_id(audit_id: str) -> AuditRecord | None`
- `list_records(...) -> list[AuditRecord]`
- `count(...) -> int`
- *Strict append-only guarantee*: No update or delete operations are exposed.

---

## Example Usage: Persistence Across Restart

```python
from app.persistence import DatabaseManager, PersistenceConfig, EventRepository, SignalRepository, IncidentRepository
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.incidents.models import CorrelatedIncident
from app.common.enums import NodeType, RiskLevel, SignalCategory

# Session 1: Write telemetry and analysis outputs
config = PersistenceConfig(db_path="data/cybersentinel.db")
db1 = DatabaseManager(config)

event = RuntimeEvent(
    event_id="ev-101",
    source_id="agent-research",
    target_id="tool-query",
    source_type=NodeType.AGENT,
    target_type=NodeType.TOOL,
    action="query",
)
signal = SecuritySignal(
    signal_id="sig-201",
    rule_id="DET-001",
    category=SignalCategory.UNAUTHORIZED_ACCESS,
    severity=RiskLevel.HIGH,
    score=80.0,
    description="Unauthorized relationship traversal",
    evidence={"event_id": "ev-101"},
)
incident = CorrelatedIncident(
    incident_id="inc-301",
    severity=RiskLevel.HIGH,
    source_id="agent-research",
    signal_ids=["sig-201"],
    event_ids=["ev-101"],
)

EventRepository(db1).save(event)
SignalRepository(db1).save(signal)
IncidentRepository(db1).save(incident)

# Close database (simulating application shutdown)
db1.close()

# Session 2: Fresh startup, retrieve persisted records
db2 = DatabaseManager(config)
loaded_incident = IncidentRepository(db2).get_by_id("inc-301")
assert loaded_incident.signal_ids == ["sig-201"]

# Query incidents linked to the signal via junction table
linked = IncidentRepository(db2).list_by_signal_id("sig-201")
assert len(linked) == 1
db2.close()
```

---

## Testing & Verification

- Persistence test suite: `tests/unit/test_persistence.py` (28 tests, all passed).
- Complete project test suite: `649 passed, 0 failed, 0 skipped` across all 13 phases.
- Type checking: `0 errors, 0 warnings, 0 informations` with pyright on `app/persistence` and `tests/unit/test_persistence.py`.

