# CyberSentinel — REST API Reference (Phase 14)

## Overview

CyberSentinel provides a FastAPI REST API for querying simulation telemetry, detection signals, incidents, cross-phase analysis results, advisory containment plans, and append-only audit records.

---

## Running the Server

Start the local API server with Uvicorn:

```bash
# Standard local development
python -m uvicorn app.main:app --reload --port 8000
```

### Interactive Documentation
- **Swagger UI**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **ReDoc**: [http://localhost:8000/redoc](http://localhost:8000/redoc)
- **OpenAPI Schema**: [http://localhost:8000/openapi.json](http://localhost:8000/openapi.json)

---

## Core Invariants & Safety Guarantees

1. **Strictly Advisory Containment**:
   - `is_executed` is **always** `False`.
   - `requires_approval` is **always** `True`.
   - No execution routes exist. The system evaluates and recommends, but does not execute destructive actions on agents or infrastructure.
2. **Untrusted Public Ingestion vs. Trusted Internal Replay (H06 — Breaking Write-Contract Change)**:
   - Public `POST /api/v1/events` and `POST /api/v1/events/batch` accept **only** `RuntimeEventCreate` (`extra="forbid"`). Caller-supplied `event_id`, `timestamp`, `status`, or unknown top-level fields are rejected with **HTTP 422** (no partial batch writes).
   - On accepted ingestion, the server generates `event_id` (UUID4), sets UTC receipt `timestamp`, and forces `status="PENDING"`. Clients read the server-assigned `event_id` from the `201 Created` response for subsequent `GET /api/v1/events/{event_id}` queries.
   - `source_id`, `target_id`, `parameters`, and `context` are **untrusted client telemetry** (never verified identity, authorization decision, or trusted workflow provenance). Storage-only: ingestion does not run detection or authorization.
   - Trusted historical replay (`EventRepository.save` / `save_batch` / `ScenarioRunner.persist_run`) remains strictly in-process and preserves historical `event_id`, UTC `timestamp`, and `ALLOWED`/`DENIED` statuses. No public HTTP replay endpoint exists.
3. **Append-Only Audit Trail**:
   - Audit records cannot be updated or deleted via the API.
4. **Idempotency & Conflict Safety**:
   - Duplicate identical records are saved idempotently.
   - Conflicting duplicate IDs return HTTP 409 Conflict.
   - Batch writes roll back atomically on failure.

---

## API Endpoints Summary

### System Health
| Method | Path | Status | Description |
|---|---|---|---|
| `GET` | `/health` | 200, 503 | Service status, version, and database schema readiness (503 if unready) |

### Runtime Events
| Method | Path | Status | Description |
|---|---|---|---|
| `POST` | `/api/v1/events` | 201 | Ingest and persist a single runtime telemetry event |
| `POST` | `/api/v1/events/batch` | 201 | Atomic batch ingestion with conflict rollback |
| `GET` | `/api/v1/events` | 200 | Query events with pagination (limit 1..100) and filters |
| `GET` | `/api/v1/events/{event_id}` | 200 / 404 | Retrieve a specific runtime event by ID |

### Security Signals
| Method | Path | Status | Description |
|---|---|---|---|
| `GET` | `/api/v1/signals` | 200 | Query security signals by rule, category, or severity |
| `GET` | `/api/v1/signals/{signal_id}` | 200 / 404 | Retrieve a specific security signal by ID |

### Incidents
| Method | Path | Status | Description |
|---|---|---|---|
| `GET` | `/api/v1/incidents` | 200 | List base and correlated incidents with filters |
| `GET` | `/api/v1/incidents/{incident_id}` | 200 / 404 | Retrieve an incident with full timeline and evidence |
| `PATCH` | `/api/v1/incidents/{incident_id}/status` | 200 / 404 / 422 | Update incident status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `DISMISSED`) |

### Cross-Phase Analysis
| Method | Path | Status | Description |
|---|---|---|---|
| `GET` | `/api/v1/analysis/{kind}` | 200 / 404 | List results by kind: `attack-paths`, `propagation`, `risk`, `blast-radius` |
| `GET` | `/api/v1/analysis/{kind}/{result_id}` | 200 / 404 | Retrieve specific analytical result by kind and identifier |

### Advisory Containment
| Method | Path | Status | Description |
|---|---|---|---|
| `GET` | `/api/v1/containment` | 200 | List advisory containment plans (`is_executed=False`) |
| `GET` | `/api/v1/containment/{plan_id}` | 200 / 404 | Retrieve specific containment plan with recommendations |

### Audit Trail
| Method | Path | Status | Description |
|---|---|---|---|
| `GET` | `/api/v1/audit` | 200 | Read-only list of audit records with filters |
| `GET` | `/api/v1/audit/{audit_id}` | 200 / 404 | Read-only detail for an audit log entry |

---

## Request & Response Examples

### 1. Ingest Runtime Event (`POST /api/v1/events`)
**Request:**
```json
{
  "source_id": "agent-research",
  "target_id": "tool-query",
  "source_type": "AGENT",
  "target_type": "TOOL",
  "action": "query_database",
  "parameters": {"query": "SELECT count(*) FROM papers"},
  "context": {"task": "literature-review"}
}
```
**Response (201 Created):**
```json
{
  "event_id": "8f8fa266-993d-4c3e-8c38-89c0a6bcf3a1",
  "timestamp": "2026-11-17T14:10:00Z",
  "source_id": "agent-research",
  "target_id": "tool-query",
  "source_type": "AGENT",
  "target_type": "TOOL",
  "action": "query_database",
  "permission": null,
  "resource_id": null,
  "parameters": {"query": "SELECT count(*) FROM papers"},
  "status": "PENDING",
  "context": {"task": "literature-review"}
}
```

### 2. Update Incident Status (`PATCH /api/v1/incidents/{id}/status`)
> [!NOTE]
> **Atomic Audit & Actor Origin (H05):** Every real status or resolution change atomically appends one `INCIDENT_UPDATED` record to `/api/v1/audit` in the same SQLite transaction, with `actor_id="api-unauthenticated"` (reflecting the unauthenticated Phase 14 API, not a verified user identity). No-op updates emit no audit record.
**Request:**
```json
{
  "status": "RESOLVED",
  "resolution": "Simulated containment applied to edge rel-research-tool."
}
```
**Response (200 OK):**
```json
{
  "incident_id": "inc-corr-100",
  "severity": "CRITICAL",
  "status": "RESOLVED",
  "source_id": "agent-finance",
  "risk_score": 92.5,
  "blast_radius_score": 85.0,
  "resolution": "Simulated containment applied to edge rel-research-tool.",
  "updated_at": "2026-11-17T14:15:00Z"
}
```

---

## Error Handling & Status Codes

| Code | Error Type | Cause |
|---|---|---|
| `400` / `422` | `ValidationError` | Malformed body, missing required fields, or pagination bounds violated (`limit` not in 1..100) |
| `404` | `NotFound` | Requested resource ID or unsupported analysis kind does not exist |
| `409` | `Conflict` | Storing a conflicting record with an already-existing unique ID |
| `500` | `InternalSerializationError` | Internal JSON serialization or model reconstruction failure |
| `503` | `DatabaseUnavailable` | Database connection error or unavailable disk store |
