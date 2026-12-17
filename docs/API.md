# CyberSentinel — REST API Reference (Phase 14)

## Overview

CyberSentinel provides a FastAPI REST API for querying simulation telemetry, detection signals, incidents, cross-phase analysis results, advisory containment plans, and append-only audit records.

---

## Running the Server

Start the local API server with Uvicorn after configuring API keys (never commit real keys):

```bash
# Set high-entropy local keys (>= 16 chars, distinct per role)
export CYBERSENTINEL_READER_API_KEYS="<reader-api-key-placeholder>"
export CYBERSENTINEL_OPERATOR_API_KEYS="<operator-api-key-placeholder>"
# Optional in local dev only (disabled by default):
# export CYBERSENTINEL_EXPOSE_DOCS=true

python -m uvicorn app.main:app --reload --port 8000
```

### Localhost-Only Startup (D01 Demo & API Server)

Bind strictly to `127.0.0.1` for local mini-project demonstrations:

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

> [!IMPORTANT]
> **Synthetic Demonstration Scope:** CyberSentinel runs entirely on localhost using controlled synthetic scenarios. No live agents, production infrastructure, or cloud systems are monitored or modified.

### Authentication, RBAC & Abuse Controls (H07)
- **Fail-Closed Auth**: All `/api/v1/*` routes require `X-API-Key` verified with constant-time `hmac.compare_digest`. If no keys are configured, `/api/v1/*` returns **HTTP 503** (`SecurityNotConfigured`). `/health` remains public and readiness-only.
- **Role Matrix**:
  - `reader` (`CYBERSENTINEL_READER_API_KEYS`): `GET /api/v1/*` (including `GET /api/v1/demo/scenarios`). Write/run attempts return **HTTP 403**.
  - `operator` (`CYBERSENTINEL_OPERATOR_API_KEYS`): `GET /api/v1/*`, `POST /api/v1/demo/scenarios/{scenario_id}/run`, `POST /api/v1/events`, `POST /api/v1/events/batch`, and `PATCH /api/v1/incidents/{incident_id}/status` (audits `actor_id="api-key:operator:<principal_id>"`, where `<principal_id>` is a non-secret server-configured label or truncated SHA-256 fingerprint).
- **Key Rotation / Revocation**: Update `CYBERSENTINEL_READER_API_KEYS` / `CYBERSENTINEL_OPERATOR_API_KEYS` (comma-separated) and restart; removing a key revokes it immediately.
- **Request Size & Batch Bounds**: Streaming ASGI middleware enforces actual received bytes (**64 KiB** single event, **256 KiB** batch, **HTTP 413** on excess). Batch requests are bounded to **1..100** items (**HTTP 422**).
- **Rate Limiting**: Process-local, thread-safe sliding-window limiter (defaults: **60 req/min** read, **30 req/min** write, **15 req/min** invalid auth per client IP without trusting `X-Forwarded-For`), returning **HTTP 429** with `Retry-After`. *Multi-worker / reverse-proxy deployments require a shared store and trusted proxy configuration.*
- **Interactive Docs**: `/docs`, `/redoc`, and `/openapi.json` are disabled by default (`CYBERSENTINEL_EXPOSE_DOCS=false`) and contain zero secrets when enabled.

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

### Local Demonstration Adapter (Phase D01)
| Method | Path | Role | Status | Description |
|---|---|---|---|---|
| `GET` | `/api/v1/demo/scenarios` | `reader` | 200 | List the 7 approved synthetic demonstration scenarios |
| `POST` | `/api/v1/demo/scenarios/{scenario_id}/run` | `operator` | 200 / 403 / 404 / 409 | Run an approved synthetic scenario in memory (no SQLite persistence, advisory-only containment) |

> [!NOTE]
> **Synthetic Scenario Execution vs. Event Ingestion:**
> `POST /api/v1/demo/scenarios/{scenario_id}/run` executes a controlled, isolated in-memory simulation via `ScenarioRunner.run(scenario_id)` and returns detection, propagation, risk, blast-radius, and advisory containment findings directly without writing to SQLite.
> By contrast, `POST /api/v1/events` is **storage-only**: it persists untrusted telemetry as `PENDING` and does **not** run the detection or containment pipeline.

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
> **Atomic Audit & Actor Origin (H05 / H07):** Every real status or resolution change requires the `operator` role and atomically appends one `INCIDENT_UPDATED` record to `/api/v1/audit` in the same SQLite transaction, with `actor_id="api-key:operator:<principal_id>"` (where `<principal_id>` is a non-secret server-configured label or truncated SHA-256 fingerprint). No-op updates emit no audit record.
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

### 3. List Demo Scenarios (`GET /api/v1/demo/scenarios`)
**Request:**
```bash
curl -s http://127.0.0.1:8000/api/v1/demo/scenarios \
  -H "X-API-Key: <reader-or-operator-key>"
```
**Response (200 OK):**
```json
{
  "total": 7,
  "synthetic_only": true,
  "scenarios": [
    {
      "scenario_id": "NORMAL_OPERATION",
      "title": "Normal Multi-Agent Operation",
      "description": "Baseline multi-agent pipelines with 15 legitimate operations exercising configured relationships.",
      "is_attack": false,
      "synthetic_only": true
    }
  ]
}
```

### 4. Run Synthetic Demo Scenario (`POST /api/v1/demo/scenarios/{scenario_id}/run`)
Approved IDs: `NORMAL_OPERATION`, `SCENARIO_1`, `SCENARIO_2`, `SCENARIO_3`, `SCENARIO_4`, `SCENARIO_5`, `SCENARIO_6`.

**Request:**
```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/demo/scenarios/SCENARIO_6/run \
  -H "X-API-Key: <operator-key>"
```
**Response (200 OK, abbreviated from actual `SCENARIO_6` execution):**
```json
{
  "scenario_id": "SCENARIO_6",
  "title": "Cascading Multi-Hop Exposure",
  "description": "Multi-hop graph propagation toward sensitive assets with selective containment recommendation.",
  "synthetic_only": true,
  "persisted_to_db": false,
  "events_count": 4,
  "denied_actions_count": 2,
  "signals_count": 13,
  "suspicious_behavior_detected": true,
  "primary_source_id": "agent-research",
  "threat_sources_count": 1,
  "risk_level": "CRITICAL",
  "risk_score": 89.5,
  "propagation_paths_count": 5,
  "containment": {
    "plan_id": "plan-...",
    "status": "RECOMMENDED",
    "primary_action": "REVOKE_TOOL",
    "requires_approval": true,
    "is_executed": false
  },
  "triggered_rule_ids": [
    "DET-001",
    "DET-003",
    "DET-004",
    "DET-005",
    "DET-007",
    "DET-008",
    "DET-009"
  ],
  "graph": {
    "nodes_count": 14,
    "edges_count": 16,
    "configured_edges_count": 11,
    "potential_path_edges_count": 5,
    "edge_semantics_note": "Configured relationships represent static policy topology. Potential attack path edges represent analytical reachability bounds only and do not prove agent compromise or exploitation.",
    "truncated": false
  },
  "limitations": [
    "Controlled simulation prototype: no real external systems or network targets were contacted.",
    "Selective containment plans are strictly non-executable recommendations requiring human operator approval.",
    "Graph propagation traversal calculates reachability bounds; it does not confirm agent compromise or exploitation.",
    "Clock advancement reflects discrete simulation ticks, not wall-clock durations."
  ],
  "truncated": false,
  "truncation_notes": []
}
```
Containment recommendations are **advisory only** (`requires_approval=true`, `is_executed=false`). No execution endpoint exists. Simultaneous demo runs return **HTTP 409 Conflict** via the process-local concurrency guard.

---

## Error Handling & Status Codes

| Code | Error Type | Cause |
|---|---|---|
| `400` / `422` | `ValidationError` | Malformed body, forbidden server-owned fields (`event_id`, `timestamp`, `status`), batch size outside `1..100`, or pagination bounds violated |
| `401` | `Unauthorized` | Missing or invalid `X-API-Key` header |
| `403` | `Forbidden` | Valid API key lacks required role (`operator` required for writes) |
| `404` | `NotFound` | Requested resource ID or unsupported analysis kind does not exist |
| `409` | `Conflict` | Storing a conflicting record with an already-existing unique ID |
| `413` | `PayloadTooLarge` | Streamed request body exceeds byte limit (64 KiB single / 256 KiB batch) |
| `429` | `RateLimitExceeded` | Sliding-window rate limit exceeded (includes `Retry-After` header) |
| `500` | `InternalSerializationError` | Internal JSON serialization or model reconstruction failure |
| `503` | `DatabaseUnavailable` / `SecurityNotConfigured` | Database unavailable, schema unready, or API keys not configured |
