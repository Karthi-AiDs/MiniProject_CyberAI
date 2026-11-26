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

### Authentication, RBAC & Abuse Controls (H07)
- **Fail-Closed Auth**: All `/api/v1/*` routes require `X-API-Key` verified with constant-time `hmac.compare_digest`. If no keys are configured, `/api/v1/*` returns **HTTP 503** (`SecurityNotConfigured`). `/health` remains public and readiness-only.
- **Role Matrix**:
  - `reader` (`CYBERSENTINEL_READER_API_KEYS`): `GET /api/v1/*` only. Write attempts return **HTTP 403**.
  - `operator` (`CYBERSENTINEL_OPERATOR_API_KEYS`): `GET /api/v1/*`, `POST /api/v1/events`, `POST /api/v1/events/batch`, and `PATCH /api/v1/incidents/{incident_id}/status` (audits `actor_id="api-key:operator:<principal_id>"`, where `<principal_id>` is a non-secret server-configured label or truncated SHA-256 fingerprint).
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
| `400` / `422` | `ValidationError` | Malformed body, forbidden server-owned fields (`event_id`, `timestamp`, `status`), batch size outside `1..100`, or pagination bounds violated |
| `401` | `Unauthorized` | Missing or invalid `X-API-Key` header |
| `403` | `Forbidden` | Valid API key lacks required role (`operator` required for writes) |
| `404` | `NotFound` | Requested resource ID or unsupported analysis kind does not exist |
| `409` | `Conflict` | Storing a conflicting record with an already-existing unique ID |
| `413` | `PayloadTooLarge` | Streamed request body exceeds byte limit (64 KiB single / 256 KiB batch) |
| `429` | `RateLimitExceeded` | Sliding-window rate limit exceeded (includes `Retry-After` header) |
| `500` | `InternalSerializationError` | Internal JSON serialization or model reconstruction failure |
| `503` | `DatabaseUnavailable` / `SecurityNotConfigured` | Database unavailable, schema unready, or API keys not configured |
