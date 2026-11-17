# NEXT TASK — Phase 14: FastAPI Backend [COMPLETED]

**Status:** Completed and Verified (37 API tests, 686 total passed, 0 failed, 0 regressions).  
**Project:** CyberSentinel — graph-based runtime security for simulated multi-agent systems  
**Owner workflow:** ChatGPT writes this task specification; Google Antigravity implements, tests, documents, commits, and pushes the result.  
**Target branch:** `main` (pull the latest before editing; work on a feature branch if preferred, then merge/push when verified).  
**Scope:** Phase 14 only. Do not begin Phase 15 scenario implementation or Phase 16 false-positive suite.

## 0. Preflight gate (mandatory)

1. From the project root, `git pull --ff-only origin main`; confirm the working tree is clean before making changes. If local edits exist, preserve them and resolve deliberately; do not reset/discard.
2. Read `README.md`, `docs/ARCHITECTURE.md`, `docs/PERSISTENCE.md`, `docs/DOMAIN_MODEL.md`, `docs/DECISIONS.md`, `app/common/`, `app/models/`, `app/persistence/`, and current service/engine public interfaces. Read `tests/unit/test_persistence.py`.
3. Run `python -m pytest tests/ -q` and record the actual baseline before editing. The Phase 13 documentation reports **649 passed total** and **28 persistence tests**; these are historical documented results, not a fresh verification.
4. Run the project's existing type-check command (check config/tool availability first). Record any preexisting warnings separately.
5. Inspect the current repo before creating paths: **the real package is `app/`, not `cybersentinel/`**. `app/api/__init__.py` exists; `app/main.py` was absent at specification time. Use existing abstractions.

## 1. Goal and non-negotiable invariants

Build a production-shaped but **local research-prototype** REST API using FastAPI + Pydantic, exposing stored simulation telemetry, signals, incidents, analysis results, containment **recommendations**, and audit records. Keep HTTP handling thin and delegate to existing services/repositories.

**Never execute containment.** The entire system is simulation-only and recommendation-only:
- `ContainmentPlan.is_executed` MUST remain `False`, `requires_approval` MUST remain `True`.
- Reject attempted executed plans or any request pretending to approve/apply/isolate/disable real agents, tools, or graph edges. Do not add execution endpoints.
- Read-only retrieval of containment recommendations is preferred. If exposing a create/store route, validate and reject `is_executed=True` explicitly; retain the repository guard.
- No API handler should mutate graph topology, real external infrastructure, or recompute existing results merely by querying them.
- Keep audit records append-only; never offer audit edit/delete endpoints.
- Retain Phase 13 idempotency, conflict detection, transaction rollback, enum/datetime/nested-model round-tripping and incident junction table semantics.

## 2. Existing interfaces to REUSE (verified in GitHub)

- `app.persistence.PersistenceConfig` and `DatabaseManager`; default file `data/cybersentinel.db`. `DatabaseManager.close()`, `get_schema_version()`, `connection()`, `transaction()`.
- The actual manager is **synchronous `sqlite3`**, despite `aiosqlite` appearing in `requirements.txt`. Prefer synchronous `def` FastAPI endpoints and ordinary repository calls for this phase. Do not wholesale convert Phase 13 to async.
- `EventRepository(db)`: `save`, `save_batch`, `get_by_id`, `list_events`, `count`.
- `SignalRepository(db)`: `save`, `save_batch`, `get_by_id`, `list_signals`, `count`.
- `IncidentRepository(db)`: `save`, `save_batch`, `get_by_id`, `update_status`, `list_incidents`, `list_by_signal_id`, `list_by_event_id`, `count`.
- `AnalysisResultRepository(db)`: attack path, propagation, risk assessment, blast radius and containment save/get/list methods; inspect exact signatures. Some list methods return `(id, result)` tuples rather than models; preserve identifier in API response.
- `AuditRepository(db)`: `save`, `get_by_id`, `list_records`, `count` (append-only).
- Existing models: `app.models.event.RuntimeEvent` and `RuntimeEventCreate`; `app.models.signal.SecuritySignal`; `app.models.incident.Incident` and `IncidentUpdate`; `app.incidents.models.CorrelatedIncident`; `app.containment.models.ContainmentPlan`; `app.models.audit.AuditRecord`.
- Error classes: `RecordConflictError`, `RecordNotFoundError`, `ConstraintViolationError`, `DatabaseConnectionError`, `DatabaseInitializationError`, `SerializationError`, `DeserializationError`.

Avoid creating duplicate domain models. Add thin API-only request/response wrappers only where needed (especially discriminated analysis results, list/pagination responses and incident status patches).

## 3. Files/layout (adapt if current tree differs)

```text
app/
  main.py                         # create_app() and app entry point
  api/
    __init__.py
    dependencies.py               # DB manager and repo dependencies
    errors.py                     # shared exception -> HTTP mapping
    routes/
      __init__.py
      health.py
      events.py
      signals.py
      incidents.py
      analysis.py
      containment.py
      audit.py
    schemas/                      # only if transport-only schemas needed
tests/
  api/
    conftest.py
    test_health.py
    test_events.py
    test_signals.py
    test_incidents.py
    test_analysis.py
    test_containment.py
    test_audit.py
    test_errors.py
docs/
  API.md
  ARCHITECTURE.md                 # reflect Phase 14 completion
  NEXT_TASK.md                    # mark completion only after verification
```

## 4. App lifecycle and dependency injection

- Provide `create_app(...)` factory and module-level `app` usable with `python -m uvicorn app.main:app --reload --port 8000`.
- Initialize one `DatabaseManager` per application lifespan, initialize schema idempotently, and close manager on shutdown; avoid global manager instantiated during import. Expose dependency functions that pull manager from `request.app.state` so `app.dependency_overrides`/test factories can inject isolated instances.
- Default DB path can use `PersistenceConfig`; make DB path configurable for tests/local dev without changing Phase 13 behavior. Validate settings. Do not swallow startup failures.
- SQLite `:memory:` reuses a single connection across calls with `check_same_thread=False` and is NOT automatically serialized across threads. Prefer a temporary file-backed database per API test or ensure single-thread serialized use; **do not assume concurrency safety merely from `check_same_thread=False`**. Keep WAL for file-based settings.
- Prefer sync route functions (`def`) for existing blocking sqlite operations. Introduce no unnecessary connection pool.
- Include OpenAPI tags/version, appropriate `response_model` where possible, configurable CORS only if actually needed; do not enable unrestricted origins by default. Treat local API as development-only unless authentication and deployment security are explicitly added in a later scoped task.

## 5. Minimum HTTP contract (v1)

Mount routes under `/api/v1`; `GET /health` outside the prefix. Apply a consistent response scheme and document it. Implement at least:

| Method | Path | Behavior |
|---|---|---|
| GET | `/health` | HTTP 200 with service/status/version, optional DB schema readiness |
| POST | `/api/v1/events` | Validate `RuntimeEventCreate`, create/persist `RuntimeEvent` (201); storage-only, not automatic live detection |
| GET | `/api/v1/events` | Query with safe pagination (limit 1..100, offset >= 0), source/target/action/status/time filters |
| GET | `/api/v1/events/{event_id}` | Return stored event or 404 |
| POST | `/api/v1/events/batch` | Use repository atomic `save_batch`; preserve rollback and dedup semantics |
| GET | `/api/v1/signals` | Filter stored signals using existing list method |
| GET | `/api/v1/signals/{signal_id}` | Return signal or 404 |
| GET | `/api/v1/incidents` | Filter by status/severity/source; pagination |
| GET | `/api/v1/incidents/{incident_id}` | Return full `Incident` or `CorrelatedIncident` without losing enriched fields |
| PATCH | `/api/v1/incidents/{incident_id}/status` | Validate explicit status and optional resolution; delegate to `update_status`, map missing to 404 |
| GET | `/api/v1/analysis/{kind}` | List saved attack-path / propagation / risk / blast-radius results, support documented filters |
| GET | `/api/v1/analysis/{kind}/{result_id}` | Retrieve by kind and persisted ID; 404 if absent, 422/404 for unsupported kind (consistent/documented) |
| GET | `/api/v1/containment` | List saved advisory plans |
| GET | `/api/v1/containment/{plan_id}` | Return saved plan, guarantee `is_executed=False` and `requires_approval=True` |
| GET | `/api/v1/audit` | Read-only list with filters/pagination |
| GET | `/api/v1/audit/{audit_id}` | Read-only detail or 404 |

Optional (only if fully backed by existing engine interfaces): POST explicit **simulation analysis** or signal/incident ingestion routes. Do not promise end-to-end DETECT/TRACE/ASSESS just because an event was saved. If not implemented, document future work clearly. Do not invent `GET /analysis/{id}` semantics when existing storage has several distinct ID namespaces.

**Ordering gotcha:** declare static `/events/batch` before dynamic `/events/{event_id}`, or design routes so they do not collide.

## 6. Errors, validation, and safety

- Map `RecordConflictError` -> HTTP 409; absent lookup -> 404; `RecordNotFoundError` -> 404; invalid Pydantic input/query -> 422.
- Map integrity/constraint violations consistently (409 or documented 422) and unexpected database/storage faults -> 500/503 without leaking SQL, stack traces, filesystem paths, or secret input.
- Bound pagination; reject invalid limits/offsets rather than silently clamping them at API boundary.
- Keep datetime serialization ISO 8601 and enum values stable; use Pydantic V2.
- Make PATCH status semantics explicit: `IncidentUpdate.status` currently permits None; reject an empty update and don't pass None to repository's required status argument. Preserve existing resolution when omitted.
- Request handlers should never return or accept fabricated execution/approval state. Add tests ensuring even tampered payloads cannot turn recommendations into executed actions.
- Existing repository operations have independent transactions. If an API flow needs an audit record as part of a write, avoid falsely claiming cross-repository atomicity; either implement a deliberately scoped transaction layer and test it or document the limitation. Do not change audit immutability.

## 7. Tests (mandatory)

Use FastAPI `TestClient` (or httpx ASGI harness, compatible with pinned requirements). Add isolated API fixtures; no live network calls, external providers, or real containment.

At minimum cover:
1. App factory, startup/shutdown, health, schema initialization, and OpenAPI docs.
2. Event POST/GET/list/filter/pagination, enum/timestamp round-trip and missing-ID 404.
3. Event batch deduplication, conflicting-ID 409, full rollback on batch conflict.
4. Signals read/list/filter and not-found.
5. Incident base/enriched serialization, filters, status PATCH and invalid/empty updates.
6. Analysis ID-typed lookups/listing (including tuple-with-ID results), not-found and invalid kinds.
7. Containment plans always `is_executed=False`, `requires_approval=True`; no execution route.
8. Audit list/detail, append-only surface and error mappings.
9. Independent test databases and no persistent contamination.
10. Existing 28 Phase 13 persistence tests and full legacy suite remain green.

Target **30+ meaningful API tests**, not filler. Verify all declared routes via tests and document final counts. Run `python -m pytest tests/ -q`; run existing type-check command; run smoke test for `app.main:app` and `/docs`. If baseline fails, report preexisting vs introduced issues rather than suppressing tests.

## 8. Documentation and hand-off

- Add `docs/API.md`: run commands, endpoint table, examples, response shapes, status/error mappings, settings, advisory-only guarantees, and supported/not-yet-supported pipeline behavior.
- Update `README.md` only as needed (its quick start currently expects `app.main:app`).
- Update `docs/ARCHITECTURE.md` to reflect implementation accurately.
- Provide final implementation summary with changed files, route list, test results, type-check results, limitations and any deviations from this spec.
- Do not begin Phase 15/16, rewrite SQLite internals without need, downgrade existing contracts, or install unrelated dependencies.
- Commit a cohesive change (e.g. `feat(api): implement Phase 14 FastAPI backend`) and push back to GitHub for ChatGPT review. Do not force-push or discard user edits.

## 9. Definition of done

- `python -m uvicorn app.main:app --reload --port 8000` starts successfully.
- `GET /health` returns 200 and `/docs` exposes documented v1 routes.
- REST read/write handlers use real Phase 13 repositories and preserve domain-model fidelity.
- 409/404/422 and database failure behavior are correct and covered by tests.
- No executable containment operations exist; persisted and returned plans are advisory-only.
- Existing 28 persistence tests plus complete suite pass, alongside comprehensive new API tests.
- Docs and repository are updated, committed and pushed.

**Antigravity instruction:** Read this entire specification, inspect actual signatures, perform preflight, implement Phase 14, test locally, and push verified code. If a detail conflicts with current source, prefer source-of-truth code while maintaining safety invariants and explain the deviation in the completion report.
