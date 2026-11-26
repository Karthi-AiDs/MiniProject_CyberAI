# NEXT TASK — Backend Hardening H05: Atomic, Auditable Incident Lifecycle Updates

**Status:** COMPLETED (H05 verified locally and pushed for review).  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI`, `main`.  
**Reviewed baseline:** `7323e88cfa0effb35668c8ae8cce95a77bbd6464` (H04 notification authorization correction).  
**Prior reported regression:** 793 pytest passes / mypy clean across 98 files / 27-case evaluation 13 TP, 14 TN, 0 FP, 0 FN **from an earlier H04 commit**. Fresh verification for the final H04 commit must be included in H05 preflight; do not assume these numbers remain current. GitHub Actions green is not independently confirmed.  
**Workflow:** ChatGPT queues one targeted task → Antigravity implements, tests and pushes → ChatGPT reviews. No H06/H07/H08 or frontend until authorized.

## 1. Confirmed problem

`app/persistence/repositories/incident_repo.py` → `IncidentRepository.update_status(incident_id, status, resolution=None)` currently updates both indexed incident fields and `raw_payload` in one SQLite transaction but writes **no append-only `AuditRecord`** for the transition. `PATCH /api/v1/incidents/{incident_id}/status` in `app/api/routes/incidents.py` delegates to this method. Thus an incident can become RESOLVED or DISMISSED without durable evidence of when it changed, which prior status was replaced, or which authenticated/system actor initiated it.

Already available:
- `app/models/audit.py` → `AuditRecord`: audit_id, timestamp, actor_id, `AuditAction`, entity_type, entity_id, before, after, metadata.
- `app/common/enums.py` → `AuditAction.INCIDENT_UPDATED`.
- `app/persistence/repositories/audit_repo.py` → `AuditRepository.save(record)` is append-only, but **currently opens its own transaction**, so calling it inside an incident transaction without extension is not safe or atomic.
- `app/persistence/schema.py` → `audit_records` already exists; ideally no schema migration.
- `app/persistence/database.py` → `DatabaseManager.transaction()` commits/rolls back one cursor.
- `tests/unit/test_persistence.py`, `tests/api/test_incidents.py`, `tests/api/test_audit.py` and `docs/PERSISTENCE.md`, `docs/API.md`.

**Objective:** every **committed incident lifecycle mutation** produces a corresponding immutable, queryable `INCIDENT_UPDATED` audit entry, in exactly the same transaction. If either write fails, neither takes effect.

## 2. Mandatory design rules

### A. One SQLite transaction, no nested independent commits

1. Implement a safe way to append audit records using the transaction cursor already held by `IncidentRepository.update_status()`: e.g. add optional `cursor: sqlite3.Cursor | None = None` to `AuditRepository.save()`, refactor into a private `_save_single(cursor, record)`, and preserve the public no-cursor behavior. Do not open a second connection/transaction or call commit inside the shared transaction.
2. Capture the actual persisted previous incident state **inside the same transaction**, create a validated updated state, write the indexed incident fields + serialized `raw_payload`, then insert the audit record using the SAME cursor and commit once on successful exit. An exception from serialization, validation, audit insertion, SQLite, or duplicate/conflicting audit ID must roll back both writes.
3. Preserve `Incident` and `CorrelatedIncident` enriched fields/timelines, source/evidence links and junction tables. Avoid unnecessary schema changes, broad repository refactors, or partial success reporting.
4. On missing incident, reject with existing `RecordNotFoundError`; create **no** audit entry. For malformed status/resolution, fail validation without any mutation or audit entry. Do not create records for rolled-back mutations.
5. Define and test no-op semantics explicitly: same status and unchanged resolution should not create a misleading transition audit. A changed resolution with unchanged status **is a real mutation** and should be audited. Keep `updated_at` consistent with these choices. Two successful distinct transitions should yield two chronological history entries. Ensure idempotence/no duplicate audit for no-op retry.
6. Timestamp and before/after values must agree with the stored object and indexed columns. Keep record ordering deterministic; use a single UTC timestamp per lifecycle transition when appropriate.

### B. Actor provenance — be truthful

The Phase 14 incident PATCH API is **not authenticated** (H07 will add auth), so never invent a verified human actor or blindly trust an unvalidated `actor_id` sent by a client as if authenticated.

- Add a compatible optional actor context to the repository update interface when required, with documented semantics. For API calls without authentication use a fixed, **honestly attributed** identifier such as `"api-unauthenticated"` or `"system:incident-api-unauthenticated"`; describe it as request-origin category, **not authenticated identity**.
- Preserve the current API PATCH payload and status codes for valid calls unless an additive optional field is necessary. Do not allow arbitrary caller-supplied actor identity to masquerade as verified. If metadata needs request/correlation IDs, keep them bounded and non-sensitive; no token/header echoing.
- Document that H05 offers atomic change history, NOT actor authentication, tamper-evident cryptographic logging or privileged access controls (later H07/H08).
- Restrict audit `before` and `after` to well-defined security-relevant scalar fields (status, resolution, updated_at); **do not dump entire incident evidence, tool payloads, credentials, tokens, or raw request bodies** into audit records. Metadata should identify the event type and origin truthfully.
- Use `AuditAction.INCIDENT_UPDATED`, `entity_type="incident"`, `entity_id=<incident ID>` and verify `/api/v1/audit` is able to retrieve the new record through its existing read-only route.

### C. Preserve research protections

- No incident lifecycle change can execute containment or alter live agents. H02 `is_executed=False` and `requires_approval=True` invariants remain enforced.
- H01 rule failures must still fail closed; H03 independent sources and atomic analysis persistence must remain intact; H04 authorization selection must not regress.
- Do not introduce actual incident enforcement, unauthenticated admin powers beyond the current PATCH behavior, new write endpoints to audit history, or system integration.

## 3. Required focused tests

Add tests under `tests/unit/test_persistence.py` (or suitable new persistence test module), `tests/api/test_incidents.py`, `tests/api/test_audit.py` as useful:

1. Updating existing OPEN → INVESTIGATING/RESOLVED/DISMISSED incident persists the correct status and resolution and appends exactly **one** `INCIDENT_UPDATED` audit record with correct entity ID, actor origin and before/after fields.
2. Patch through actual `TestClient` then `GET /api/v1/audit?entity_id=<id>` reveals the record. Confirm no audit write/delete endpoints were introduced.
3. Both plain `Incident` and enriched `CorrelatedIncident` retain timelines, signal IDs, event IDs, source IDs, correlation metadata, and unchanged fields after status change.
4. No-op update creates no new audit record and does not spuriously change timestamp. Resolution-only change is audited. Multiple sequential real changes result in ordered, complete audit history.
5. Missing incident, invalid status, and rejected payload leave the incident/audit tables unchanged (API preserves 404/422 where applicable).
6. **Failure injection:** force `AuditRepository` insert to raise on the same shared cursor after incident UPDATE; assert transaction rollback: indexed status, `raw_payload`, `updated_at`, and audit count all unchanged. Repeat with a failure before incident update or on duplicate/conflicting audit IDs as practical. No false 200 response.
7. Test audit repository direct `save` remains append-only and idempotent; with-cursor save participates in caller transaction and does not commit independently.
8. Ensure no sensitive/full incident payloads are copied into audit before/after/metadata.
9. Verify existing incident list/detail, status PATCH, audit GET routes, filters, pagination and error handling remain functional; malicious status/actor fields cannot be mistaken for authenticated authorization.
10. Run H01–H04 regression, normal operation, all six attack scenarios and all 27 labeled evaluation cases. Do not reinterpret synthetic 0 FP as measured production safety.

**Important:** assertions should verify real SQLite rollback and readback after transaction failures, not just that an exception was raised.

## 4. Delivery and verification

1. Inspect `git status`; preserve local uncommitted edits, and pull newest `main` only if safe. Read this task, source files and existing API/persistence tests. Check any changes since baseline.
2. Record **fresh pre-H05 regression** for H04's latest `7323e88` commit or explain inability.
3. Implement H05 only, keeping the public API backward-compatible and the change small.
4. Run:
   ```bash
   python -m pytest tests/unit/test_persistence.py tests/api/test_incidents.py tests/api/test_audit.py -q
   python -m pytest tests/integration/ -q
   python -m pytest tests/ -q
   python -m mypy app/ tests/evaluation/
   python -m compileall app/ tests/
   python -m app.simulation.runner --all --json-detail
   python -m app.evaluation.cli --all --json
   ```
   If a test path differs, inspect project tree and run its actual equivalent. Record accurate numbers, warnings, errors and exit codes.
5. Update `docs/PERSISTENCE.md`, `docs/API.md` and optionally `docs/ARCHITECTURE.md`: explain exact append-only audit schema, atomicity, no-op behavior, actor-origin limitation, and failure semantics. Append an H05 verification record here.
6. Commit and push after all checks, suggested message `fix(persistence): audit incident transitions atomically`. Report SHA, changed files, focused/full tests, mypy, canonical/evaluation results and residual limitations.
7. **Stop** after pushing for ChatGPT source review. No H06 or frontend.

## 5. Acceptance criteria

- Every committed incident lifecycle mutation has one append-only `INCIDENT_UPDATED` audit entry in the same transaction.
- No-op and invalid attempts produce no fake transition record; consecutive real mutations are auditable.
- Failure to append audit **cannot** leave an incident update committed.
- Both indexed columns and raw payload remain consistent, enriched incident details preserved, and existing API behavior remains backward-compatible.
- Actor attribution is truthful for today's unauthenticated API, no sensitive values leak to audit, and no claimed tamperproof identity.
- Regression passes, or deviations are transparently documented before claiming completion.
- ChatGPT reviews pushed H05 code before moving to H06.

## 6. Remaining hardening queue — NOT IN SCOPE

**H06:** separate trusted historical event replay from untrusted REST API ingestion.  
**H07:** API authentication, request-size and rate limits before external exposure.  
**H08:** SQLite concurrency and SQL-level containment constraints, dependency/controlled Strix assessment, CI verification and backend version freeze.  
**Phase 17:** Streamlit frontend remains on hold pending final backend sign-off.

**Antigravity handoff:** Implement **H05 ONLY** against latest `main`. Preserve all existing work; push verified changes; report findings and await ChatGPT review.

### H05 Verification Record
- **Pre-H05 baseline (`7323e88` H04 final)**: 795 passed pytest tests, 0 mypy issues in 98 source files, 7 canonical scenarios exit 0, 27-case evaluation TP=13 / TN=14 / FP=0 / FN=0.
- **Focused persistence & API tests (`tests/unit/test_persistence.py`, `tests/api/test_incidents.py`, `tests/api/test_audit.py`)**: 44 passed, 0 failed (1 Starlette deprecation warning)
- **Integration tests (`tests/integration/ -q`)**: 33 passed, 0 failed
- **Full pytest suite (`tests/ -q`)**: 800 passed, 0 failed, 0 skipped (1 Starlette `BlockingPortal` deprecation warning)
- **Type check (`mypy app/ tests/evaluation/`)**: Success: no issues found in 98 source files
- **Bytecode compile (`compileall -q app/ tests/`)**: Exit 0
- **Scenario runner (`python -m app.simulation.runner --all --json-detail`)**: Exit 0
- **Evaluation CLI (`python -m app.evaluation.cli --all --json`)**: Exit 0 (27 cases, TP=13, TN=14, FP=0, FN=0)
- **Residual limitations**: H05 provides atomic change history for incident status/resolution transitions; actor authentication (`H07`) and cryptographic tamper-evidence remain out of scope.
