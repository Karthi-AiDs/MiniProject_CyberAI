# NEXT TASK — Backend Hardening H06: Separate Untrusted API Event Ingestion From Trusted Historical Replay

**Status:** COMPLETED (H06 verified locally and pushed for review).  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI`, branch `main`.  
**Reviewed baseline:** `06ef09ce3a5504f3e4e291a3ae19c7cec77d76aa` (H05 atomic incident audit logging).  
**Most recent verification reported by Antigravity:** 800 pytest passes, 44 focused persistence/API, 33 integration, mypy clear across 98 files, seven canonical scenarios, 27-case evaluation TP=13 / TN=14 / FP=0 / FN=0. Source-reviewed, not independently executed or CI-confirmed. Reproduce after H06.  
**Protocol:** H06 only; implement → test → document → commit/push → ChatGPT reviews. No H07/H08, frontend, live agents or real containment.

## 1. Confirmed data-integrity problem

`app/api/routes/events.py` currently declares both public write endpoints as accepting unions:
- `POST /api/v1/events`: `RuntimeEventCreate | RuntimeEvent`
- `POST /api/v1/events/batch`: `list[RuntimeEventCreate | RuntimeEvent]`

`app/models/event.py` defines `RuntimeEvent` with caller-selectable `event_id`, `timestamp`, `status` (`PENDING`, `ALLOWED`, `DENIED` etc.). A caller can submit the fully populated model through these endpoints, forging stored IDs, historical event times, and a supposedly computed status. Neither endpoint performs authorization/detection on ingestion — **storage only**. Therefore externally posted `ALLOWED` or `DENIED` does not represent an actual policy decision, and accepting arbitrary history breaks provenance of the telemetry record.

In contrast, the trusted simulation/replay/persistence path `EventRepository.save(RuntimeEvent)`, `save_batch(..., cursor=...)`, and `ScenarioRunner.persist_run(...)` **must** preserve actual historical IDs, UTC timestamps and observed statuses to maintain traceability and idempotence. Existing `tests/api/test_events.py` batch tests send custom `event_id` fields to the public API, so those tests MUST be redesigned to match the new trust boundary rather than maintaining a vulnerability for compatibility.

## 2. Required trust boundary

**A. Public creation-only schema**

1. Public `POST /api/v1/events` and `POST /api/v1/events/batch` MUST accept **only** a narrowly defined creation payload schema (e.g. `RuntimeEventCreate`), not `RuntimeEvent` or a Union. The creation schema must **reject**, not silently ignore, attempts to submit server-owned top-level fields such as `event_id`, `timestamp` or `status` (Pydantic V2 `extra="forbid"` or equivalent strict input validation). Return HTTP 422 and persist **nothing** for such requests.
2. On successful API ingest, generate `event_id` server-side, set server-side receipt timestamp (timezone-aware UTC), and force `status=EventStatus.PENDING` irrespective of client-supplied metadata. Keep existing response model and HTTP 201. Do not fabricate `ALLOWED` or `DENIED` as if authorization had run. Explain distinction between **received and stored** versus **authorized/detected**.
3. Keep legitimate allowed payload fields `source_id`, `target_id`, declared source/target types, action, permission, resource, parameters and context under an honest **untrusted telemetry** contract. `context` and `parameters` are **client data**, not trusted provenance; a nested `{"status":"ALLOWED"}` must not acquire status semantics. Avoid aggressive nested field bans that break normal telemetry; document all status- or actor-like nested values as untrusted.
4. Do not claim `source_id`, `source_type`, `target_id` are authenticated/verified identities. Only server generation of `event_id`/receipt time and safe `PENDING` status is guaranteed in H06; authentication, rate limits, payload-size caps, schema abuse and source identity verification belong to H07. Avoid introducing unverifiable security claims.
5. Make shared conversion explicit and centralized so batch and single-ingest behavior cannot drift. Preserve real atomic batch writes via `EventRepository.save_batch`. Reject the whole batch on any invalid item, including item 2+ with protected top-level fields: no partial insert. Ensure duplicate/conflict handling remains correct in the trusted repository.

**B. Trusted internal replay stays intact — NO new unauthenticated replay route**

6. Retain existing `RuntimeEvent` model semantics for trusted simulation/evaluation/replay, retaining historical `event_id`, `timestamp`, `status` through `EventRepository.save` and `save_batch` and `ScenarioRunner.persist_run`. A trusted internal replay with the exact same ID/payload remains idempotent; a conflicting duplicate still raises `RecordConflictError` (HTTP 409 only where applicable to a public endpoint). Internal API wiring must not make the full-event insert reachable from public POST.
7. **Do not expose** an unauthenticated `/replay`, `/import`, `/trusted-events` route, `trusted=True` request flag, special content type/header, or query parameter to bypass creation validation. Trusted replay is available only to in-process trusted code with an existing `RuntimeEvent` object/repository access. If a future external replay facility is needed, defer to H07 with authentication and explicit capabilities.
8. Treat client POST data as raw asserted telemetry, NOT a command to execute or a confirmed result of policy evaluation. Do not automatically pass posted events into live agent systems, run containment actions, or mark graph reachability as confirmed compromise.

**C. Validation and backward compatibility**

9. Preserve existing `GET /api/v1/events` filters and `GET /api/v1/events/{event_id}`, including legitimate replayed `ALLOWED`/`DENIED` readback. Maintain existing response shape. Update `docs/API.md` and `docs/PERSISTENCE.md` with a clear breaking request-contract change for API write clients that previously supplied ID/time/status. Explain how clients obtain server IDs from the 201 response and use them for later GETs.
10. The `tests/api/test_events.py` test `test_create_events_batch_success` currently supplies explicit IDs `ev-b-1` and `ev-b-2`; rewrite it to use server-returned unique IDs instead. `test_create_events_batch_conflict_rollback` currently injects a caller-selected existing ID and expects HTTP 409. That attack should now be rejected as HTTP 422 **before persistence**. Retain independent internal repository conflict/rollback tests in `tests/unit/test_persistence.py`; do not weaken the repository to preserve the old API test. Avoid hardcoding generated IDs in assertions.

## 3. Mandatory targeted tests (real TestClient + SQLite)

1. Public single POST with only legitimate creation fields returns 201 with unique server-generated nonempty ID, UTC-aware timestamp, `PENDING` status; GET by generated ID returns exactly the same stored object.
2. Parametrize attacks with top-level `event_id`, `timestamp`, `status="ALLOWED"`, `status="DENIED"`, explicit `status="PENDING"`, combination of fields, malicious unknown extra fields, and carefully test that each yields 422 and the database count does not increase. Include ISO time in distant past/future, UUID-looking IDs, duplicate IDs. Attempts must not silently strip/accept these fields.
3. Batch POST with 2–3 valid items returns 201 with distinct server-generated IDs and consistent `PENDING`/UTC receipt timestamps; after GET each is present. Batch containing one invalid item **after** valid items returns 422 and creates **zero** items. Assert no prior rows were modified. Empty batch semantics may remain existing behavior if justified and documented.
4. Mixed `RuntimeEventCreate` shape and fully populated `RuntimeEvent` shape in the same batch MUST reject the whole batch. No Union behavior.
5. Nested client `context` or `parameters` containing `status`, `event_id`, `timestamp`, `source_id`, `workflow` must not override server-owned top-level fields or grant trusted provenance; no special-case bypass via Pydantic extras or field naming.
6. **Repository-only trusted replay:** save a full `RuntimeEvent` with explicit historical ID, timestamp and `DENIED` (and one `ALLOWED`) through `EventRepository.save()` and `save_batch()`. Verify persisted fields and readback via GET API; exact repeat is idempotent, conflicting same ID rolls back a batch. No public HTTP replay path.
7. Regression: `ScenarioRunner.persist_run` still persists complete simulated events idempotently (unchanged generated IDs/status/history). H01 detection failures fail closed; H02 containment remains advisory; H03 per-source attribution unchanged; H04 notification exemption cannot be forged; H05 incident transition audits remain atomic.
8. Full API validation errors 422 contain no raw SQL, tracebacks, secrets or machine paths. Do not make 201 imply authorization/detection success.

**Focus:** scope is trust boundary and persistence integrity, not authentication or broader payload abuse defenses. Those follow in H07.

## 4. Verification, documentation and delivery

1. Inspect `git status`, preserve local work, pull latest main only when clean. Read all files mentioned above, current event/monitoring API routes, tests, and exception mappings. Record a fresh baseline if practical.
2. Implement the **smallest defensible H06-only change**: strict `RuntimeEventCreate`, route type tightening, shared server-owned event construction, targeted tests. Do not alter trusted repository behavior or silently add migrations.
3. Run and report:
   ```bash
   python -m pytest tests/api/test_events.py tests/unit/test_persistence.py -q
   python -m pytest tests/api/ tests/integration/ -q
   python -m pytest tests/ -q
   python -m mypy app/ tests/evaluation/
   python -m compileall app/ tests/
   python -m app.simulation.runner --all --json-detail
   python -m app.evaluation.cli --all --json
   ```
   If a path differs, discover the actual one; do not claim a test passed unless run. Record count, warnings and exit status. Expected 27-case evaluation remains TP 13/TN 14/FP 0/FN 0 unless genuine evidence justifies different metrics.
4. Update `docs/API.md` and `docs/PERSISTENCE.md`, plus relevant model docstrings, explaining public write vs trusted internal replay and how client-assigned status is rejected. Add a concise H06 verification record here.
5. Commit only after verification, suggested `fix(api): separate event ingestion from trusted replay`, push `main`, return SHA, changed files, precise test results, limitations. **Stop for ChatGPT source review; don't start H07 or frontend.**

## 5. Definition of done

- Unauthenticated API POST cannot set ID, historical timestamp, authorization status or arbitrary top-level extras.
- Single/batch creation returns server-generated ID, UTC time, `PENDING` and has all-or-nothing batch validation + write behavior.
- Existing internal replay preserves real historical fields, idempotent duplicates and conflict detection.
- No new public replay bypass or asserted authenticated source identity.
- Existing GET readback and H01–H05 regressions hold; all seven simulated scenarios and 27-case evaluation checked.
- Test claims supported by actual commands and code pushed for independent review.

## 6. Future hardening — DO NOT IMPLEMENT NOW

**H07:** protect API with authentication, authorization where appropriate, request-size and rate limits, bounded batches, verified origin.  
**H08:** SQLite concurrency and schema-level containment safety, dependency review, controlled Strix/CI acceptance and backend tag.  
**Phase 17:** Streamlit UI deferred until final backend acceptance.

**Antigravity handoff:** Read this file, implement **H06 ONLY**, verify, commit and push, then return for ChatGPT review.

### H06 Verification Record
- **Focused API & persistence tests (`tests/api/test_events.py`, `tests/unit/test_persistence.py`)**: 52 passed, 0 failed (1 Starlette deprecation warning)
- **API & integration tests (`tests/api/`, `tests/integration/`)**: 86 passed, 0 failed (1 Starlette deprecation warning)
- **Full pytest suite (`tests/ -q`)**: 812 passed, 0 failed, 0 skipped (1 Starlette `BlockingPortal` deprecation warning)
- **Type check (`mypy app/ tests/evaluation/`)**: Success: no issues found in 98 source files
- **Bytecode compile (`compileall -q app/ tests/`)**: Exit 0
- **Scenario runner (`python -m app.simulation.runner --all --json-detail`)**: Exit 0
- **Evaluation CLI (`python -m app.evaluation.cli --all --json`)**: Exit 0 (27 cases, TP=13, TN=14, FP=0, FN=0)
- **Residual limitations**: Public `POST /api/v1/events` and `/batch` remain unauthenticated and unbounded in payload/rate until `H07`; `source_id`/`target_id` are untrusted client telemetry assertions.
