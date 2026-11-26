# NEXT TASK — Backend Hardening H07: API Authentication, Write Authorization, and Resource-Abuse Controls

**Status:** COMPLETED (H07 verified locally and pushed for review).  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI`, branch `main`.  
**Reviewed baseline:** `126cf232054b07f4ecc57110c6e91692b58cefcc` (H06 untrusted event ingestion boundary).  
**Last Antigravity-reported verification:** 812 passing tests, 86 API+integration passes, mypy clear across 98 files, seven canonical scenarios, 27-case evaluation TP=13/TN=14/FP=0/FN=0. These are local reported results, NOT independently verified CI. Re-run after H07.  
**Workflow:** Read spec → implement H07 only → test → document → push → stop for ChatGPT review. Do not begin H08, frontend, or any real containment.

## 1. Confirmed risk and scope

`app/main.py` currently mounts all `/api/v1` routers without any authentication/authorization dependency. `/health` is separate and performs a DB readiness check. `app/api/routes/events.py` currently supports unauthenticated `POST /api/v1/events` and `/batch`: H06 fixed client-owned event ID/time/status, but POST and batch have no request-body byte ceiling, no item count bound, and no rate limit. `app/api/routes/incidents.py` exposes unauthenticated `PATCH /api/v1/incidents/{incident_id}/status`; H05 records `actor_origin="api-unauthenticated"` because no caller is verified. All analysis, incident, containment recommendation and audit read routes can disclose sensitive simulation findings. `tests/api/conftest.py` currently builds `create_app(db_manager=api_db)` with no credentials.

**Objective:** authenticated, least-privilege access for ALL versioned API routes, bounded resource usage on ingestion, and truthful authenticated actor provenance for incident changes. Preserve the advisory-only, local synthetic nature of CyberSentinel. This is an API security hardening step, NOT internet deployment approval.

## 2. Authentication, identity and authorization — fail closed

1. Choose a small, auditable API-key scheme suitable for a **local research prototype**; no JWT/OAuth/user database required. Use a dedicated validated configuration object loaded from environment for the module-level application and injectable for `create_app(...)` tests. Configure at least two distinct high-entropy credentials/roles for `reader` (read-only) and `operator` (may ingest events and update incidents); explicitly document how to provision, rotate and revoke keys and avoid committing real secrets. Do not expose secret values in logs, errors, OpenAPI examples or source. Prefer constant-time comparison (`hmac.compare_digest`), validate nonblank/usable key material, reject duplicate keys for different roles, and keep failure messages generic. A supplied key is a bearer credential identifying a **configured principal**, not a validated `RuntimeEvent.source_id`.
2. Specify one canonical header, preferably `X-API-Key` (or well-described `Authorization: Bearer`), enforced on **every** `/api/v1` path and method: events, signals, incidents, analysis, containment, audit, GET and PATCH/POST, plus unknown paths beneath the versioned prefix where practical. Respond 401 on missing/invalid credential, 403 on valid key lacking required permission. Ensure lack of config fails closed (startup error for non-test application, or 503 with no request handling if justified): never silently launch a fully open API. Document exact dev setup and make `app.main:app` fail safe. `/health` may remain public but must disclose only minimal readiness information; keep existing response compatible if possible and do not reveal keys or internal state.
3. Explicit route/method authorization matrix: reader can GET `/api/v1/*`; operator can GET plus `POST /api/v1/events`, `POST /api/v1/events/batch`, and `PATCH /api/v1/incidents/{id}/status`. All other write attempts should be rejected (403/404/405 as appropriate) — no audit mutation endpoints, containment execution, live-agent controls, or unapproved replay routes. Operator must be mandatory on each existing write route; do not accidentally let reader PATCH through a route-level GET dependency, alias, OPTIONS, or trailing slash.
4. Keep authenticated principal stored in request dependency context, not client-submitted `actor_id` or event context. H05 incident audit `actor_origin` must reflect a **server-validated API principal/role**, e.g. `api-key:operator` or a safe configured identifier without the secret itself. No actual key material or unrestricted user-supplied name in audit metadata. Record the origin for successful status/resolution changes only, preserve atomic audit behavior and no-op semantics.
5. If API docs (`/docs`, `/openapi.json`) remain public, make policy explicit and document risk; preferably gate them or disable interactive docs in non-local deployments. Never embed secrets in schema examples. Include test proving no OpenAPI/Swagger mechanism bypasses authorization.

## 3. Request size, batch limits and rate limiting — reject before DB writes

6. Add a **server-enforced** request-body byte cap for ingestion POSTs, e.g. 64 KiB per single event and 256 KiB per batch (or comparable justified values); return HTTP 413 on excess. Enforce actual received byte count, not only spoofable Content-Length. Bound memory use **during reading** the ASGI stream (do not read unlimited into memory and check afterward); reject oversized/chunked requests. Guard JSON nesting/string/deep dict issues insofar as practical without overengineering; document limitations. Bound excessive query-string lengths/path lengths if necessary for chosen approach, but do not expand scope to all API hardening.
7. Bound batch length at the request schema layer, e.g. `1 <= len(events) <= 100` (choose a justified limit and document it). Return 422 for empty or oversized batch, with **zero persistence**. Keep `EventRepository.save_batch` available for trusted internal historical replay without public batch limits. Verify the H06 public creation schema still strictly forbids caller `event_id`, `timestamp`, `status`, extra fields.
8. Rate limit to defend against rapid brute-force/API write abuse, with a deterministic testable **process-local** sliding/fixed window or token bucket (reasonable defaults, e.g. 60 requests/min/key and tighter POST/PATCH rates). Return 429 and `Retry-After` when exceeded; no DB write on 429. Rate-limit unauthorized authentication attempts using safe keys (such as client address with careful proxy-trust semantics), to avoid brute force; ensure no logging/storing full secrets or key-derived identifiers that reveal them. Limit memory growth through bounded state/expiry. Do not claim a process-local limiter works across workers/hosts: document reverse-proxy/shared-store requirement for multi-worker deployment. Avoid trusting arbitrary `X-Forwarded-For` header values by default. HTTP API routes need a security check before calling persistence or expensive operations. Keep `/health` lightweight and documented.
9. Ensure auth, rate and body limits behave predictably together (including requests lacking valid credentials and requests with oversized payloads), and all rejection paths avoid partial inserts. Choose and document precedence, including whether large unauthenticated uploads are immediately rejected by middleware. Make exception responses generic and avoid secret, request-body, traceback or SQL leakage. Avoid disclosing a valid key's role on invalid-key responses.
10. Design for testing and startup safety: existing tests must be adjusted through explicitly configured **test-only** credentials/fixtures, not a global bypass that would be active in normal runtime. Security must apply to tests using actual `TestClient` too. If adding an app factory security-config arg, make its behavior explicit and fail closed on missing production credentials; preserve `create_app(db_manager=...)` usability via explicit fixtures. Never use a hardcoded production or repository-committed default key. Dev loopback-only mode may exist only if clearly configured, narrow and well-tested; do not silently make local endpoints unauthenticated.

## 4. Mandatory tests (actual HTTP TestClient + SQLite)

1. Missing/invalid/malformed API key → 401 on representative GET and POST/PATCH, including audit and containment read routes. Reader key → GET 200 and write 403 on event single/batch and incident PATCH. Operator → read and permitted writes succeed. Verify H05 audit principal is verified and **does not contain raw key**.
2. All v1 routers are protected; prove path variations/trailing slashes/unknown endpoints cannot bypass authentication, and `/health` behavior remains correct. Validate docs/OpenAPI behavior according to policy.
3. No keys or sensitive values ever appear in JSON error bodies, audit records, logs (as practical to assert), or generated API schema examples. Key rotation/revocation test by constructing a new configured app; old key rejected.
4. Single POST body exactly below cap accepted; above cap returns 413. Send false or absent Content-Length, chunked/streamed ASGI receive to prove actual byte counting. Invalid/oversized JSON must never reach `EventRepository.save`.
5. Batch limit boundaries (1, max, max+1, empty); every invalid/oversize batch causes zero writes. Mixed valid+invalid items still atomically reject. Oversized request that contains valid early items must produce zero writes.
6. Repeated requests exceed configured rate threshold → 429 with `Retry-After`; after controlled clock/window advance, requests allowed again. Cover reader/operator limits, invalid-key flood and absence of spoofable proxy headers bypass. Use injectable fake clock and isolated limiter state; avoid tests that sleep.
7. Concurrency/rate check is thread-safe as practical for one process; no easy race allowing significant over-admission or unbounded limiter key growth. Explicitly state multi-process limitations.
8. Existing read routes, incident PATCH plus audit transaction, event creation-only enforcement, internal full historical replay, six canonical attacks, normal operation and 27 synthetic eval cases continue to behave correctly. Add checks that no containment execution route was introduced.
9. Never assert that successful event POST means policy ALLOW or actual detection. Event response still has server UUID, UTC receipt timestamp, `PENDING`.

## 5. Implementation boundaries and delivery

- Read this task, `app/main.py`, `app/api/dependencies.py`, all routes, `app/models/event.py`, H05 incident audit path, current `tests/api/conftest.py`, `tests/api/test_events.py`, `docs/API.md` and dependencies. Inspect branch/working tree first; preserve local edits and pull newest main only when safe.
- Prefer small `app/api/security.py` and `app/api/security_config.py` modules or similarly cohesive structure; use FastAPI dependencies and ASGI middleware where appropriate. Carefully avoid middleware consuming the body in a way that breaks FastAPI's downstream parsing. Type-check new code.
- Do not implement OAuth, internet hosting config, production user management, generic WAF, external rate-limit SaaS, browser authentication UX, or unrelated data schema changes.
- Preserve H01 fail-closed detection, H02 advisory-only containment, H03 independent source attribution, H04 narrow authorization selector, H05 transactional audit, H06 public/trusted event split.
- Retain `/health` as readiness only; no environment secrets or debug traces. The project is still LOCAL/SYNTHETIC/ADVISORY-ONLY. `POTENTIAL` propagation does not prove compromise.

## 6. Verification commands

```bash
python -m pytest tests/api/ -q
python -m pytest tests/integration/ -q
python -m pytest tests/ -q
python -m mypy app/ tests/evaluation/
python -m compileall app/ tests/
python -m app.simulation.runner --all --json-detail
python -m app.evaluation.cli --all --json
```

Add security-focused dedicated tests (`tests/api/test_security.py`, `test_limits.py` or similar), run explicitly and record counts. Existing API tests currently use `create_app(db_manager=api_db)` without auth; update fixtures to supply test credentials in a secure explicit way. Explain any breaking changes, run real tests, not just reported expected numbers. Baseline before H07 reported 812 passing tests; new total may increase.

Document in `docs/API.md`, `README.md` and where appropriate `docs/SECURITY.md`: exact auth policy, env var names (**never real key values**), sample local commands with placeholders, role matrix, error codes 401/403/413/422/429, byte/batch/rate limits, credential rotation, proxy/multi-worker caveats, H05 actor provenance, H06 raw asserted telemetry, and remaining readiness limitations. Append H07 test evidence here.

Commit with suggested `fix(api): enforce authentication and ingestion abuse limits`, push to `main`, report SHA, changed files, focused/full pytest counts, mypy, scenarios/eval results, and security limitations. **Stop for ChatGPT review; do not start H08 or Phase 17**.

## 7. Definition of done

- No unauthenticated request reaches a v1 data route; readers cannot mutate; operators have only explicitly granted write endpoints.
- Fresh, configured, high-entropy API keys are required; no key baked into code, logs or audit; revocation works; absent config never exposes unguarded endpoints.
- Incident mutation audit records truthful authenticated API principal without weakening atomicity.
- Actual streamed request bodies and batch lengths bounded; requests exceeding limit cause no DB writes.
- Rate limiter protects authenticated and unauthenticated paths within documented single-process scope and emits 429 with retry guidance.
- All previously accepted H01–H06 invariants retained, and tests/CI claims remain accurate.
- H07 delivered as reviewed source commit for subsequent H08 final acceptance.

## 8. Next tasks — NOT IN SCOPE

**H08:** SQLite concurrency, schema-level containment safety, dependency review, controlled Strix assessment, verified CI and backend freeze/tag.  
**Phase 17:** Streamlit frontend deferred pending H08 sign-off.

**Antigravity handoff:** Implement **H07 ONLY**; use secure explicit configuration and isolated tests, push, report evidence and stop.

### H07 Verification Record
- **API tests (`tests/api/ -q`)**: 64 passed, 0 failed (1 Starlette deprecation warning)
- **Integration tests (`tests/integration/ -q`)**: 33 passed, 0 failed
- **Full pytest suite (`tests/ -q`)**: 823 passed, 0 failed, 0 skipped (1 Starlette `BlockingPortal` deprecation warning)
- **Type check (`mypy app/ tests/evaluation/`)**: Success: no issues found in 100 source files
- **Bytecode compile (`compileall -q app/ tests/`)**: Exit 0
- **Scenario runner (`python -m app.simulation.runner --all --json-detail`)**: Exit 0
- **Evaluation CLI (`python -m app.evaluation.cli --all --json`)**: Exit 0 (27 cases, TP=13, TN=14, FP=0, FN=0)
- **Security limitations**: Rate limiting is process-local (multi-worker/distributed deployments require a shared store and trusted proxy config); `RuntimeEvent.source_id`/`target_id` remain unverified client telemetry assertions; not approved for public internet exposure without TLS/reverse-proxy hardening and H08 completion.
