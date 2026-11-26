# NEXT TASK — Backend Hardening H08: SQLite Safety, Concurrency, Dependency Review and Verifiable CI

**Status:** COMPLETED (H08 verified locally and pushed for review; backend freeze/tag awaits ChatGPT review).  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI`, branch `main`.  
**Baseline:** `42511e569265ec5b3b00be52eded76e11d011718` (accepted H07 final source correction).  
**Evidence baseline:** prior H07 implementation reported 823 passing tests / mypy clean across 100 files / seven canonical scenarios / synthetic evaluation TP=13, TN=14, FP=0, FN=0. These numbers **predate the final H07 correction**, and no independently confirmed green GitHub Actions run has been observed. Never reuse them as fresh H08 verification.  
**Scope:** final backend hardening, controlled offline research only. Do not start Streamlit or any live-agent/real containment integration.

## 1. Verified current gaps

1. `app/persistence/schema.py`: `CURRENT_SCHEMA_VERSION = 1`; `containment_plans` stores `requires_approval INTEGER NOT NULL DEFAULT 1` and `is_executed INTEGER NOT NULL DEFAULT 0`, but has **no SQLite CHECK constraints** ensuring approval is true and execution false. Python/Pydantic and repository H02 checks protect normal paths but raw SQL can currently corrupt safety columns. Existing V1 databases need a safe forward migration.
2. `app/persistence/database.py`: a single in-memory connection with `check_same_thread=False` is shared across callers without a DB-level transaction lock; concurrent use/commit/rollback can contaminate unrelated requests. File-backed connections are distinct but SQLite writers and migration races must be tested. Thread-safety claims exceed current demonstrated guarantees. Concurrency limits must be explicit.
3. `requirements.txt`: core dependencies are pinned, but `mypy>=1.14.0` is open-ended; there is no visible security/dependency review report or lock/checksum policy. `.github/workflows/ci.yml` has pytest, mypy, compileall, seven scenarios, and evaluation; GitHub connector has shown no confirmed successful workflow run. CI existence is not proof of execution.
4. H07 uses an optional truncated SHA-256 key fingerprint when no explicit nonsecret label is configured. Review collision, operator traceability and security of provenance; keep keys out of audit. H07 rate limiter is process-local, not distributed. Do not pretend H08 upgrades it into internet-grade protection without implementing and verifying that scope.

## 2. SQL-level advisory-only containment safety and migration (mandatory)

- Implement schema version **2** migration from existing V1. Newly created databases must reach V2; existing V1 data must be migrated without losing legitimate containment plans, incident evidence, audit records, events or cross-phase links. Migration must be idempotent and transactionally safe; version must advance **only after** successful validation and DDL/data migration. Define what happens to existing invalid rows: **fail closed with an actionable, sanitized migration error and preserve the old DB intact**, or use documented explicit quarantine with full forensic preservation; NEVER silently flip an `is_executed=1` record into a safe-looking record and lose evidence.
- Enforce DB-level `requires_approval = 1`, `is_executed = 0`, and 0/1 domain. Prefer SQL `CHECK (requires_approval = 1)` and `CHECK (is_executed = 0)` on the migrated table, in both fresh and upgraded databases. Consider `CHECK(json_valid(raw_payload))` and JSON extraction parity for these safety flags if supported on the project's SQLite version; where not universally available, enforce consistency between indexed columns and raw payload in repository readback/validation and explicitly document the remaining threat of direct SQL tampering. **Critical:** a raw SQL update changing only the serialized safety flags while indexed columns remain safe must not trick the application into accepting an executed plan. Test this.
- SQLite generally cannot add arbitrary CHECK constraints to existing columns: implement a safe table-rebuild migration that keeps all fields, indices, legitimate data and references. Do not turn off FK integrity without revalidating; test PRAGMA foreign_key_check and integrity_check. Rollback interrupted/invalid migrations. Make migrations safe against concurrent initializers (transaction locks), including two processes/connections against the same file-backed database where feasible.
- Independently test direct SQLite INSERT and UPDATE attempts to store `is_executed=1` or `requires_approval=0`; both must be rejected on fresh V2 and migrated V1 DBs, even if the Python repository is bypassed. Confirm legitimate advisory plans remain readable and queryable. No SQL-level audit mutation needed unless specifically justified.
- Preserve advisory-only invariants: `is_executed=False`, `requires_approval=True`; NO operational execution or side-effecting containment API. Do not confuse recommended propagation with proven compromise.

## 3. SQLite connection/transaction concurrency and failure integrity (mandatory)

- Decide and document an explicit supported concurrency model: file-backed SQLite writer contention (WAL or DELETE, configured busy_timeout); in-memory single shared connection guarded by lock or safe alternative; no unsupported claim of multi-process thread safety. Ensure the **entire** in-memory transaction (cursor creation, body, commit/rollback) is serialized, not just individual calls. Avoid accidental nested transaction deadlocks or double commits; preserve optional shared-cursor repository semantics for H01–H06.
- Test concurrent API incident status updates and audit append: committed real transitions have corresponding audit records, no missing history, no corrupted status/indexed vs raw payload, no false 200 when writing fails. If you discover lost-update or ordering issues, use SQLite write transaction locking (`BEGIN IMMEDIATE` where appropriate) and transactional read-before-write rather than unsafe pre-read checks. Maintain atomic rollback from H05.
- Test concurrent event inserts, batch conflict/replay, simultaneous writers/readers, database lock-timeout and failure injection. Each failure must be cleanly surfaced; no partial batch, dangling records, no swallowed SQL exceptions. File-backed restart persistence, memory connection reentrancy and migration races must be covered. Tests must be deterministic (barriers/fake delay/controlled threads) with no flaky sleeps or uncontrolled deadlocks.
- Avoid widening H08 into a new ORM, external distributed database, queueing infrastructure or production multi-worker service. Security behavior takes priority over micro-optimizations.

## 4. Dependency and build supply-chain review

- Inspect every installed direct dependency and vulnerable transitive packages using a reputable **local** vulnerability scanner (e.g. `pip-audit`) where supported. Record exact command, date, interpreter, input requirements and precise results; no fabricated clean bill. If offline/network-blocked, state that vulnerability DB lookup is unavailable and leave unresolved finding as release blocker or documented risk. Do not claim zero vulnerabilities from missing data.
- Review `requirements.txt` and CI for deterministic installs, compatibility with Python 3.13, mypy/pytest tooling isolation, and major-version drift. Prefer a reviewed constraints/lockfile or justified pins for CI (including `mypy`) without gratuitously upgrading everything; do not blindly bump versions or add dependencies just to make scanners green. If a security fix requires upgrading, test all regressions and document impact.
- Check secrets are absent from tracked files, sample configs use placeholders only, GitHub Actions uses minimal permissions. Assess code/requirements against common unsafe patterns (`eval`, subprocess shell, pickle, unsafe SQL interpolation, credential exposure, direct containment execution); distinguish confirmed defects from theoretical risks. If a controlled Strix assessment is genuinely available, run it **only against owned, isolated local test app and synthetic fixtures**, never public targets, external agents or third-party endpoints. If unavailable, document as NOT RUN; do not synthesize penetration-test results.
- Inspect CI workflow triggers and job status. Prefer a reproducible failing-on-error workflow for fresh V2 schema tests, focused concurrency tests, pytest, mypy, compileall, seven scenarios and 27 cases, plus dependency review where reliable. No secrets in CI logs. Do not deliberately bypass broken checks.

## 5. Acceptance tests to create or expand

1. Fresh DB V2; V1→V2 migration; repeated init; restart; corrupt/invalid V1 rollback preserving original data; migration race. Verify schema version and `sqlite_master` constraints in actual DB.
2. Direct SQL invalid containment inserts and updates rejected; both physical columns and serialized `raw_payload` checked; no evidence deletion, no accidental auto-remediation. Valid rows continue to deserialize.
3. Threaded memory/file SQLite tests demonstrating transaction atomicity, independent writes, failure rollback and lock-contention behavior; no cross-thread `cannot start a transaction within a transaction` corruption.
4. Concurrent incident PATCH audit trails agree with committed statuses, including forced audit insert errors; readback from fresh DB connection matches before/after and history. In-memory and file-backed where appropriate.
5. H01 detection errors fail closed; H02 safety, H03 source isolation, H04 authorization provenance, H05 incident audit atomicity, H06 ingestion isolation, H07 auth/role/rate/body/batch controls unchanged; no active containment endpoint.
6. All six attack scenarios plus NORMAL_OPERATION; full 27-case controlled evaluation as synthetic only. Report exact results and any deviations honestly.

## 6. Run and record actual final verification

```bash
python --version
python -m pip --version
python -m pytest tests/ -q
python -m mypy app/ tests/evaluation/
python -m compileall -q app/ tests/
python -m app.simulation.runner --all --json-detail
python -m app.evaluation.cli --all --json
python -m pip check
```

Also run all new focused migration/concurrency/security tests explicitly. Run dependency audit with a tool verified available in Antigravity; record any limitations. For GitHub Actions, **locate a real run and its final conclusion tied to the H08 commit SHA**; if no runs exist or the connector is unable to see them, record `CI NOT VERIFIED` and do not claim CI green. Never use cached 823 tests or prior H07 report as H08 counts.

Produce `docs/BACKEND_ACCEPTANCE.md` with a structured acceptance matrix: control, code/test evidence, observed command output, residual risks, whether independently verified. Update `docs/PERSISTENCE.md`, `docs/API.md`, dependency docs, and `docs/NEXT_TASK.md` with accurate results. Explain that even full synthetic evaluation success is not real-world detection validation.

## 7. Delivery gate — critical

- Implement H08 ONLY, preserve existing local work, verify tests, commit on `main` and push; suggested commit `fix(persistence): enforce SQL containment constraints and harden concurrency`.
- Send ChatGPT commit SHA, changed files, concrete pytest/mypy/scenario/eval output, schema migration proof, vulnerability audit result/limitations and actual GitHub Actions run URL/conclusion if available.
- **STOP AFTER PUSH. DO NOT CREATE A RELEASE TAG, DECLARE PRODUCTION READY, OR START FRONTEND.** ChatGPT reviews the commit and evidence first; backend freeze/tag may be authorized only after approval (perhaps requiring remediation of findings). No release may be inferred merely from tests passing.

## 8. Definition of done (for review, not automatic sign-off)

- Unsafe containment flags rejected **by SQLite itself** for both fresh and upgraded schemas, migration safe and reversible-on-failure.
- Supported SQLite concurrency strategy is explicit, test-backed, and cannot mix independent transaction commits/rollbacks.
- H01–H07 invariants remain intact; repository/database behavior and HTTP boundary unchanged except necessary fixes.
- Dependency/security audit is reproducible and limitations explicit; independently verifiable CI evidence acquired or marked as blocker.
- All final backend checks and controlled scenario/evaluation outputs documented without overclaiming.
- H08 source commit is ready for ChatGPT review; **Phase 17 remains blocked** until separate backend freeze approval.

**Antigravity handoff:** Implement **H08 ONLY**; inspect existing CI and dependency files, run true checks, push and STOP for review.

### H08 Verification Record
- **Environment**: Python `3.13.14`, pip `25.3`
- **Focused H08 persistence & containment tests**: 44 passed, 0 failed (1 Starlette deprecation warning)
- **Full pytest suite (`tests/ -q`)**: 831 passed, 0 failed, 0 skipped (1 Starlette `BlockingPortal` deprecation warning)
- **Type check (`mypy app/ tests/evaluation/`)**: Success: no issues found in 100 source files
- **Bytecode compile (`compileall -q app/ tests/`)**: Exit 0
- **Scenario runner (`python -m app.simulation.runner --all --json-detail`)**: Exit 0
- **Evaluation CLI (`python -m app.evaluation.cli --all --json`)**: Exit 0 (27 synthetic cases: TP=13, TN=14, FP=0, FN=0)
- **`pip check`**: Exit 0 (`No broken requirements found.`)
- **`pip-audit` / Strix / GitHub Actions**: `pip-audit` NOT RUN (`No module named pip_audit`); Strix NOT RUN; GitHub Actions `CI NOT VERIFIED` (`gh` CLI unavailable). See `docs/BACKEND_ACCEPTANCE.md`.
