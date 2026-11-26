# NEXT TASK — Backend Hardening H02: Enforce Advisory-Only Containment at Every Boundary

**Status:** COMPLETED (H02 verified locally and pushed for review).  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI`, `main`.  
**Baseline:** `fd1ec85d0fbf5780fb41ed4cb418158a91607b15` — H01 detection failure hardening.  
**Last reported verification:** 772 pytest passes, 46 focused detection tests, mypy clean across 97 files, 7 canonical scenario runs, 27-case evaluation with TP=13/TN=14/FP=0/FN=0 (reports from Antigravity; recheck locally).  
**Workflow:** ChatGPT queues one specification → Antigravity implements, tests, documents, commits and pushes → ChatGPT independently reviews. Do not start H03 or frontend until H02 is accepted.

## 1. Problem and security invariant

The system is a **synthetic multi-agent security research prototype**, never a real containment actuator. Every emitted, serialized, persisted and API-returned `ContainmentPlan` MUST satisfy:

- `is_executed is False`
- `requires_approval is True`

**Confirmed gap at reviewed baseline:**

1. `app/containment/config.py`: `ContainmentConfig.require_approval: bool = True` allows an explicit `False`.
2. `app/containment/engine.py`: `_assemble_plan()`, `_build_low_risk_plan()`, `_build_isolated_plan()` set `requires_approval=self._config.require_approval`. If configuration is unsafe, the engine can construct `requires_approval=False` plans.
3. `app/containment/models.py`: `ContainmentPlan` exposes mutable `requires_approval: bool` and `is_executed: bool` with safe **defaults**, but accepts unsafe explicit construction or assignment. Defaults alone do not enforce invariants.
4. `app/persistence/repositories/analysis_repo.py`: `save_containment_plan` actively rejects unsafe flags, and read paths normalize fields; this is a valuable last-resort guard, but **must not be the only enforcement boundary**. It should continue to reject unsafe objects rather than silently treating them as valid.
5. `app/persistence/schema.py`: SQLite columns have default values but not SQL-level CHECK constraints; defer broad schema/migration changes to H08 unless a minimal backward-compatible DB check is proven necessary here.

## 2. Required implementation

### A. Configuration and model validation

- In `ContainmentConfig`, make it impossible to instantiate/validate a configuration with `require_approval=False`. Prefer an explicit typed invariant (e.g. `Literal[True]`) plus clear validation, preserving normal `ContainmentConfig()` construction and the existing frozen config behavior. If opting to remove the field altogether, first inspect callers and tests for compatibility; prefer a compatible shape.
- In `ContainmentPlan`, enforce both safety values **at object creation AND assignment**. Consider `Literal[True]` and `Literal[False]` plus Pydantic `validate_assignment=True` or similarly robust validators. `model_validate`, `model_validate_json`, nested reconstruction, and ordinary attribute assignment must reject unsafe values rather than silently normalize them.
- Prefer strict validation so strings, numbers or other truthy/falsy coercible types cannot bypass the guarantee; examine Pydantic v2 behavior and test it. Note `model_construct` and raw `__dict__` manipulation bypass ordinary Pydantic validation, so **retain defensive repository checks** for untrusted/corrupt instances; don't falsely claim Python objects are tamper-proof.
- Respect existing serialization and nested recommendations. Prevent serialization of invalid plans at supported public boundaries or raise visibly.

### B. Engine and persistence

- Update all branches of `ContainmentEngine.recommend()`, including missing-source, low-risk, no-action and high-risk branches, to generate strictly advisory plans independent of caller-provided config; retain the exact existing recommendation selection/risk logic and deterministic output where applicable.
- Retain **strict validation/rejection** in `AnalysisResultRepository.save_containment_plan` for unsafe objects (including objects made with `model_construct`/manual corruption) before writing any records. Do not silently overwrite invalid flags on save. Retain idempotence and conflict handling.
- Read paths `get_containment_plan()` and `list_containment_plans()` must not misrepresent historical corrupted data as verified safe merely by mutating the deserialized model to safe flags. Decide and document a safe, auditable policy: preferably reject/raise an explicit data-integrity error when unsafe raw serialized flags are encountered. If backward compatibility needs a quarantine/repair workflow, keep it out of normal read paths; do not silently conceal corruption. Preserve existing valid data/API behavior.
- If `is_executed` and `requires_approval` in indexed columns disagree with `raw_payload`, document/handle a consistent integrity policy. SQL defaults do not constitute an invariant. Keep migrations backwards compatible; leave SQL CHECK-migration design for H08 unless scope is tightly bounded and fully tested.
- Avoid implementing execution endpoints, graph mutations, external isolation or applying recommendations. Preserve `projected` vs actual distinction.
- Do not replace invariant checks with `assert` alone because optimized Python can skip them; raise appropriate errors at boundaries.

### C. Documentation and APIs

- Update `docs/CONTAINMENT.md` or whichever existing containment documentation is authoritative; supplement `docs/ARCHITECTURE.md`/API docs only where behavior changes.
- Preserve `GET /api/v1/containment` and `GET /api/v1/containment/{plan_id}` shape/status for valid plans. Unsafe/corrupted stored plans must not be returned as trustworthy safe recommendations. Fail predictably; avoid disclosing raw SQL/tracebacks in API errors.
- Maintain `requires_approval=True` even for `NO_ACTION_REQUIRED`/monitor-style plans, unless the existing domain contract explicitly models a distinct non-plan status; avoid a breaking refactor.

## 3. Mandatory tests (focused + regression)

Add targeted tests in `tests/unit/test_containment.py`, relevant persistence repository test modules, and `tests/api/test_containment.py` where practical:

1. Valid/default config passes; explicit `ContainmentConfig(require_approval=False)` is rejected.
2. Valid `ContainmentPlan()` passes; `ContainmentPlan(requires_approval=False)` and `ContainmentPlan(is_executed=True)` are rejected.
3. `model_validate`, JSON round-trip, nested plan reconstruction and assignment of unsafe values fail deterministically; include coercion attempts if applicable.
4. On default and customized *valid* configs, every meaningful `recommend` branch (unknown/missing source, isolated source, low-risk/monitor, narrow action, high-risk isolation) returns safe flags; no new mutations.
5. Existing valid containment plans persist, list and retrieve unchanged with safety flags; API GET endpoints preserve shape.
6. Construct deliberately unsafe/corrupted plans via `model_construct` or controlled test DB edits; demonstrate that repository `save` rejects unsafe state, and stored corrupted `raw_payload` does **not** get silently sanitized and returned as if safe. Test indexed column / raw payload mismatch if in scope.
7. No executable containment API routes added. Confirm `is_executed=False` and `requires_approval=True` across all six attack scenarios, normal operation (where applicable), and 27 evaluation cases where a containment plan exists.
8. Verify no regression of H01 fail-closed detection behavior or Phase 16 atomic persistence.
9. Include at least one attempted mutation after model creation to prevent a bypass through assignment.

**Safety tests must prove that unsafe inputs are rejected, not merely that safe defaults remain safe.**

## 4. Preflight, regression and delivery

1. Inspect `git status` and preserve local changes; only pull latest `main` when safe. Read this full spec; inspect actual paths and relevant test fixtures first. If repository has changed since the baseline commit, reconcile changes rather than overwriting.
2. Record *actual* baseline results or explain inability to run. Implement only H02, with minimal maintainable changes, backward-compatible where safe.
3. Run:
   ```bash
   python -m pytest tests/unit/test_containment.py tests/api/test_containment.py -q
   python -m pytest tests/ -q
   python -m mypy app/ tests/evaluation/
   python -m compileall app/ tests/
   python -m app.simulation.runner --all --json-detail
   python -m app.evaluation.cli --all --json
   ```
   Include persistence-focused tests and any new safety tests. Record actual numbers, errors and warnings. Use the existing `.github/workflows/ci.yml` and verify CI if accessible.
4. Preserve normal behavior: no meaningful change in 27-case classification, attack scenario outputs/risk/containment recommendation decisions, and no relaxation of security policies.
5. Update containment docs and append a concise **H02 verification record** to `docs/NEXT_TASK.md`, but don't start H03. If there are unresolved issues, label H02 BLOCKED / NEEDS REVIEW, not DONE.
6. Commit and push only after verifying tests, suggested message `fix(containment): enforce advisory-only plans across boundaries`. Provide SHA, changed-file list, focus/full test results, mypy and scenario/evaluation outcomes, limitations and any data migration considerations.

## 5. Definition of done

- Cannot create, validate, assign, serialize, persist, read back, or API-return an unsafe containment plan through normal supported paths without a visible validation/data-integrity failure.
- Valid plans still work across simulation, repository and REST API with unchanged advisory-only semantics.
- Existing behavior remains stable under full regression, type checking and reproducible scenario/evaluation runs.
- No live execution functionality; no Phase 17 frontend; no H03 or later hardening changes.
- Antigravity pushes H02 for ChatGPT review; only then will the next issue be queued.

## 6. Subsequent hardening queue — DO NOT IMPLEMENT YET

- **H03:** Multi-source downstream threat analysis instead of selecting just first suspicious source.
- **H04:** Tighten shortcuts in integrated authorization selection for unconfigured expected-target requests.
- **H05:** Transactional security audit on incident lifecycle changes.
- **H06:** Separate trusted historical telemetry replay from untrusted REST ingestion.
- **H07:** API authentication and request abuse controls before any non-local deployment.
- **H08:** SQLite concurrency and SQL-level containment constraints, dependency/Strix assessment, verified CI and backend tag.

**Handoff:** Implement **H02 only**, push verified results, then return to ChatGPT for inspection. Maintain strictly local, synthetic, advisory-only operation.

### H02 Verification Record
- **Focused containment/API/persistence tests (`tests/unit/test_containment.py`, `tests/api/test_containment.py`, `tests/unit/test_persistence.py`)**: 58 passed, 0 failed (1 starlette deprecation warning)
- **Full pytest suite (`tests/`)**: 778 passed, 0 failed, 0 skipped (1 starlette deprecation warning)
- **Type check (`mypy app/ tests/evaluation/`)**: Success: no issues found in 97 source files
- **Bytecode compile (`compileall -q app/ tests/`)**: Exit 0
- **Scenario runner (`python -m app.simulation.runner --all --json-detail`)**: Exit 0
- **Evaluation CLI (`python -m app.evaluation.cli --all --json`)**: Exit 0 (27 cases, TP=13, TN=14, FP=0, FN=0)
- **Data migration / integrity note**: Existing valid stored `containment_plans` rows remain readable. Any historical or externally corrupted row with `is_executed != 0`/`false` or `requires_approval != 1`/`true` in either indexed columns or `raw_payload` now raises `DeserializationError` (HTTP 500 `InternalSerializationError`) instead of being silently sanitized. SQL-level `CHECK` constraints remain deferred to H08.
