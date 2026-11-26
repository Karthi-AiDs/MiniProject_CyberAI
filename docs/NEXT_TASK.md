# NEXT TASK — Backend Hardening H04: Close Integrated Authorization-Selection Gaps

**Status:** COMPLETED (H04 verified locally and pushed for review).  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI`, branch `main`.  
**Code baseline:** `a10b7a8f1634a13e2802b9c1751ac9943477a041` (H03 signal/event attribution correction).  
**Previous project-reported baseline:** 786 passing tests, mypy clean across 98 source files, 27 evaluation cases TP=13/TN=14/FP=0/FN=0. **IMPORTANT:** those results predate the focused H03 correction; re-run and report fresh baseline before working. No verified CI PASS has been independently observed.  
**Protocol:** One issue at a time. ChatGPT writes spec → Antigravity implements and tests → pushes → ChatGPT reviews. Do not begin H05 or Phase 17.

## 1. Confirmed defect — integration bypass, NOT standalone AuthorizationService flaw

In `app/simulation/runner.py`, `should_evaluate_authorization()` around lines 204–243 decides which events get an `AuthorizationService.authorize()` decision. `app/evaluation/evaluator.py` imports the same selector and uses it before detection.

Current logic returns False for:
- Non-agent sources (intended to avoid treating internal tool/service hops as a new agent authorization request).
- Agent `MESSAGE` replies along a reversed configured `DELEGATES_TO` relationship (intended normal response traffic).
- **ANY agent-sourced event** to a target without a configured direct relationship, if the target appears in that agent's behavior baseline's expected targets and target sensitivity is below 50; this branch **does not check action/permission, event context, target node type, or an explicit policy grant**.

This third shortcut incorrectly conflates **behavioral normality with authorization**. A baseline expected target is not automatically a configured permission. In a realistic synthetic case, an agent could issue `WRITE`, `DELETE`, `EXECUTE` or a privileged operation to a low-sensitivity expected target with no configured relationship; the integrated pipeline could skip R-005/R-009 authorization denial. Detection fallbacks may also treat an expected target as benign, making this a potential missed alert. **The standalone `AuthorizationService.authorize()` already enforces relationship/permission checks when called**; do not weaken or rewrite the service to solve a caller selection bug.

## 2. Required invariant and design

- Every agent-originated action that represents a **new access request** MUST be evaluated by `AuthorizationService` regardless of expected-target baseline membership or low resource sensitivity. No blanket baseline-based exemption.
- Baseline is for behavior/false-positive control, **not** an authorization grant. The configured relationship graph and explicit permission policy remain authoritative, and observed interactions must not confer policy permissions.
- Preserve legitimate **non-request telemetry** exemptions where justified (e.g. tool/service internal hops, established delegation reply messages). Exemptions must be narrowly defined and independently demonstrated. A bare `MESSAGE` action to a target must not count as a reply without reverse delegation evidence.
- Prefer the simplest safe correction: remove the no-relationship/expected-target/low-sensitivity shortcut, then inspect canonical normal-operation events and handle any legitimate telemetry exceptions with explicit provenance/context semantics rather than permissive blanket target matching. If a narrow allowlist or explicit response-type model is essential, document and test each exception; never use target sensitivity or baseline membership alone to skip checks.
- Keep the authorization selector deterministic and side-effect free. Do not create configured relationships just to silence tests or relabel denied attacks as normal. Do not globally change detection rules (DET-001..009) or AuthorizationService R-001..R-010 semantics unless proven necessary and reviewed.
- Preserve the pre-observation ordering: authorization and detection occur on configured graph BEFORE `graph.observe_event()`, so observed edges cannot launder unauthorized interactions into permission grants.
- Preserve H01 fail-closed detection, H02 advisory-only containment, H03 per-source attribution and atomic SQLite persistence. `POTENTIAL` propagation remains reachability-only, not confirmed compromise.

## 3. Mandatory focused tests (exercise REAL integrated pipeline)

Add tests in `tests/integration/` and targeted selector unit tests (use a new dedicated file if appropriate). Include the following:

1. **Core regression:** craft an agent→baseline-expected low-sensitivity target with **no configured relationship**, action `WRITE` or `DELETE`. Assert `should_evaluate_authorization(...) is True`, that the actual `ScenarioRunner.run_events(...)` invokes authorization, produces `DENY` with correct R-005 or R-009 depending on graph reachability, and the denial is present in output. Verify `EvaluationEngine.evaluate_case` uses the same selector and does not silently skip it. Do not only assert a mocked method was called.
2. Test `READ` or `MESSAGE` to that same baseline-expected low-sensitivity target without a relationship: **baseline familiarity alone cannot create an ALLOW**. If a documented explicit non-request response exemption applies, test it under explicit provenance, not bare action/target.
3. Test normal direct configured relations with granted permissions (ALLOW), ungranted permissions (R-007 DENY), disabled relationship (R-006 DENY), inactive nodes (R-003/R-004) and indirect path without explicit policy (R-009) as applicable; ensure selector does not skip these.
4. Test legitimate agent delegation reply over reverse `DELEGATES_TO` for `MESSAGE` (only narrowly scoped response direction), and a superficially similar `MESSAGE` without reverse delegation (must be evaluated). Test `WRITE` or `DELETE` in reverse delegation direction (must be evaluated).
5. Tool/service/resource-originated observed hops remain telemetry rather than new agent access requests when appropriate; test behavior without implying those hops are automatically authorized.
6. Deliberately mix malicious and benign events in one **synthetic custom** `ScenarioRunner.run_events` stream and verify policy decisions, DET signals, source analyses and incident correlation receive correct events/denials; no silent false benign classification of unauthorized actions.
7. Prove graph observation order does not grant permissions to later requests or retroactively change decisions. Demonstrate behavior for observed-only edge without configured relationship.
8. Confirm all six canonical attack scenarios and `NORMAL_OPERATION` run. Reconcile changed expected benign outcomes carefully; if stricter policy flags existing so-called benign telemetry, diagnose which events represent actual access requests vs exempt responses. Do not modify ground-truth expectations just to force 0 FP.
9. Re-run Phase 16 27-case evaluation and verify expected-rule coverage, normal-operation false-positive controls, and classification. If semantics legitimately change any metrics, explain exact case IDs, policy rules and why; do not claim perfect accuracy unless reproduced.
10. Regression against H03 multi-source test including contradictory signal-to-event source quarantine, H02 unsafe containment-plan rejection, and H01 detector exception propagation.

**Important:** Event `status=ALLOWED` or `DENIED` in synthetic telemetry is NOT a replacement for a computed policy decision. Tests must inspect actual `AuthorizationResult` objects.

## 4. Acceptance and failure behavior

- The selector must NOT skip a real agent request solely because a target is baseline expected/low sensitivity.
- Every actual policy denial is made observable to detection and downstream risk/incident logic, with consistent source identity and no false clean report.
- Legitimate known response/telemetry categories remain handled narrowly without inventing policy privileges; document exact exclusions.
- Do not alter token-based API authentication, live ingestion endpoint semantics, or authorization enforcement for REST routes here — those are later H06/H07 tasks.
- Keep the existing public `ScenarioRunner`, `EvaluationEngine`, result serialization and CLI interfaces unchanged except for unavoidable, documented behavior changes.
- Preserve all advisory-only plans; no execution endpoints or real system actions.

## 5. Verification commands and handoff

1. Inspect `git status` and protect local work. Read this spec and actual code paths, scenario fixtures, `docs/AUTHORIZATION.md`, `docs/DETECTION.md`, and unit/integration tests. Only pull latest main when working tree is clean. Report a fresh pre-change test baseline, including **post-H03-correction** state.
2. Implement the smallest H04 fix and add the tests above.
3. Run and record:
   ```bash
   python -m pytest tests/unit/test_authorization.py -q
   python -m pytest tests/integration/ -q
   python -m pytest tests/evaluation/ -q
   python -m pytest tests/ -q
   python -m mypy app/ tests/evaluation/
   python -m compileall app/ tests/
   python -m app.simulation.runner --all --json-detail
   python -m app.evaluation.cli --all --json
   ```
4. If tests fail, investigate genuine policy/telemetry semantics; do not patch in arbitrary bypasses or make expectations conform blindly. Capture affected case names and explain with evidence.
5. Update authoritative `docs/AUTHORIZATION.md` (or actual existing equivalent), `docs/SIMULATION.md`, and this task's verification record. Distinguish *no auth decision because not an access request* from *explicit ALLOW* and *explicit DENY*.
6. Commit with suggested message `fix(authorization): enforce policy evaluation for agent access requests`, push for ChatGPT review, provide commit SHA, changed files, real focused/full test counts, mypy and scenario/evaluation results. **Do not start H05 or frontend.**

## 6. Definition of done

- No blanket baseline/low-sensitivity exclusion can suppress authorization checks for agent access requests.
- Synthetic integrated test demonstrates correct R-005 or R-009 denial in the formerly bypassed case, with downstream evidence not silently lost.
- Narrow non-request response/telemetry exceptions remain defensible and tested.
- H01/H02/H03 regressions green; six attacks, NORMAL_OPERATION, 27-case evaluation documented truthfully.
- Fresh results available after latest H03 commit; no unverified CI success claim.
- H04 commit pushed for read-only review and no unrelated changes.

## 7. Future tasks (NOT in scope)

**H05:** transactional audit logging for incident status changes.  
**H06:** separate trusted event replay from untrusted API ingestion.  
**H07:** API authentication and resource-abuse controls before exposure.  
**H08:** SQLite concurrency, SQL-level containment constraints, dependency/controlled Strix assessment, CI gate and backend version freeze.

**Antigravity handoff:** Implement **H04 ONLY**, report evidence, push, then stop for ChatGPT review. Backend hardening first; Phase 17 frontend later.

### H04 Verification Record
- **Pre-H04 baseline (post-H03-correction)**: `tests/unit/test_authorization.py`, `tests/integration/`, `tests/evaluation/` — 78 passed; `mypy app/ tests/evaluation/` — 0 issues in 98 files.
- **Post-H04 focused tests (`tests/unit/test_authorization.py`, `tests/integration/`, `tests/evaluation/`)**: 84 passed, 0 failed
- **Full pytest suite (`tests/ -q`)**: 793 passed, 0 failed, 0 skipped (1 Starlette `BlockingPortal` deprecation warning)
- **Type check (`mypy app/ tests/evaluation/`)**: Success: no issues found in 98 source files
- **Bytecode compile (`compileall -q app/ tests/`)**: Exit 0
- **Scenario runner (`python -m app.simulation.runner --all --json-detail`)**: Exit 0 (all 6 attack scenarios + `NORMAL_OPERATION`)
- **Evaluation CLI (`python -m app.evaluation.cli --all --json`)**: Exit 0 (27 cases: TP=13, TN=14, FP=0, FN=0)
