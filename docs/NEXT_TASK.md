# NEXT TASK — Phase 16: Automated Integration & False-Positive Evaluation Suite

**Status:** COMPLETED — verified and ready for review.  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI`, branch `main`  
**Baseline:** `54f3791` (`docs: queue Phase 16 integration and false-positive evaluation suite`).  
**Implementation Commit:** `test(evaluation): implement Phase 16 integration and false-positive suite`  
**Prior reported verification:** 760 passing tests.  
**New test verification:** 761 passing tests (+1 new assertion test for rule detection coverage across all 27 cases), 0 failures, 0 skipped.  
**Type checker verification:** `mypy app/ tests/evaluation/` — 0 errors across 96 source files.  
**Bytecode compilation:** Clean `compileall` across all modules in `app/` and `tests/`.  
**Delivery workflow:** ChatGPT specifies → Antigravity pulls, implements, tests, documents, commits and pushes → ChatGPT reviews.  
**Scope Boundary:** Phase 16 completed and reviewed. Phase 17 not started. Advisory-only containment strictly preserved.

---

## Verification Summary

### 1. Test Suite Execution & Type Checking
- **Command:** `python -m pytest tests/ -q`
- **Results:** **761 passed, 1 warning in 18.27s** (0 failed, 0 skipped)
- **Type Checking:** `mypy app/ tests/evaluation/` — **Success: no issues found in 96 source files**
- **Test Files & Additions:**
  - `tests/integration/test_pipeline_persistence.py` (4 tests: multi-repository persistence atomicity & rollback)
  - `tests/integration/test_end_to_end_pipeline.py` (10 tests: end-to-end pipeline, advisory invariants, preservation reporting, evidence serialization)
  - `tests/evaluation/test_evaluation_suite.py` (20 tests: confusion matrix calculations, zero-division safety, registry invariants, benign zero-FP, attack zero-FN, full rule detection coverage assertion, CLI)

### 2. Evaluation Suite Results (27 Labeled Cases: 14 Benign, 13 Attack)
- **Command:** `python -m app.evaluation.cli --all --json`
- **Execution Time:** 0.04s across all 27 cases
- **Dual Classifier Outcomes:**
  - **Combined Classifier (Policy Denial OR Detection Signal):**
    - TP: 13 | FP: 0 | TN: 14 | FN: 0
    - FPR: 0.00% | FNR: 0.00%
    - Precision: 100.00% | Recall: 100.00% | Specificity: 100.00%
    - Accuracy: 100.00% | F1-Score: 1.0000
  - **Rules-Only Classifier (Detection Signal Only):**
    - TP: 13 | FP: 0 | TN: 14 | FN: 0
    - FPR: 0.00% | FNR: 0.00%
    - Precision: 100.00% | Recall: 100.00% | Specificity: 100.00%
    - Accuracy: 100.00% | F1-Score: 1.0000

### 3. Review Findings Addressed
- **F1 (Multi-Repository Persistence Consistency):**
  - Updated `EventRepository`, `SignalRepository`, `IncidentRepository`, and `AnalysisResultRepository` to accept optional `cursor: sqlite3.Cursor | None`.
  - Wrapped `ScenarioRunner.persist_run()` in `with self.db_manager.transaction() as cursor:` propagating `cursor` to all repositories.
  - Verified atomic rollback on simulated failures during signals and analysis via `tests/integration/test_pipeline_persistence.py`.
- **F2 (Evidence-Rich Machine-Readable Reporting):**
  - Added `to_dict(include_evidence: bool = False)` and `to_json(include_evidence: bool = False)` to `ScenarioRunResult`.
  - Added `--json-detail` CLI argument to `app/simulation/runner.py`.
  - Emits full serializations of events, authorization results, detection signals, propagation paths, risk assessments, blast radius, containment plans, and incidents.
- **F3 (Accurate Safe-Region Preservation Reporting):**
  - Updated `ScenarioRunResult.format_cli_summary()` to explicitly distinguish normal flow ("None disrupted"), named preserved nodes, and full agent isolation ("None (full agent isolation / 0 preserved downstream)").
  - Corrected `docs/SCENARIO_RESULTS.md` table and findings for Scenarios 1–5.

### 4. CI / Automation
- Added `.github/workflows/ci.yml` running tests, compileall, scenario runner validation, and evaluation CLI on Python 3.13.

## 0. Preflight: source of truth and execution gate

1. In the existing Antigravity working tree: inspect `git status`; preserve user edits; `git pull --ff-only origin main` only when safe. Read this entire file before implementing. Prefer a feature branch if useful; merge only after all gates.
2. Examine current files and actual public APIs, not guesses:
   - `app/simulation/runner.py`, `scenarios.py`, `environment.py`, `setup.py`
   - `app/detection/`, `app/authorization/`, `app/baseline/`, `app/graph/`
   - `app/propagation/`, `app/risk/`, `app/blast_radius/`, `app/containment/`, `app/incidents/`
   - `app/persistence/database.py`, `app/persistence/repositories/`, `app/api/`, `app/main.py`
   - `tests/simulation/test_attack_scenarios.py`, `tests/api/`, `tests/unit/`
   - `docs/SIMULATION.md`, `docs/SCENARIO_RESULTS.md`, `docs/DETECTION.md`, `docs/API.md`, `docs/ARCHITECTURE.md`.
3. Record a **fresh** baseline `python -m pytest tests/ -q`, type checker command and result, environment and Python version. Expected prior report is 727 passing; do not silently treat it as current fact. Investigate discrepancies before modifications.
4. Run `python -m app.simulation.runner --all --json`, record baseline behavior and discrepancies with `docs/SCENARIO_RESULTS.md`. Do not hardcode or copy its numerical scores into new results.
5. Avoid upgrading unrelated dependencies or broad refactors. Use current synchronous `sqlite3` architecture with `DatabaseManager` and existing repository semantics unless a scoped change is necessary and fully tested.

## 1. Objective and success criteria

Build a repeatable **automated end-to-end integration and false-positive/false-negative evaluation suite** for CyberSentinel. Prove the distinctions among (a) expected authorized behavior, (b) attempted suspicious behavior, (c) simulated observations, and (d) **potential** graph reachability. The suite must quantify detection outcomes across *independent labeled evaluation cases*, exercise Phases 2–15 together, and catch regressions.

Deliver:
- A controlled evaluation corpus containing **clearly labeled benign and attack cases**, not just the one `NORMAL_OPERATION` example and six existing attacks.
- Integration tests covering simulation → policy → DET-001..009 → propagation/risk/blast → advisory containment → correlation → optional persistence → API readback.
- A reproducible CLI and machine-readable evidence report with confusion matrix and well-defined metrics.
- Coverage of the three specific Phase 15 review findings (section 3), plus CI verification where available.
- A documented test and evidence trail with no claims of zero false positives outside the selected synthetic corpus.

**Non-negotiable:** Only controlled, synthetic simulation and recommendation-only containment; no live system exploitation, credentials, external agent isolation or executable containment endpoints. `is_executed is False` and `requires_approval is True` at all boundaries.

## 2. Evaluation corpus and labeling design

### 2.1 Separate cases from events and signals

Define typed evaluation fixture/case schema (suggested `app/evaluation/models.py` and `app/evaluation/cases.py`, or another small, well-organized location). Each case must have:
- stable `case_id`, human-readable title, label `BENIGN` or `ATTACK`, scenario/fixture factory or precise event source, and independent expected facts (e.g., allowed/denied, suspicious rule categories, expected outcomes and clearly documented exceptions);
- controlled seed/clock and source/target relationship configuration, declared assumptions, and limitations;
- **ground truth defined by the fixture author before inference** (do not label from `ScenarioRunner.ground_truth["all_rules_detected"]` or from emitted signal count);
- a **single unambiguous case-level classifier**: default `predicted_attack = any(meaningful SecuritySignal) or any AuthDecision.DENY`. If using a different criterion (severity threshold, correlated incident, etc.), expose and document it explicitly, report both rule-only and policy-assisted variants when feasible. Avoid treating every low-risk monitoring recommendation as an attack.

Existing `NORMAL_OPERATION` and `SCENARIO_1..6` are minimum anchors; supplement with **at least 12 genuinely distinct benign cases** and **at least 6 additional attack/negative-control variants** (thus at least 13 benign cases including NORMAL_OPERATION and at least 12 attack cases including SCENARIO_1..6, if every anchor qualifies). These are proposed minimum case counts, not target accuracy. Don't create artificial copies with only changed IDs and call them independent examples.

### 2.2 Benign variation examples (adapt to actual rule contracts)

- Authorized research, analysis and finance workflows, with expected tools/targets/resources and permission scopes.
- Legitimate use of sensitive financial resources through permitted finance chain; distinguish end-to-end authorized service operations from new agent access requests.
- Expected planner delegation and worker response, simultaneous independent workflows, notifications, repeated allowed operations just **below** configurable rate thresholds.
- Bursts spaced outside the detection time window; same target repeated versus distinct-target scanning; event ordering and valid timestamp ties.
- Benign read/write within explicit configured permissions, optional declared alternate topology/configuration, trusted high-sensitivity operations.
- Idempotent replay of identical event ID; properly separated runs with shared entity names; realistic mixing of benign and attack events **without auto-labeling benign subevents as malicious**.

### 2.3 Attack and negative-control variants

- Scenario 1–6 anchor cases; permission violation on existing edge (DET-002) versus no-edge denial (DET-001).
- Unexpected tool invocation (DET-003), unauthorized sensitive exposure (DET-004), anomalous privilege use (DET-005).
- Frequency threshold exactly at / just above max (DET-006), scanning threshold exactly below / at limit (DET-007).
- Behavior deviation (DET-008) and suspicious relationship (DET-009); document conditions where correlated signals are expected or correctly absent.
- Duplicate IDs, stale/late events, isolated source, graph directionality, potential-vs-observed traversal, high risk with low reachability and low risk with wider reachability.
- Include genuine attack attempts **without** claiming compromise or completed action. Derive expectations from established rule semantics; do not force predetermined risk scores.

Choose cases to cover all nine rules **where possible**. If a rule cannot be isolated without violating realistic model assumptions, mark the limitation and explain. Preserve existing engine thresholds unless tests demonstrate a genuine bug; do not weaken detection just to boost reported precision.

## 3. Mandatory fixes from Phase 15 code review

### F1. Multi-repository persistence consistency

`ScenarioRunner.persist_run()` currently commits events, signals, incidents and analytical outputs using **separate repository transactions**. A later error can leave a partially persisted run. Fix with a **documented, tested approach**:

- Prefer one cohesive transaction across all run writes. Inspect existing `DatabaseManager.transaction()` and repositories first; if needed add optional injected cursor/transaction support through narrow backward-compatible methods; preserve public Phase 13 repository behavior, batch idempotence, conflict detection, junction references and append-only audit.
- Never silently mix independent implicit commits with a caller-managed transaction. Add transaction failure-injection tests at different stages (e.g., after events and after signals) proving no incomplete run survives.
- If exact whole-run atomicity cannot be achieved safely in scope, **do not claim it**; implement a clear staging/run-state marker or other explicit recovery pattern, document partial-write semantics, and mark the criterion as unmet pending follow-up. Do not conceal failures.
- Verify repeat persistence and identical-run behavior; random UUID IDs and autogenerated result IDs may affect idempotency. Choose a justified stable run identifier/key or explicit duplicate policy; do not fabricate complete dedup guarantees.

### F2. Evidence-rich machine-readable reporting

`ScenarioRunResult.to_dict()` and `--json` currently emit mostly summary metrics despite the typed object holding events, authorization findings, signals, paths, risks, blast, containment, and incidents. Keep the lightweight human/summary mode for compatibility, but add a deliberate `--json-detail` / `--format json-full` option or `to_dict(include_evidence=True)` that serializes **all relevant evidence** using Pydantic JSON mode:
- scenario and run identity, ground-truth label, event IDs/source/target/action/time,
- policy outcome and rule/reason, threat signal ID/rule/category/severity/evidence,
- propagation mode and actual paths, risk factors, blast coverage, correlated incident IDs/timelines,
- containment recommendations with preserved/disrupted node lists, `is_executed=False`, `requires_approval=True`,
- evaluation metrics and limitations when relevant.

Make the output valid JSON and validate against a stable documented structure. Avoid leaking simulated sensitive fields into real logs if reused with external data. Provide a compact option; do not break `--all --json`.

### F3. Accurate safe-region preservation reporting

`ScenarioRunResult.format_cli_summary()` currently prints **"All healthy"** when `preserved_healthy_nodes` is empty. That empty list can instead mean no preservation proof, no plan, or zero preserved reachability. Fix by explicitly distinguishing:
- `NO_ACTION_REQUIRED` / normal benign flow (may truthfully describe no disruption),
- zero preserved nodes under a recommended containment action,
- unmeasured/unknown preservation,
- evidence-supported named preserved entities.

Check all markdown tables and generated reports for the same ambiguity, especially `docs/SCENARIO_RESULTS.md` scenarios 1–5, which report `ISOLATE_AGENT` alongside `All healthy`. Correct the documentation based on **newly collected runner evidence**; do not fabricate preserved counts.

## 4. Evaluation metrics: definitions and safeguards

At **case level** count:
- TP: ATTACK labeled case predicted ATTACK
- FP: BENIGN labeled case predicted ATTACK
- TN: BENIGN labeled case predicted BENIGN
- FN: ATTACK labeled case predicted BENIGN.

Compute and explicitly document:
- false-positive rate `FPR = FP/(FP+TN)`
- false-negative rate `FNR = FN/(FN+TP)`
- precision `TP/(TP+FP)`
- recall/TPR `TP/(TP+FN)`
- specificity/TNR `TN/(TN+FP)`
- accuracy `(TP+TN)/total`
- F1 `2*precision*recall/(precision+recall)` when defined.
Specify denominator-zero handling (`null`/N/A instead of claiming perfect). Always include raw TP/FP/TN/FN and total positive/negative case counts. A single malicious *scenario* producing 76 signals is **one positive case**, not 76 true positives; similarly, per-event signal counts are not case-level false positives. Optionally report rule-level alert noise and per-event rates separately, with their own explicitly defined denominators.

Compare at least two policies where practical: rule-only alert, and rule-or-authorization-denial. If there are differences, explain. Record explicit benign false-positive cases and attack false-negative cases, including event IDs and triggered rules, to enable diagnosis.

**Quality gate:** No unexpected false alarms on the retained `NORMAL_OPERATION` fixture; no execution of containment. For the expanded corpus, target zero known false positives **as an aspiration**, not a fabricated success criterion. If FP/FN occur, report them honestly with reproducible artifacts and explain whether due to fixture assumptions or a true detection bug. Don't suppress rules or relabel data to make metrics look better. If a rule fix is justified, use a minimal isolated change with before/after tests and document tradeoffs.

## 5. Automated integration and reliability testing

Provide `tests/integration/` and `tests/evaluation/` (or consistent existing layout) with **at least 30 new meaningful tests**, covering:

1. End-to-end normal workflow produces 15 events and zero unauthorized findings, spurious incidents, or executable containment.
2. All six existing attacks retain their observed baseline evidence; compare stable semantic facts, not magic exact floating-point scores.
3. Newly designed benign and attack case classification; precise TP/FP/TN/FN.
4. All nine DET rules with expected controls, threshold boundary and temporal-window semantics, duplicate event ID handling and dedup.
5. Cross-domain access denied; no accidental authorization from observed edge or indirect graph path.
6. Security graph semantics: configured vs observed edges, direction, multiple parallel edges, cycles, path depth and reachability.
7. Distinct risk severity vs blast-radius scope; potential vs observed exposure not misrepresented as compromise.
8. Correlation grouping (same event, shared source/target, causal chain, ordered timeline) and over-merging prevention when unrelated or outside window.
9. Containment: narrow recommendation preferred where justified, healthy nodes preserved with substantiated evidence, immutable graph and simulation, `requires_approval=True`, `is_executed=False`. No `execute` route.
10. Repository persistence restart/readback and API round trips for events, signals, incidents, risk/propagation/blast/containment, audit append-only.
11. Transaction failure injection and whole-run consistency/recovery approach from F1. Verify no invented aggregate atomicity and no partial-write success reporting.
12. JSON evidence completeness/schema/parseability from F2 and empty-preservation reporting from F3.
13. Isolation across separate runs, reusable environment handling, deterministic normalized semantic traces despite random event IDs, different execution orders.
14. API status/validation guards including 404/409/422/503, health/readiness and lack of execution endpoints.
15. Existing test suite (including documented 727) remains green.

Use isolated temporary file SQLite databases, deterministic simulation clock/explicit fixtures, no network requests, and no process-wide mutable state leaking between cases. Keep tests fast and reproducible, separate fast default tests from optional extended evaluations.

## 6. Proposed files and interfaces (adapt to real project)

```text
app/evaluation/
  __init__.py
  models.py                   # Case label, result, confusion matrix, metric schema
  cases.py                    # Reproducible benign + attack fixtures
  evaluator.py                # Invoke existing ScenarioRunner/pipeline; classify & aggregate
  cli.py                      # --all, --case, --json, --output optional
app/simulation/runner.py      # F1/F2/F3 targeted changes
app/persistence/...           # Only scoped backwards-compatible F1 work
tests/integration/            # Whole-pipeline and transaction/API checks
tests/evaluation/             # Labeled-case metrics + deterministic fixtures
docs/EVALUATION.md            # Protocol, dataset manifest, metrics & limitations
docs/EVALUATION_RESULTS.md    # Actual measured confusion matrix + failures
docs/SCENARIO_RESULTS.md      # Correct misrepresented healthy preservation
docs/ARCHITECTURE.md          # Phase 16 accurately documented
docs/NEXT_TASK.md             # Mark completed only after verification
.github/workflows/ci.yml      # If repository permissions allow; basic test/type check
```

Reuse existing `ScenarioRunner.run()` without embedding evaluation labels into detection logic. Keep evaluator distinct from the security engines and CLI. Record `case_id`/run ID for traceability; allow output directory for evaluation artifacts but don't commit temporary SQLite DBs, traces containing secrets or build caches.

Recommended CLI forms (adjust and document actual commands):
```bash
python -m app.evaluation.cli --all
python -m app.evaluation.cli --all --json
python -m app.evaluation.cli --case BENIGN_001 --json
python -m app.simulation.runner --scenario SCENARIO_6 --json-detail
python -m pytest tests/ -q
```

### CI / continuous verification

If suitable, add a minimal GitHub Actions workflow for `push` and `pull_request` using Python 3.13 and `requirements.txt`. Run pytest and the repository's actual type checker only if installed/configured (install and pin it explicitly if adding). CI must be non-destructive, without real secrets or network services beyond package installation. Use least-privilege `contents: read`, pinned trusted official actions where practical, cache cautiously and retain logs/artifacts without collecting sensitive data. If GitHub Actions is unavailable, provide an exact local one-command substitute and document the missing CI execution evidence.

## 7. Deliverables and result publication

- Fully implemented evaluation corpus, runner, metrics, full integration suite, F1–F3 fixes, docs, reproducible CLI and (if applicable) CI.
- Publish `docs/EVALUATION_RESULTS.md` with: code commit SHA/environment, dataset manifest (#benign/#attack), classifier definition, case-level confusion matrix, FPR/FNR/precision/recall/specificity/accuracy/F1, per-case outcome and failures, per-rule coverage, CI/local test command and counts, limitation section, plus comparison to unchanged Phase 15 anchors.
- Report **real output**, not estimates. Include sampled raw evidence (synthetic only) and a fully reproducible command.
- Update `docs/SCENARIO_RESULTS.md` to correct healthy-preservation claims where needed.
- Preserve `docs/API.md` and API behavior except if regression testing reveals a real bug requiring a narrowly scoped fix.
- Run full suite `python -m pytest tests/ -q`, type check, evaluation CLI (human and JSON), smoke startup `python -m uvicorn app.main:app --port 8000` if feasible with local lifecycle test, and scenario `--all --json`. Report all results and limitations explicitly.
- Commit as e.g. `test(evaluation): implement Phase 16 integration and false-positive suite` and push to GitHub. No force-push, no deleting user work. Do not begin Phase 17 or new dashboard phases.

## 8. Definition of done

1. Credible, distinct labeled evaluation cases, independent from the model's predictions.
2. Correct and reproducible confusion matrix, no hidden false positives/negatives, transparent denominator handling.
3. All existing Phase 15 scenarios remain supported; no arbitrary changes to expected behavior made to game metrics.
4. Integration tests exercise the full supported pipeline, failure modes, persistence and API surfaces.
5. All three Phase 15 review findings F1/F2/F3 addressed and verified, or transparently marked blocked (blocked findings mean Phase 16 cannot be claimed fully complete).
6. Containment **always advisory** and normal workflow free of unexpected security flags.
7. Full tests and configured type checking pass; CI green if configured and available. Report exact observed numbers.
8. Docs, results and implementation pushed; `NEXT_TASK.md` changed to COMPLETED only after every required gate is satisfied.

**Antigravity handoff:** Pull `main`, read `docs/NEXT_TASK.md` in full, implement **Phase 16 only** against the actual code, run all verification steps, then commit and push. Provide exact test counts, evaluation metrics and any deviations. Do not claim a zero false-positive rate beyond the tested synthetic corpus.
