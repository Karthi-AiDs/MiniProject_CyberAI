# NEXT TASK — Backend Hardening H01: Make Detection-Rule Failures Visible and Fail Closed

**Status:** COMPLETED (H01 verified locally and pushed for review).  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI` (`main`)  
**Baseline code reviewed:** `e46d1afacf6d46a43010b4902b91e20e47f37fea` (Phase 16 review fixes).  
**Reported baseline:** 761 passing tests and clean mypy over 96 files (reported in repo, not independently rerun by ChatGPT).  
**Scope:** H01 **only**. No frontend, no Strix yet, no sweeping refactor. Do not fix H02 or later findings in this task unless a directly related dependency requires a narrowly scoped change.

## 1. Concrete confirmed issue

`app/detection/engine.py`, currently in `DetectionEngine.evaluate_event()`:

```python
for rule_id in sorted(self._rules.keys()):
    if not self.is_rule_enabled(rule_id):
        continue
    rule = self._rules[rule_id]
    try:
        rule_signals = rule.evaluate(event, context)
        event_signals.extend(rule_signals)
    except Exception as ex:
        # Log or handle unexpected rule exceptions without crashing entire engine
        continue
```

A rule exception is silently discarded and the event may be marked processed/cached with incomplete signals. More seriously, `_seen_events.add(event.event_id)` occurs **before** rules execute, so retrying the same event ID after the transient failure may return a cached partial result, not rerun the failed rule. That is unacceptable as a security-engine completeness guarantee.

## 2. Required behavior — recommended approach

Choose **fail-closed, explicit exception propagation** for the synchronous detection engine by default. Preserve deterministic results, all existing rule semantics and deduplication on *successful* evaluations.

- Introduce a small typed `DetectionRuleExecutionError` domain exception (in an appropriate existing detection/errors or common/errors module) carrying non-sensitive `event_id`, `rule_id` and an appropriate generic message; chain the original exception for diagnostics. Avoid exposing arbitrary raw exception contents in untrusted API responses or JSON reports.
- On any unexpected enabled-rule exception: log a structured failure (`event_id`, `rule_id`, error type), **propagate** the typed failure, and do **not** return partial signals as if evaluation succeeded. Do not silently convert the failure into a security signal labeled as an actual attack.
- Mark `event_id` seen and cache its generated signals **only after all enabled rules succeed**. Ensure a failed first attempt cannot return an empty/partial cached result on retry. Maintain consistent event history on failure (rollback the candidate event from `_event_history`, or otherwise guarantee retries cannot double-count frequency or scanning windows); ensure already-successful previous events remain intact.
- Consider side effects inside custom rules and monitor consumer callbacks: inspect `app/detection/rules.py` and `app/monitoring/` to decide whether retry after a rule failure is safe or whether the engine needs explicit reset/recovery. Do not claim atomic rollback of arbitrary third-party rule state without evidence. If consumer dispatch currently catches callback exceptions, ensure the failure is recorded/observable and is not misreported as complete analysis.
- Propagate a transparent *analysis-incomplete* outcome through `ScenarioRunner` and `EvaluationEngine` (or fail the whole run with the typed exception). A scenario containing a rule error MUST NOT be counted as benign/true negative/fully evaluated. The evaluation CLI should exit nonzero on unhandled security analysis failure; CI should fail.
- Preserve APIs: `evaluate_event`, `evaluate_events`, `on_event`, `__call__`, rule registration, enable/disable, dedup and reset. If a public contract changes, document it and update callers/tests deliberately.
- Keep security distinctions intact: rule evaluation failure ≠ confirmed attack; potential graph path ≠ confirmed compromise; no containment is ever executed.
- Do not add broad `except Exception: pass` branches elsewhere or leak tracebacks into HTTP responses.

## 3. Focused tests — mandatory

Add meaningful tests in `tests/unit/test_detection.py` and, if appropriate, `tests/integration/` for:

1. Inject a synthetic `BaseDetectionRule` whose `evaluate()` raises `RuntimeError`; assert a specific, observable `DetectionRuleExecutionError` with affected event and rule identity.
2. Prove that no partially evaluated event is added to the completed-event cache and no partial success is returned when a later rule fails.
3. After fixing/replacing the failing synthetic rule (or retrying under a supported recovery contract), confirm the **same event ID** is evaluated correctly and yields expected signals; ensure frequency-window history counts it at most once. If retry cannot be supported safely, explicitly require reset and test that blocked/incomplete status remains distinguishable.
4. Successful earlier events/signals are retained on a later event's failure; no duplicate alert emission or history corruption.
5. All nine default rules still produce expected outputs in their existing unit fixtures; NORMAL_OPERATION remains clean.
6. Existing six attack scenarios, 27-case evaluation (including all `expected_rules_detected` assertions), dual-classifier confusion matrix and advisory-only containment remain unchanged for successful runs.
7. Test batch behavior: if event N fails, processing stops and a false 'complete batch' result cannot be emitted.
8. Test monitor consumer path or document/test intentional error boundary: a caller can determine that security analysis failed, rather than silently treating the event as fully analyzed.
9. Ensure error metadata used in logs/messages is bounded and does not disclose credentials, arbitrary payloads or sensitive parameters.

Use `pytest` synthetic rules/mocks, no external systems or real attacks.

## 4. Verification gate

1. Inspect a clean working tree and pull latest `main`; preserve local edits. Record baseline: `python -m pytest tests/ -q` and `python -m mypy app/ tests/evaluation/`. Review `tests/unit/test_detection.py` and `app/monitoring/` before coding.
2. Implement the smallest maintainable H01 changes. Avoid modifying unrelated authorization thresholds, rule conditions, risk scoring, persistence schema, FastAPI routes, or evaluation labels.
3. Run focused detection tests, the *full* pytest suite, mypy, all six scenarios plus NORMAL_OPERATION and evaluation CLI. Use these commands:
   ```bash
   python -m pytest tests/unit/test_detection.py -q
   python -m pytest tests/ -q
   python -m mypy app/ tests/evaluation/
   python -m app.simulation.runner --all --json-detail
   python -m app.evaluation.cli --all --json
   ```
4. Confirm the project-reported Phase 16 baseline still holds under normal conditions (27 synthetic cases, 14 benign / 13 attack). Do not claim general zero false-positive behavior.
5. Update `docs/DETECTION.md`, optionally `docs/ARCHITECTURE.md` and this file with exact failure/retry contract and observed test counts; state what happened to the monitor consumer behavior.
6. Commit as `fix(detection): surface rule failures and preserve evaluation integrity`, push for ChatGPT review. **Do not begin H02**. Provide changed-file list, commit SHA, focused/full test counts, static type check, scenario/evaluation output, notes about retry/monitor failure semantics.

## 5. Definition of done

- A failing rule is never silently skipped or represented as a clean/deterministically completed evaluation.
- A failed event ID is not permanently cached as a successful evaluation.
- Failed-event history and retry semantics are explicit, deterministic and tested.
- Batch, runner and evaluation CLI cannot misreport incomplete security analysis as a normal successful result.
- Existing detection, integration, persistence, API and advisory-only containment guarantees remain intact.
- Clean local regression and type-check evidence is reported; CI green if available.
- H01 code pushed for review and this specification marked completed only after Antigravity verifies actual outcomes.

## 6. Remaining hardening queue (NOT in scope)

- **H02:** Containment approval invariant at config/model/engine boundaries.
- **H03:** Single-source limitation in downstream multi-agent analysis.
- **H04:** Authorization selection shortcuts for unconfigured expected-target requests.
- **H05:** Atomic audit recording for incident status changes.
- **H06:** Untrusted caller-supplied event status/timestamp versus trusted replay.
- **H07:** API authentication and request-rate/size controls for any non-local deployment.
- **H08:** SQLite concurrency, schema-level containment guards, dependency and Strix security validation, clean CI acceptance and backend tag.

**Antigravity handoff:** Pull main and implement **H01 only**, with regression evidence and a commit. We will audit the result before assigning H02. No frontend work yet.

### H01 Verification Record
- **Focused detection tests (`tests/unit/test_detection.py`)**: 46 passed, 0 failed
- **Full pytest suite (`tests/`)**: 772 passed, 0 failed, 0 skipped
- **Type check (`mypy app/ tests/evaluation/`)**: Success: no issues found in 97 source files
- **Scenario runner (`python -m app.simulation.runner --all --json-detail`)**: Exit 0 (all 6 attack scenarios + NORMAL_OPERATION)
- **Evaluation CLI (`python -m app.evaluation.cli --all --json`)**: Exit 0 (27 cases: 13 TP, 14 TN, 0 FP, 0 FN for both Combined and Rules-Only classifiers)
- **Monitor consumer & retry semantics**: `DetectionEngine` rolls back `_event_history` on rule failure and only marks `_seen_events` / commits signals after all enabled rules succeed, so retries of the same `event_id` succeed without double-counting. `EventIngestion` / `RuntimeMonitor` dispatches consumers synchronously and propagates `DetectionRuleExecutionError` to the caller.
