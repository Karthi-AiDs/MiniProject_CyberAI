# NEXT TASK — Backend Hardening H03: Correct Multi-Source Threat Analysis and Evidence Attribution

**Status:** COMPLETED (H03 verified locally and pushed for review).  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI`, `main`.  
**Baseline:** `f6f510952b5a4b3dd3ff4eb42b3caa1a4326a3c9` (H02 advisory-only containment hardening).  
**Baseline test evidence:** 778 passing tests, 58 focused containment/API/persistence tests, mypy clean across 97 source files, 7 simulated scenarios successful, evaluation 27 synthetic cases TP 13/TN 14/FP 0/FN 0, *as reported by the prior Antigravity agent; reproduce rather than assume*.  
**Workflow:** ChatGPT specifies one task → Antigravity implements/tests/commits/pushes → ChatGPT reviews. **Do not start H04, frontend, or Strix.**

## 1. Verified design defect and scope

`app/simulation/runner.py`, currently around lines 310–375, gathers all detection signals and policy denials, picks just `signals[0].evidence["source_id"]` (or first denial, default `RESEARCH_ID`), computes propagation/blast/risk/containment for **that one source**, and passes **all signals** to that one source's risk and containment. This can omit a second independently suspicious agent's exposure and incorrectly attribute its signals to the first agent.

`app/evaluation/evaluator.py`, around lines 115–185, independently duplicates the same single-source selection and evidence-mixing behavior.

`ScenarioRunResult` currently exposes singular `propagation_result`, `risk_assessment`, `blast_radius` and `containment_plan`; `ScenarioRunner.persist_run()` currently persists only one of each. `IncidentCorrelationEngine.correlate()` already accepts **lists** of propagation/risk/blast/containment but the runner passes singleton lists.

**Goal:** analyze each independently suspicious *agent* source with correctly scoped evidence, preserve a deterministic legacy view, correlate relevant findings, and persist **all** analyses in one atomic transaction. No change to DET-001..009 or authorization rule semantics.

## 2. Expected security semantics

1. Source discovery: assemble the union of valid, known agent IDs from (a) `SecuritySignal.evidence["source_id"]` where meaningful and (b) denied `AuthorizationResult.source_id`; inspect related event metadata as a fallback only when a reliable `event_id` link exists. Never default unattributable threat evidence to `RESEARCH_ID`; never accidentally treat a target/tool/resource ID as a threat-source agent. Handle unknown/malformed IDs explicitly (document/diagnose, no silent attribution). Stable dedupe and deterministic source ordering.
2. For each source, build **only** that source's signals, denials, relevant events and reference evidence. Ensure signals missing source IDs aren't arbitrarily attached. Do not double-count a single signal across unrelated sources. Design an explicit separate unassigned-evidence list/diagnostic if necessary. Preserve global signal and denied counts for run-level summaries.
3. For **each** discovered source, produce a separate `PropagationResult` in `POTENTIAL` mode, `BlastRadiusResult`, `RiskAssessmentResult` and strictly advisory `ContainmentPlan`. No cross-source signal/risk inflation or cross-agent containment. Preserve H01 fail-closed behavior if downstream analysis fails; no false success or partial persisted report.
4. Correlate incidents using global events/signals and **all** source-specific analysis lists, but inspect `app/incidents/engine.py` attribution carefully: an incident must not inherit another independent source's risk/containment because of overlapping target IDs or generic defaults. If association is genuinely shared/cascading, document evidence and link explicitly. Avoid multiplying incidents just because there are multiple analyses.
5. Do not imply graph reachability confirms compromise. Ensure healthy nodes remain unharmed and `is_executed is False`, `requires_approval is True` on every plan (H02 invariants).

## 3. Contract and backward compatibility — important

- Prefer a small well-typed `SourceThreatAnalysis` Pydantic model (or equally explicit domain model) with `source_id`, source-scoped signal identifiers/evidence, optional denials, `propagation`, `risk`, `blast_radius`, `containment_plan` and diagnostic notes. Place it in an appropriate app module and document its meaning.
- Extend `ScenarioRunResult` with a stable ordered `source_analyses: list[SourceThreatAnalysis]` (or stable keyed structure) plus clear source-count/list summary fields. For 0 sources, no per-source analyses and no containment; for 1 source, exactly one.
- **Keep existing singular** `propagation_result`, `risk_assessment`, `blast_radius`, `containment_plan` as *documented primary-source backward-compatible aliases* chosen deterministically (e.g. largest source risk with stable ID tie-break). They must not pretend to be aggregate results. The new list must be the authoritative complete picture. Review existing tests and API readback consumers before changing shapes; do not break `to_dict()`, `to_json()`, `--json-detail` or `format_cli_summary()` for existing single-source canonical scenarios. Add multi-source information non-destructively to JSON/CLI.
- Decide explicitly what summary-level `risk_score`, `blast_coverage_score`, `containment_status`, path counts, preserved healthy nodes and incident count represent with multiple sources (e.g. primary-only vs maximum/union); document labels accurately, use deduplicated unions where appropriate, and ensure consistency. Don't add scores across sources unless mathematically justified.
- Preserve `ScenarioRunner.run(scenario_name, env=...)` and `persist_run()` existing call patterns. Extend persistence contract minimally (e.g. optional `source_analyses`) with clear precedence; avoid persisting primary aliases twice or relying on implicit positional args.
- Update `app/evaluation/evaluator.py` to use the same **source attribution and per-source analysis logic** rather than independently retaining the bug; avoid duplicating two drifting implementations. Preserve existing classification method: overall case is ATTACK if any detection or denial; per-source analytics must not contaminate the 27-case TP/FP/TN/FN labels.
- Incident correlation currently already accepts lists; pass every per-source finding. Existing correlation output and IDs for single-source scenarios should remain stable where feasible.

## 4. Atomic persistence and error handling

- `ScenarioRunner.persist_run()` (currently in `app/simulation/runner.py`) performs one shared SQLite transaction across events, signals, incidents and analysis records. Maintain that atomic boundary with **all** per-source analysis sets and their attack paths; preserve idempotent replay.
- Test all-source rollback: inject a failure while saving the **second** source's risk/containment/propagation, then verify **no** events, signals, incidents or earlier source analyses remain persisted. Do not swallow exceptions or claim partial success.
- Repositories/APIs should expose separately persisted per-source results via existing source filters (and primary aliases should never be double-persisted). Do not introduce schema migrations unless truly required and tested.
- When a source has evidence but analysis cannot be completed, fail explicitly or record a distinctly incomplete state; do not silently omit that source while reporting a fully complete analysis.

## 5. Mandatory targeted tests

Create new tests under `tests/integration/` (and focused unit tests for source discovery/attribution) using **synthetic test-only event streams or a custom scenario fixture**, not changes to canonical scenario definitions just to force an outcome.

1. Two independently suspicious agent IDs (different events, rules/signals/denials). Verify exactly two deterministic per-source analyses, correct source-specific signal IDs and risk evidence, and distinct propagation/blast/containment source IDs. Both plans advisory-only.
2. Reorder input events/signals in a controlled fixture (while preserving legitimate chronological semantics) and verify source selection and source-analyses ordering are deterministic; primary alias selection is stable.
3. Only denied actions and no signal (where feasible), only signals and no denial, both together; ensure sources are discovered and analyses produced without assigning one source's evidence to another.
4. Signal with unknown/missing `source_id`: no fallback to `RESEARCH_ID`, no invented source, explicit diagnostic; known valid signals still analyzed. Include unknown-agent or tool-as-source check.
5. Two sources reaching one common sensitive target: shared potential target reachability is okay, but incident attribution/risk/containment must follow actual evidence, not assume compromise or combine unrelated signals without correlation grounds.
6. Single-source and no-threat backward compatibility: existing fields, summary and CLI still work; `NORMAL_OPERATION` has no source analysis or containment.
7. Multi-source persistence: verify all per-source analyses and their paths can be retrieved, are not double-persisted, and idempotent replay works.
8. Failure injection on the second source's analysis write: entire transaction rolls back across all repositories.
9. H01 detection-rule failure remains fail-closed; H02 containment invariants remain enforced.
10. Re-run all 6 canonical attack scenarios, NORMAL_OPERATION, and all 27 evaluation cases. Verify expected rule coverage and unchanged 13 TP/14 TN/0 FP/0 FN unless a genuine semantic correction is justified and documented. No blanket updates to expected rules.

Important: do not merely mock `source_analyses` and assert field counts. Exercise a genuine multi-source synthetic pipeline, including correlation and persistence.

## 6. Verification and delivery

1. Inspect current clean working tree and read this spec, `app/simulation/runner.py`, `app/evaluation/evaluator.py`, `app/incidents/engine.py`, risk/propagation/blast engines, repo persistence and existing tests. Preserve local work; do not run destructive Git commands.
2. Design a concise proposed contract for `SourceThreatAnalysis`, primary alias/summary and source attribution; implement the **smallest safe H03-only change**. If design requires a breaking change or substantial architecture rewrite, document the issue and ask for review rather than improvising.
3. Run:
   ```bash
   python -m pytest tests/integration/ -q
   python -m pytest tests/unit/test_detection.py tests/unit/test_containment.py tests/evaluation/ -q
   python -m pytest tests/ -q
   python -m mypy app/ tests/evaluation/
   python -m compileall app/ tests/
   python -m app.simulation.runner --all --json-detail
   python -m app.evaluation.cli --all --json
   ```
   Include new focused source-attribution and persistence tests. State actual counts, warnings and exits, not assumptions.
4. Update `docs/ARCHITECTURE.md`, `docs/SIMULATION.md` or the existing relevant docs with new authoritative multi-source contract, backward-compatible aliases, source attribution limitations and sample multi-source output. Append an H03 verification record here.
5. Commit only after verification, suggested message `fix(simulation): analyze independent threat sources separately`, push and return commit SHA, exact changes/tests, any remaining limitations. **Do not start H04 or frontend.**

## 7. Definition of done

- Every valid suspicious agent is analyzed with correctly attributed evidence; sources are deterministically ordered and independently scoped.
- No untrusted/unknown source silently falls back to a specific agent.
- Per-source analysis/incident correlation and all-source transaction persistence are correct and tested.
- Existing single-source APIs/CLI/serialized output and scenario behavior remain compatible; multi-source output clearly distinguishes primary summary versus full results.
- No decrease in H01/H02 protections, no containment execution, no claim that potential propagation is confirmed compromise.
- Full regression/type-check/scenario/evaluation evidence reported; ChatGPT reviews H03 before H04.

## 8. Queue for later, not included in H03

**H04:** tighten integrated authorization selection shortcuts.  
**H05:** transactional audit record creation on incident lifecycle changes.  
**H06:** trusted replay vs untrusted API telemetry ingestion.  
**H07:** authentication, request size/rate limits before any network deployment.  
**H08:** SQLite concurrency and schema-level safety, dependency review, controlled Strix assessment, CI acceptance and backend version tag.

**Antigravity handoff:** Implement H03 ONLY, push verified code to GitHub, and return for review. Keep this a local, synthetic, advisory-only project.

### H03 Verification Record
- **Integration tests (`tests/integration/ -q`)**: 24 passed, 0 failed
- **Focused detection/containment/evaluation tests (`tests/unit/test_detection.py`, `tests/unit/test_containment.py`, `tests/evaluation/`)**: 92 passed, 0 failed
- **Full pytest suite (`tests/ -q`)**: 786 passed, 0 failed, 0 skipped (1 Starlette `BlockingPortal` deprecation warning)
- **Type check (`mypy app/ tests/evaluation/`)**: Success: no issues found in 98 source files
- **Bytecode compile (`compileall -q app/ tests/`)**: Exit 0
- **Scenario runner (`python -m app.simulation.runner --all --json-detail`)**: Exit 0
- **Evaluation CLI (`python -m app.evaluation.cli --all --json`)**: Exit 0 (27 cases, TP=13, TN=14, FP=0, FN=0)
