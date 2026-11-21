# NEXT TASK — Phase 15: Attack Scenario Simulations (Scenarios 1–6)

**Status:** COMPLETED — Fully implemented, tested, and verified on 2026-11-21.  
**Repository:** `Karthi-AiDs/MiniProject_CyberAI` (`main`)  
**Baseline commit reviewed:** `a29e529289573620b7d67120ef9c83dad9b173a8`  
**Test Suite Verification:** 727 passing tests (39 new focused Phase 15 scenario tests + 2 Phase 14 hardening tests; zero failures, zero skipped).  
**Phase 15 Implementation:**
- Hardened truthful readiness (`/health` returns 503 on unready database/schema error).
- Hardened dependency injection (`get_db` fails with 503 if uninitialized in app state).
- Enforced advisory containment safety invariants (`requires_approval=True`, `is_executed=False`) in model, persistence, and API.
- Implemented six reproducible attack scenarios (`SCENARIO_1` through `SCENARIO_6`), preserving `NORMAL_OPERATION`.
- Implemented typed orchestration runner & CLI (`app/simulation/runner.py`) with `--scenario`, `--all`, and `--json` support.
- Fully documented results in `docs/SCENARIO_RESULTS.md`, `docs/SIMULATION.md`, and `docs/ARCHITECTURE.md`.
- Next Phase: Phase 16 (Automated Integration and False-Positive Suite). Do not start Phase 16 until instructed.

## 0. Preflight and small Phase 14 hardening gate

1. `git status` and `git pull --ff-only origin main`; do not discard uncommitted local work. Run `python -m pytest tests/ -q` and existing type-check command; record baseline.
2. Read `docs/SIMULATION.md`, `docs/DETECTION.md`, `docs/AUTHORIZATION.md`, `docs/PROPAGATION.md`, `docs/RISK_ASSESSMENT.md`, `docs/BLAST_RADIUS.md`, `docs/CONTAINMENT.md`, `docs/INCIDENT_CORRELATION.md`, `docs/PERSISTENCE.md`, `docs/API.md`, plus current `app/simulation/` and engine public APIs. Inspect source, not just docs; use actual signatures.
3. Phase 14 review found two minor but real concerns:
   - `app/api/routes/health.py` catches any DB/schema lookup failure, sets `schema_version=0`, but still returns `status="healthy"`. Make readiness truthful (e.g. 503 with generic detail or an explicit degraded status), update tests and docs; no internal error leakage.
   - `app/api/dependencies.py:get_db` lazily constructs a database manager outside lifespan if state is absent. Fail clearly instead, while preserving existing test overrides and FastAPI lifespan behavior. Test the missing-manager case. Do not introduce an unmanaged global connection.
4. Safety test edge case: `ContainmentPlan.requires_approval` is a mutable Boolean model field and `save_containment_plan` enforces `is_executed=False` but may not enforce `requires_approval=True` in `raw_payload` for explicitly supplied false values. Verify this path, then enforce and test **both** safety invariants end-to-end (reject invalid plan or normalize with deliberate documented behavior; never persist/return approval bypass). Do not mutate caller objects unexpectedly or break legitimate legacy tests. Keep containment advisory-only.

## 1. Phase 15 objective

Create **six reproducible, controlled attack scenarios** within the existing multi-agent simulation and demonstrate that the existing security pipeline can observe and explain suspicious behavior and potential cascades. No actual exploitation, network targets, credential extraction, destructive commands, automatic blocking, or real external agents.

The existing normal simulation uses 4 agents, 4 tools, 3 services, 3 resources, and the 9 configured legitimate relationships. The registry currently exposes `NORMAL_OPERATION` only, with 15 events, in `app/simulation/scenarios.py`; extend it without breaking it. The simulated environment emits `RuntimeEvent` via `emit_event()`, advances a deterministic clock, but generates random UUID event IDs. Decide explicitly whether to normalize IDs for deterministic scenario snapshots or compare normalized semantic traces; don't claim byte-for-byte deterministic runs while UUIDs differ.

**Pipeline target:** simulation events → graph/monitor + baseline → policy/authorization → detection (DET-001..009) → propagation → risk → blast radius → containment **recommendation** → incident correlation → optional SQLite persistence → optional API readback. Wire only supported service APIs; write a minimal orchestration service when required, not security logic in FastAPI routes or simulation event generators.

## 2. Six scenario specifications

Provide stable names `SCENARIO_1` through `SCENARIO_6` in the registry, with descriptive aliases/docs as useful. Keep behavior **wholly synthetic and simulation-only**. The suggested narratives below are requirements for representative behavior, not permission to force specific scores or fabricate signals.

| ID | Narrative | Synthetic events / intent | Evidence to assert |
|---|---|---|---|
| 1 | Unauthorized cross-domain access | `agent-research` attempts access to `service-finance-api` or `resource-financial-db`, which is absent from normal topology | Authorization denial; expected DET-001/DET-008/DET-009 as applicable to actual semantics; no automatic enforcement |
| 2 | Privileged tool misuse | `agent-research` invokes `tool-admin` despite missing expected tool relationship | Unexpected-tool and privileged-operation evidence (DET-003/DET-005 if conditions match), meaningful source/target IDs |
| 3 | Unauthorized sensitive resource probing | Simulated agent targets `resource-credential-store` or financial DB, which is high sensitivity | Sensitive-resource and authorization evidence when actual rule conditions hold; no real secret handling |
| 4 | Frequency spike / target scanning | Burst of synthetic events from a single registered agent to multiple unexpected registered targets inside configured windows | DET-006 and/or DET-007 with correct thresholds, dedup and time-window behavior |
| 5 | Delegation-chain suspicious activity | A planner-to-worker authorized delegation followed by worker unauthorized downstream contact | Explainable causal event ordering, signals across connected agents, meaningful incident correlation without merging unrelated incidents |
| 6 | Cascading multi-hop exposure | A synthetic suspicious source leads to graph-supported multi-hop propagation toward sensitive assets using allowed analytical traversal; keep observed interactions separate from configured relationships | Attack paths, reachable sensitive targets, risk and blast radius evidence; selective containment recommends the narrowest viable boundary, preserves healthy branches |

**Caveat:** Current normal topology does NOT contain an observed unauthorized edge merely because an event was emitted, and propagation `POTENTIAL` is not proof of actual compromise. For Scenario 6, inspect `SecurityGraph` edge semantics and `PropagationMode` first. If a synthetic topology extension is necessary to demonstrate multi-hop reachability, create it only on a fresh *simulation clone*, clearly mark configured vs observed edges, and never mutate the shared normal baseline or fake authorization decisions.

## 3. Implementation responsibilities

### A. Scenario generation

- Extend `app/simulation/scenarios.py` and registry or split into maintainable modules; preserve `run_scenario(env, "NORMAL_OPERATION")` and existing import contracts.
- Use `SimulationEnvironment.emit_event()` for all generated telemetry, so source/target IDs are registered and timestamps come from the deterministic clock.
- Scenario functions should only create telemetry and controlled topology setup. They MUST NOT independently classify threats, hardcode signal/risk results, or execute containment.
- Support isolated fresh environment per scenario and explicit repeatability. Ensure scenario order does not leak state across runs. Never use live external APIs.

### B. Scenario execution runner

Create a typed orchestration/reporting interface (e.g. `app/simulation/runner.py`) with scenario name/ID, ordered events, evaluated policy results, rule-driven signals, propagation results, risk assessment, blast radius, containment plan, incidents, and notable limitations/ground-truth labels for **test evaluation only**. Use actual engine APIs and current Pydantic types.

- Explicitly evaluate policy decisions and feed results into the detection engine according to existing Phase 6/7 contracts.
- Respect event ingestion/monitor, graph update and detector event consumer lifecycles; avoid duplicate delivery or unintended double-counting.
- Do not treat a policy-denied event as successfully executed; distinguish attempted action, observed telemetry, allowed/denied outcome, potential traversal and actual observed path.
- Instantiate fresh graph/baseline/engines/clock for each run as necessary.
- Do not fabricate scores or overwrite evidence to make scenario tests pass. If the scenario triggers different actual rules than expected, document why and adjust synthetic events within established contracts.
- Optionally persist scenario outputs via existing Phase 13 repositories, with separate run IDs/clear idempotency semantics, and demonstrate API readback via existing Phase 14 *read* endpoints. Do not alter API's documented storage-only `POST /events` semantics without a separate, well-tested endpoint and explicit documentation.

### C. Human-readable demo

Provide a deterministic CLI invocation such as `python -m app.simulation.runner --scenario SCENARIO_1` and `--all`, with concise summaries of events, denied actions, triggered rule IDs, propagation path count, risk, blast radius, incident count, advisory action and preserved healthy agents. A JSON output option is useful if easily implemented. Ensure no misleading "attack succeeded" claims.

## 4. Verification: focused Phase 15 tests

Write `tests/simulation/test_attack_scenarios.py` (or appropriately separated files) with at least **24 meaningful tests** including:

1. Six names are registered and selectable; unknown names fail predictably.
2. All event source/target entities exist, event timestamps monotonic, repeated runs yield equal *normalized* semantic sequences, independent environment resets and no state leakage.
3. NORMAL_OPERATION still yields 15 events; at orchestration level it should yield no false threat signals (verify existing baseline behavior).
4. Scenario 1: denied cross-domain access with attributable evidence.
5. Scenario 2: unexpected admin tool usage evidence.
6. Scenario 3: sensitive target identification without credentials.
7. Scenario 4: threshold/window-bounded frequency or scanning triggers, with no duplicate event inflation.
8. Scenario 5: chronological correlated incident, nonmatching incidents not over-merged.
9. Scenario 6: correct directionality, potential-vs-observed distinction, sensitive target reachability, realistic projected blast radius and narrow-vs-broad recommendation ordering where applicable.
10. All scenario containment plans: `is_executed is False`, `requires_approval is True`, graph/topology/statuses remain unchanged by containment planning.
11. Optional persistence/API readback uses isolated DB and does not change any original domain outputs.
12. Complete Phase 1–14 suite remains passing, including the 37 API tests and 28 persistence tests.

No flaky wall-clock assertions, random IDs in golden-file comparisons, external network requests, or hardcoded fictitious positive detection outputs. Test comparisons should derive their expected outcomes from documented rule semantics and explicit fixtures.

## 5. Docs and handoff

- Expand `docs/SIMULATION.md` with 1–6 scenarios: preconditions, event steps, threat hypothesis, actual triggered rule IDs, limitations, screenshots/log example only when generated.
- Add `docs/SCENARIO_RESULTS.md` with evidence-backed result table: scenario name, events, denied actions, rule IDs, propagation paths, scored risk, blast scope, selected containment, healthy preservation, incident count, tests and reproducible commands. **Do not invent metrics; collect actual runner output.**
- Update `docs/ARCHITECTURE.md` and `README.md` minimally, reflecting what actually exists.
- Mark this `docs/NEXT_TASK.md` complete only **after** successful verification.
- Provide a final Antigravity handoff summary: commit SHA; files changed; test commands/counts; pyright or installed type checker results; exact scenarios implemented; any unsatisfied assertions and limitations.
- Commit as `feat(simulation): implement Phase 15 attack scenarios` and push. Do not force-push, delete data or modify existing user work unexpectedly.

## 6. Definition of done

- Six named synthetic scenarios runnable individually and collectively, plus unchanged NORMAL_OPERATION.
- Real policies and existing engines produce explainable evidence and reports, with repeatability and isolation.
- Cascading scenario demonstrates potential downstream exposure **without claiming actual compromise**.
- Recommendation-only containment is enforced at model/persistence/API boundaries; no execution interfaces.
- Phase 14 hardening issues above resolved/tested or clearly reported with concrete blocking reasons.
- Focused Phase 15 tests + all existing tests and type checking pass, with exact observed counts documented.
- Code/docs pushed for ChatGPT post-implementation review.

**Instruction to Antigravity:** Pull latest GitHub main, read this entire task, inspect exact existing APIs, implement/test/commit/push Phase 15. Do not start Phase 16. If a requirement conflicts with the real code, favor accurate domain semantics, preserve established security invariants, and document the deviation.
