# CyberSentinel — Backend Hardening Acceptance Matrix (H01–H08)

**Date:** 2026-11-27  
**Environment:** Python `3.13.14`, pip `25.3` (`c:\Users\admin\venv`)  
**Prototype Boundary:** Local, synthetic, advisory-only research framework (`is_executed=False`, `requires_approval=True`). Synthetic 27-case evaluation results (`TP=13, TN=14, FP=0, FN=0`) do **not** represent real-world production detection accuracy.

---

## 1. Hardening Control Matrix

| Control | Scope | Code & Test Evidence | Observed Verification | Residual Risks / Limitations |
|---|---|---|---|---|
| **H01** | Fail-closed detection rule execution | `app/detection/engine.py`, `app/detection/errors.py`, `tests/unit/test_detection.py` | 46 detection tests passed (in full 852-test run) | Custom third-party rules with external side effects require engine reset on failure |
| **H02** | Advisory-only containment invariants | `app/containment/config.py`, `app/containment/models.py`, `app/containment/engine.py`, `app/persistence/repositories/analysis_repo.py` | Enforced at config, model (`Literal`, `validate_assignment`), repo, and API boundaries | Python in-memory `model_construct` / `__dict__` tampering is caught at persistence/DB boundaries |
| **H03** | Multi-source threat analysis & isolation | `app/simulation/analysis.py`, `app/simulation/runner.py`, `app/evaluation/evaluator.py`, `tests/integration/test_multi_source_analysis.py` | Multi-source isolation, mismatched `source_id`/`event_id` quarantine, and atomic rollback tested | Shared-target correlation within time window remains governed by `IncidentConfig.enable_shared_target` |
| **H04** | Integrated authorization selection | `app/simulation/runner.py`, `app/evaluation/evaluator.py`, `tests/integration/test_authorization_selection.py` | Caller `context`, spoofed names, and public flags cannot bypass `AuthorizationService` | Telemetry-only exemptions remain scoped to non-agent hops, enabled reverse `DELEGATES_TO`, and canonical harness notifications |
| **H05** | Atomic incident lifecycle audit | `app/persistence/repositories/incident_repo.py`, `audit_repo.py`, `tests/unit/test_persistence.py`, `tests/api/test_incidents.py` | Single-transaction incident `UPDATE` + `INCIDENT_UPDATED` audit insert; rollback on failure | No cryptographic hash-chaining / tamper-evident log signatures |
| **H06** | Untrusted API ingestion vs. trusted replay | `app/models/event.py`, `app/api/routes/events.py`, `tests/api/test_events.py` | `RuntimeEventCreate` (`extra="forbid"`) rejects caller ID/timestamp/status (422); server assigns UUID, UTC, `PENDING` | `source_id`/`target_id` in public `POST` remain unverified client telemetry assertions |
| **H07** | API auth, RBAC, body/batch/rate limits | `app/api/security_config.py`, `app/api/security.py`, `app/main.py`, `tests/api/test_security.py` | Fail-closed 503 when unconfigured; 401/403 RBAC; per-credential non-secret audit IDs; streamed 413; 429 + `Retry-After` | Process-local rate limiter (not distributed across workers/hosts); `X-Forwarded-For` ignored; not internet-ready without TLS/reverse proxy |
| **H08** | SQLite V2 CHECK constraints & concurrency | `app/persistence/schema.py`, `app/persistence/database.py`, `tests/unit/test_persistence_h08.py` | NULL-safe `CHECK` (`json_valid(raw_payload) IS 1 AND json_type(..., '$.requires_approval') IS 'true' AND json_type(..., '$.is_executed') IS 'false'`); fail-closed V1→V2 migration; `RLock` across `connection`/`transaction(conn=...)`/`close`/`initialize_schema` + `BEGIN IMMEDIATE` | Single-node SQLite concurrency only; multi-process deployment requires external RDBMS |

---

## 2. Observed Verification Commands & Outcomes

| Check | Command | Observed Result |
|---|---|---|
| **Focused H08 & Persistence Tests** | `python -m pytest tests/unit/test_persistence_h08.py tests/unit/test_persistence.py -q` | **60 passed**, 0 failed |
| **Full Test Suite** | `python -m pytest tests/ -q` | **852 passed**, 0 failed, 0 skipped (1 Starlette deprecation warning) |
| **Static Type Check** | `python -m mypy app/ tests/evaluation/` | **Success: no issues found in 100 source files** |
| **Bytecode Compilation** | `python -m compileall -q app/ tests/` | **Exit 0** |
| **Canonical Scenarios (7)** | `python -m app.simulation.runner --all --json-detail` | **Exit 0** |
| **Evaluation Corpus (27 cases)** | `python -m app.evaluation.cli --all --json` | **Exit 0** (`TP=13, TN=14, FP=0, FN=0` for Combined & Rules-Only; synthetic only) |
| **Dependency Integrity** | `python -m pip check` | **Exit 0** (`No broken requirements found.`) |
| **Unsafe Pattern Scan** | `Select-String` over `app/**/*.py` for `eval(`, `exec(`, `pickle`, `subprocess`, `shell=True` | **0 matches** |
| **Vulnerability Scanner (`pip-audit`)** | `python -m pip_audit -r requirements.txt` | **Exit 0 — `No known vulnerabilities found`** after upgrading `requirements.txt` to `fastapi==0.165.0` (with `starlette==1.10.0`), `python-dotenv==1.2.4`, `pytest==9.2.0`, and `pytest-asyncio==1.5.0` (resolving all 18 prior entries across `python-dotenv`, `pytest`, and `starlette`). |
| **Controlled Strix Assessment** | N/A | **NOT RUN** (tool not available in this environment) |
| **GitHub Actions CI** | `Invoke-RestMethod api.github.com/.../actions/runs?head_sha=27a52adeedc67a751f2b8a2c04be0c080b4a28c5` / `curl.exe -sI github.com/.../actions` | **CI NOT VERIFIED (AUTH/ACCESS BLOCKER)** — `Karthi-AiDs/MiniProject_CyberAI` is a private repository (`curl.exe -sI` returned `HTTP/1.1 404 Not Found` with `logged_in=no`); unauthenticated GitHub REST API returned HTTP 403 (`API rate limit exceeded for 14.98.52.4`); `gh` CLI, `GITHUB_TOKEN`/`GH_TOKEN`, and Chrome `DevToolsActivePort` are unavailable in this environment. `.github/workflows/ci.yml` triggers on `push`/`pull_request` to `main`, and all 5 CI workflow checks passed locally on `27a52ad`. |
