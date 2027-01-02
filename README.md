# CyberSentinel

**Graph-based runtime security system for multi-agent environments.**

CyberSentinel observes runtime interactions between autonomous agents, represents them as a dynamic security graph, detects suspicious behavior using hybrid deterministic and behavioral anomaly detection, traces potential attack propagation paths, estimates blast radius, calculates threat risk, and recommends selective containment — preserving unaffected components.

## Core Principle

> **Do not simply detect the compromised agent. Understand where the threat can propagate and contain the smallest dangerous boundary while preserving the largest safe region.**

## Quick Start (One-Command Demo)

```powershell
# Install backend and web console dependencies (first time only)
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm --prefix web install

# Launch FastAPI (http://127.0.0.1:8000) and React + Vite Console (http://127.0.0.1:5173)
.\start_demo.ps1   # or double-click start_demo.bat
```

`start_demo.ps1` loads any configured keys from `.env` or generates an ephemeral session operator `X-API-Key`, prints both local URLs and the key for pasting into **API Connection** in the console sidebar, and shuts down both process trees cleanly on `Ctrl+C`.

## Quick Start (Manual)

```powershell
# Run the FastAPI backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# Run the React + Vite SOC console
cd web
npm run dev

# Run scenario validation & verification suite
.\.venv\Scripts\python.exe -m app.simulation.runner --all
.\.venv\Scripts\python.exe -m pytest tests/ -q
.\.venv\Scripts\python.exe -m mypy
```

## Architecture & Key Capabilities

```text
DETECT → TRACE → ASSESS → CONTAIN (ADVISORY) → HUMAN APPROVAL → AUDIT
```

- **Full-Stack Prototype:** FastAPI backend, SQLite V3 persistence, NetworkX security graph engine, and a modular React + Vite + Tailwind CSS v4 SOC console in `web/` (flat matte dark palette `#0E1015` / `#151820` / `#232730`, `Inter` + `JetBrains Mono`, semantic-only red/amber/emerald/slate). A legacy Streamlit prototype remains under `frontend/`.
- **Hybrid Detection:** Nine deterministic rules (`DET-001`–`DET-009`) plus an offline scikit-learn `IsolationForest` (`random_state=42`) behavioral anomaly detector (`DET-ANOMALY`) in [anomaly.py](app/detection/anomaly.py), fitted on canonical benign baseline events and emitting explainable `feature_deviations` (`source_request_frequency`, `unique_target_count`, `target_sensitivity_score`, `edge_novelty`).
- **Advisory-Only Safety Invariant:** Detection, graph traversal, risk scoring, and containment planning run across the event stream, while execution remains strictly advisory (`requires_approval=True`, `is_executed=False`), enforced at the API schema layer and by SQLite `CHECK` constraints.
- **Human-in-the-Loop Admin Approval:** V3 SQLite schema (`containment_approval_decisions`) supports operator-authenticated (`X-API-Key` RBAC) `APPROVED` / `REJECTED` decisions via `POST /api/v1/demo/containment/decision` and `GET /api/v1/demo/containment/decisions`, recorded atomically with immutable `AuditRecord` entries (`CONTAINMENT_APPROVED` / `CONTAINMENT_REJECTED`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full architecture document.

## Technology Stack

| Component | Technology |
|-----------|-----------|
| Backend | Python 3.13, FastAPI, Pydantic, Uvicorn |
| Security Graph | NetworkX |
| Detection | Deterministic rules (`DET-001`–`DET-009`) + scikit-learn `IsolationForest` (`DET-ANOMALY`) |
| Persistence | SQLite (Schema V3, `CHECK` constraints, atomic audit writes) |
| Web Console | React 19, Vite 6, Tailwind CSS v4, `lucide-react` (`web/`) |
| Testing & Typing | `pytest`, `mypy`, Vite production build |

## Project Structure

```text
app/
├── common/          # Enums, errors, logging, Gemini client helper
├── models/          # Pydantic domain models
├── graph/           # NetworkX security graph engine
├── monitoring/      # Runtime event monitoring
├── authorization/   # Policy & permission engine
├── detection/       # DET-001..DET-009 rules + IsolationForest anomaly detector
├── propagation/     # Attack path analysis
├── risk/            # Weighted risk scoring
├── blast_radius/    # Impact assessment
├── containment/     # Selective advisory containment engine
├── incidents/       # Incident correlation
├── simulation/      # Attack scenarios & execution runner
├── evaluation/      # Evaluation cases & CLI
├── persistence/     # SQLite V3 schema, migrations & repositories
└── api/             # FastAPI endpoints, RBAC, CORS & demo adapter
web/                 # Modular React + Vite + Tailwind CSS v4 SOC console
frontend/            # Legacy 3-page Streamlit demo UI
tests/               # Unit, integration, API, simulation & evaluation tests
docs/                # Architecture, API, persistence & archived planning docs
start_demo.ps1       # Unified FastAPI + Vite launcher (with start_demo.bat wrapper)
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Simulation & Scenarios](docs/SIMULATION.md)
- [Scenario Results Table](docs/SCENARIO_RESULTS.md)
- [REST API Reference](docs/API.md)
- [Persistence & Schema](docs/PERSISTENCE.md)
- [Domain Model](docs/DOMAIN_MODEL.md)
- [Decisions](docs/DECISIONS.md)

## Verified Status

- **Backend Tests:** `879 passed` (`pytest tests/ -q`, 5 deprecation warnings, 0 failures)
- **Static Type Check:** `mypy` clean (`Success: no issues found in 103 source files`)
- **Web Console Build:** `npm run build` clean in `web/` (`dist/index.html`, CSS `14.68 kB`, JS `283.36 kB`)
- **SQLite Schema:** `v3` (`containment_plans` & `containment_approval_decisions` advisory-only `CHECK` constraints)
