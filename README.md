# CyberSentinel

**Graph-based runtime security system for multi-agent environments.**

CyberSentinel observes runtime interactions between autonomous agents, represents them as a dynamic security graph, detects suspicious behavior using explainable rules, traces attack propagation paths, estimates blast radius, calculates threat risk, and recommends selective containment — preserving unaffected components.

## Core Principle

> **Do not simply detect the compromised agent. Understand where the threat can propagate and contain the smallest dangerous boundary while preserving the largest safe region.**

## Quick Start (One-Command Demo)

```powershell
# Install backend and frontend dependencies (first time only)
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r frontend/requirements.txt

# Launch FastAPI (http://127.0.0.1:8000) and Streamlit UI (http://127.0.0.1:8501)
.\start_demo.ps1   # or double-click start_demo.bat
```

## Quick Start (Manual)

```bash
# Install dependencies
pip install -r requirements.txt

# Copy environment config and set local API keys (CYBERSENTINEL_READER_API_KEYS / CYBERSENTINEL_OPERATOR_API_KEYS)
cp .env.example .env

# Run the API server
python -m uvicorn app.main:app --reload --port 8000

# Run simulation attack scenarios (Phase 15)
python -m app.simulation.runner --all

# Run tests
pytest tests/ -v
```

## Architecture

```
DETECT → TRACE → ASSESS → CONTAIN → CONTINUE SAFELY
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full architecture document.

## Technology Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.13 |
| API | FastAPI |
| Validation | Pydantic |
| Security Graph | NetworkX |
| Persistence | SQLite |
| Testing | pytest |

## Project Structure

```
app/
├── common/          # Enums, errors, config, logging
├── models/          # Pydantic domain models
├── graph/           # NetworkX security graph engine
├── monitoring/      # Runtime event monitoring
├── authorization/   # Policy & permission engine
├── detection/       # Rule-based threat detection
├── propagation/     # Attack path analysis
├── risk/            # Weighted risk scoring
├── blast_radius/    # Impact assessment
├── containment/     # Selective containment engine
├── incidents/       # Incident correlation
├── simulation/      # Attack scenarios & execution runner
├── evaluation/      # Evaluation cases & CLI
├── persistence/     # SQLite repositories
└── api/             # FastAPI endpoints
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Simulation & Scenarios](docs/SIMULATION.md)
- [Scenario Results Table](docs/SCENARIO_RESULTS.md)
- [REST API Reference](docs/API.md)
- [Domain Model](docs/DOMAIN_MODEL.md)
- [Decisions](docs/DECISIONS.md)

## Status

- **Phases 1–16 & Hardening H01–H08**: ✅ Complete (867 passing tests, 0 failures)
