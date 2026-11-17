# CyberSentinel

**Graph-based runtime security system for multi-agent environments.**

CyberSentinel observes runtime interactions between autonomous agents, represents them as a dynamic security graph, detects suspicious behavior using explainable rules, traces attack propagation paths, estimates blast radius, calculates threat risk, and recommends selective containment — preserving unaffected components.

## Core Principle

> **Do not simply detect the compromised agent. Understand where the threat can propagate and contain the smallest dangerous boundary while preserving the largest safe region.**

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Copy environment config
cp .env.example .env

# Run the API server
python -m uvicorn app.main:app --reload --port 8000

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
├── audit/           # Immutable audit trail
├── simulation/      # Attack scenario simulation
├── persistence/     # SQLite repositories
└── api/             # FastAPI endpoints
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Domain Model](docs/DOMAIN_MODEL.md)
- [Decisions](docs/DECISIONS.md)

## Status

**Phase 1 — Architecture & Domain Contracts**: ✅ Complete
