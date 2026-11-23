# CyberSentinel — Architecture

## Purpose

CyberSentinel is a graph-based runtime security system for multi-agent environments.
It observes, detects, traces, assesses, and recommends selective containment of
security threats — preserving unaffected components.

## Core Pipeline

```
Simulated Multi-Agent Environment
        ↓
Runtime Monitor & Event Ingestion (telemetry capture)
        ↓
Runtime Events + Security Graph + Baseline Profiles + Authorization Results
        ↓
Rule-Based Detection Engine (DET-001 through DET-009)
        ↓
Structured Security Signals (explainable findings)
        ↓
Phase 8 — Attack Propagation Analysis (Completed)
        ↓
Potential Paths + Reachable Nodes + Sensitive Targets + Affected Subgraph
        ↓
Phase 9 — Risk Assessment Engine (Completed)
        ↓
Evidence-Backed Composite Risk + Scored Paths + Factor Breakdown
        ↓
Phase 10 — Blast Radius Analysis Engine (Completed)
        ↓
Scope of Potential Exposure + Reachable Inventory + Graph Coverage
        ↓
Phase 11 — Selective Containment Recommendation Engine (Completed)
        ↓
Prioritized Narrow Restrictions + Healthy Node Preservation + Collateral Analysis
        ↓
Phase 12 — Incident Correlation Engine (Completed)
        ↓
Deterministic Threat Grouping + Chronological Timelines + Cross-Phase Evidence
        ↓
Phase 13 — SQLite Persistence (Completed)
        ↓
Reliable Telemetry, Alert, Incident & Analytical Result Storage Across Restarts
        ↓
Phase 14 — FastAPI Backend (Completed)
        ↓
Thin REST API Exposing Telemetry, Signals, Incidents, Findings & Advisory Containment
        ↓
Phase 15 — Attack Scenario Simulations (Completed)
        ↓
Reproducible Scenarios 1–6 + Orchestration Runner CLI + Evidence Validation
        ↓
Phase 16 — Automated Integration & False-Positive Suite (Completed)
        ↓
27 Benign & Attack Cases + Confusion Matrix Metrics + Zero False Positives
```

## Conceptual Architecture

```
DETECT → TRACE → ASSESS → CONTAIN → CONTINUE SAFELY
```

## Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.13 |
| API | FastAPI |
| Validation | Pydantic |
| Security Graph | NetworkX |
| Persistence | SQLite |
| Testing | pytest |
| Visualization | PyVis (future) |
| Dashboard | Streamlit (future) |

## Module Responsibilities

### Runtime Monitor (`monitoring/`)
Observes simulated agent interactions and feeds them through the event
ingestion pipeline. Three components: RuntimeMonitor (observation bridge),
EventIngestion (validation + consumer distribution), EventStore (in-memory
repository with ordered queries). Consumers register via callback interface.
Does NOT classify events — only stores and distributes them.
See [docs/RUNTIME_MONITORING.md](RUNTIME_MONITORING.md) for full details.

### Security Graph (`graph/`)
NetworkX MultiDiGraph. Nodes: agents, tools, services, resources (14 total).
Two distinct edge kinds: CONFIGURED_RELATIONSHIP (topology) and
OBSERVED_INTERACTION (runtime events). Stable edge keys for deduplication.
Subscribes to Phase 3 consumer interface for real-time graph updates.
Provides structural queries only — does NOT make security decisions.
See [docs/GRAPH_MODEL.md](GRAPH_MODEL.md) for full details.

### Normal-Behavior Baseline (`baseline/`)
Maintains validated agent behavior profiles (expected targets, tools, resources,
actions, relationships, interaction patterns, and frequency baselines).
Derived from authoritative Phase 2 simulation setup and Phase 4 graph topology.
Zero side-effects: querying baseline never mutates environment or graph state.
Does NOT make authorization or detection decisions — those belong to later phases.
See [docs/BEHAVIOR_BASELINE.md](BEHAVIOR_BASELINE.md) for full details.

### Authorization / Policy Engine (`authorization/`)
Centralized evaluation service implementing 10 deterministic rules (R-001 through R-010).
Evaluates access requests against configured graph relationships, node lifecycle states,
and sensitive resource trust thresholds. Observed interaction edges never grant permissions.
Returns structured, explainable AuthorizationResult with matched relationship and rule evidence.
Zero side-effects: evaluation never mutates graph, environment, or telemetry state.
See [docs/AUTHORIZATION.md](AUTHORIZATION.md) for full details.

### Threat Detection Engine (`detection/`) [Phase 7 — Completed]
Centralized, explainable threat detection engine evaluating runtime events,
authorization decisions, graph relationships, and normal-behavior baselines.
Implements 9 independent detection rules (DET-001 through DET-009) producing
structured, immutable SecuritySignal objects.
Zero side-effects: detection never mutates graph topology, telemetry events,
normal-behavior profiles, or authorization decisions.
See [docs/DETECTION.md](DETECTION.md) for full details.

### Propagation Engine (`propagation/`) [Phase 8 — Completed]
Traverses the directed graph to discover attack paths, reachable nodes,
sensitive target exposures, propagation depth, and affected subgraphs from a suspicious source.
Provides dual traversal modes (`POTENTIAL` for enabled configured relationships and
`OBSERVED` for runtime event telemetry) with cycle prevention, depth limiting, and parallel edge distinction.
Zero side-effects: propagation analysis never mutates graph topology, telemetry events, or baseline states.
See [docs/PROPAGATION.md](PROPAGATION.md) for full details.

### Risk Assessment Engine (`risk/`) [Phase 9 — Completed]
Deterministic, explainable risk assessment engine combining detection signals,
attack propagation exposures, and authorization denial outcomes into a composite score (0–100).
Maps scores to validated RiskLevel classifications (LOW, MEDIUM, HIGH, CRITICAL).
Evaluates individual candidate attack paths using target sensitivity and depth-decay multipliers,
returning scored copies without mutating original AttackPath objects.
Zero side-effects: risk assessment never mutates graph topology, telemetry events, baseline profiles,
or security signals.
See [docs/RISK_ASSESSMENT.md](RISK_ASSESSMENT.md) for full details.

### Blast Radius Engine (`blast_radius/`) [Phase 10 — Completed]
Quantifies the potential scope of impact and graph exposure across the simulated environment.
Evaluates graph reachability, deduplicates unique affected entities, classifies downstream nodes
by entity type (agents, tools, services, resources), identifies exposed sensitive targets, summarizes
exposure by propagation depth, and calculates normalized graph coverage.
Operates with dual traversal modes (`POTENTIAL` and `OBSERVED`).
Strictly distinct from threat severity and Phase 9 composite risk score.
Zero side-effects: blast radius analysis never mutates graph topology, telemetry events, baseline profiles,
security signals, or risk assessments.
See [docs/BLAST_RADIUS.md](BLAST_RADIUS.md) for full details.

### Containment Engine (`containment/`) [Phase 11 — Completed]
Recommends narrowly scoped, surgical containment measures that neutralize attack propagation
while preserving healthy agents, tools, services, resources, and relationships.
Supported actions: MONITOR, RESTRICT_EDGE, BLOCK_EDGE, REVOKE_TOOL, and ISOLATE_AGENT.
Synthesizes multi-phase evidence across Authorization, Detection, Propagation, Risk, and Blast Radius.
Enforces the core principle: "Block the smallest dangerous boundary while preserving the largest safe region."
Analyzes collateral disruption and tracks preserved safe components.
Strict safety boundary: recommendation-only (`is_executed = False`, `requires_approval = True`).
Zero side-effects: containment analysis never mutates the security graph, simulation state,
runtime events, baseline profiles, signals, propagation paths, or risk scores.
See [docs/CONTAINMENT.md](CONTAINMENT.md) for full details.

### Incident Correlation Engine (`incidents/`) [Phase 12 — Completed]
Correlates security signals, runtime telemetry events, attack propagation paths,
risk assessments, blast radius results, and containment plans into deterministic, explainable incidents.
Evaluates 5 deterministic pairwise correlation rules (shared source, shared target, shared event,
propagation path overlap, and causal delegation chains) within a configurable temporal window (default 300s).
Constructs chronological timelines and generates stable, deterministic incident IDs.
Cross-references earlier phase outputs without recalculation.
Strict in-memory operation: zero database persistence or API endpoints (reserved for Phases 13 & 14).
Zero side-effects: correlation analysis never mutates the security graph, simulation state,
runtime events, baseline profiles, signals, paths, risk assessments, or containment plans.
See [docs/INCIDENT_CORRELATION.md](INCIDENT_CORRELATION.md) for full details.

### Audit Service (`audit/`)
Append-only trail for all security-significant actions.
Never updated or deleted.

### Persistence (`persistence/`) [Phase 13 — Completed]
SQLite-backed repositories providing testable, reliable storage for runtime telemetry,
security signals, correlated incidents, cross-phase analysis results (propagation, risk,
blast radius, containment plans), and append-only audit logs across restarts.
Preserves domain boundaries without recalculating analysis results or automatically executing containment.
Supports thread-safe file databases and isolated `:memory:` configurations.
See [docs/PERSISTENCE.md](PERSISTENCE.md) for full details.

### API (`api/`, `main.py`) [Phase 14 — Completed]
FastAPI REST endpoints exposing stored simulation telemetry, detection signals,
correlated incidents, cross-phase analysis results (propagation, risk, blast radius),
advisory containment recommendations, and append-only audit records.
Controllers validate input with Pydantic and delegate strictly to Phase 13 repositories.
Enforces strictly non-executable containment (`is_executed = False`, `requires_approval = True`).
Provides interactive OpenAPI documentation at `/docs`.
See [docs/API.md](API.md) for full details.

### Simulation (`simulation/`) [Phase 15 — Completed]
Deterministic multi-agent environment with controllable simulation clock and synthetic attack scenarios.
Components: 4 agents, 4 tools, 3 services, 3 resources with deterministic IDs.
Normal topology: 9 legitimate relationships forming baseline workflows (`NORMAL_OPERATION`, 15 events).
Six synthetic attack scenarios (`SCENARIO_1` through `SCENARIO_6`) exercise cross-domain access,
privileged tool misuse, sensitive resource probing, frequency bursts, delegation chains, and cascading exposure.
Scenario execution runner (`app/simulation/runner.py`) provides typed orchestration and CLI tools
for executing end-to-end telemetry through policy, detection, propagation, risk, blast radius,
selective advisory containment, and incident correlation.
See [docs/SIMULATION.md](SIMULATION.md) and [docs/SCENARIO_RESULTS.md](SCENARIO_RESULTS.md) for full details.

### Evaluation (`evaluation/`) [Phase 16 — Completed]
Automated integration and empirical false-positive evaluation suite.
Contains an independent evaluation corpus of 27 cases (14 benign and 13 attack).
Evaluates full-pipeline telemetry against independent ground truth under dual classification criteria:
1. Combined Classifier (Policy Denials OR Detection Signals)
2. Rules-Only Classifier (Detection Signals Only)
Calculates statistical confusion matrix metrics (TP, FP, TN, FN, FPR, FNR, precision, recall, specificity, accuracy, F1-score)
with defensive zero-division handling.
Provides CLI interface (`python -m app.evaluation.cli --all --json`) and comprehensive integration test suite.
See [docs/EVALUATION.md](EVALUATION.md) and [docs/EVALUATION_RESULTS.md](EVALUATION_RESULTS.md) for full details.

## Security Boundaries

| Boundary | Enforcement |
|---|---|
| External → API | Input validation (Pydantic) |
| API → Services | Controllers delegate, never contain security logic |
| Services → Authorization | All events flow through policy evaluation |
| Authorization → Graph | Graph provides structure only |
| Any mutation → Audit | All state changes produce audit records |

## Design Decisions

1. **Python over Node.js**: Aligns with project requirements, NetworkX is native.
2. **SQLite over PostgreSQL**: Zero-config, sufficient for prototype, easy to swap later.
3. **NetworkX over Neo4j**: In-process, no infrastructure overhead, Python-native.
4. **Rules over ML**: Deterministic, testable, explainable. ML is a future extension.
5. **Selective containment over kill-everything**: Core differentiator.
6. **Blast radius separate from risk**: Different questions, different answers.
