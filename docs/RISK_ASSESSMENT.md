# CyberSentinel — Risk Assessment Engine
## Phase 9 Architecture and Technical Specification

---

## 1. Executive Summary and Role

The **Risk Assessment Engine** evaluates security signals, attack propagation analysis results, and authorization decisions to estimate the quantifiable threat risk associated with suspicious runtime activity in a multi-agent system.

The engine answers:
> **"Given the detected anomalies, the reachable graph assets, and the authorization decisions, what is the composite risk severity (0–100), what risk level does it represent, and how does each piece of evidence contribute to that conclusion?"**

Key Architectural Guarantees:
- **Strictly Read-Only / Zero Side-Effects**: Risk evaluation never mutates graph topology, telemetry events, baseline profiles, authorization decisions, or security signals.
- **AttackPath Immutability**: Candidate `AttackPath` instances are never modified in-place; the engine calculates and assigns `.risk` on validated output copies (`path.model_copy(update={"risk": ...})`).
- **Explainability & Traceability**: Every assessment provides a transparent factor breakdown (`RiskFactorContribution`), an evidence summary, and a human-readable explanation.
- **Deterministic & Bounded**: Identical inputs yield identical outputs. Composite scores are strictly clamped to $[0.0, 100.0]$ and mapped to `RiskLevel` classifications via validated thresholds.
- **Separation of Concerns**: Risk assessment is distinct from threat detection (Phase 7), propagation path discovery (Phase 8), blast-radius estimation (Phase 10), and containment recommendation (Phase 11).

---

## 2. Pipeline Architecture

```
Simulated Multi-Agent Environment
        ↓
Runtime Monitor & Event Ingestion (Phase 3)
        ↓
Dynamic Security Graph (Phase 4) + Behavior Baseline (Phase 5) + Authorization (Phase 6)
        ↓
Rule-Based Threat Detection (Phase 7) ──► SecuritySignal
        ↓
Attack Propagation Analysis (Phase 8) ──► PropagationResult / AttackPath
        ↓
┌────────────────────────────────────────────────────────────────────────┐
│                   Phase 9 — Risk Assessment Engine                     │
│                             (RiskEngine)                               │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
           ┌────────────────────────┼────────────────────────┐
           ▼                        ▼                        ▼
  ┌─────────────────┐      ┌─────────────────┐      ┌─────────────────┐
  │ Detection Signal│      │   Propagation   │      │  Authorization  │
  │     Factor      │      │ Exposure Factor │      │  Denial Factor  │
  └────────┬────────┘      └────────┬────────┘      └────────┬────────┘
           │                        │                        │
           └────────────────────────┼────────────────────────┘
                                    │
                                    ▼
                         RiskAssessmentResult
                 - risk_score: float (0.0 – 100.0)
                 - risk_level: RiskLevel (LOW, MEDIUM, HIGH, CRITICAL)
                 - factors: list[RiskFactorContribution]
                 - attack_paths: list[AttackPath] (scored copies)
                 - explanation: str
                 - evidence: dict
                 - limitations: list[str]
                                    │
                                    ▼
                 Phase 10 — Blast Radius Estimation (planned)
```

---

## 3. Risk Factors and Exact Scoring Formulas

The engine evaluates up to three distinct evidence factors, normalizing their weights across active evidence sources to prevent missing data from diluting threat severity.

### 3.1 Detection Signals Factor ($S_{\text{signals}}$)
- **Weight**: `signal_weight = 0.40`
- **Deduplication**: Signals with identical `(rule_id, category, score)` are deduplicated so duplicate alerts do not inflate risk.
- **Anchor & Diminishing Contribution**:
  $$S_{\text{primary}} = \max_{s \in \text{signals}} (s.\text{score})$$
  $$S_{\text{secondary}} = \sum_{s \ne \text{primary}} s.\text{score} \times \text{signal\_diminishing\_factor}$$
  $$\text{Raw}_{\text{signals}} = \min(100.0, S_{\text{primary}} + S_{\text{secondary}})$$
  *(Default `signal_diminishing_factor = 0.15`)*
- **Severity Floors**:
  - If any signal has `CRITICAL` severity: $\text{Raw}_{\text{signals}} \ge 75.0$.
  - If any signal has `HIGH` severity: $\text{Raw}_{\text{signals}} \ge 50.0$.

### 3.2 Propagation Exposure Factor ($S_{\text{propagation}}$)
- **Weight**: `propagation_weight = 0.35`
- Combines three topological sub-factors:
  1. **Sensitive Target Sub-Score** ($w_{\text{sens}} = 0.50$):
     $$\text{SensScore} = \begin{cases} 0.0 & \text{if no sensitive targets} \\ \min(100.0, 80.0 + (N_{\text{sens}} - 1) \times 10.0) & \text{if } N_{\text{sens}} \ge 1 \end{cases}$$
  2. **Reachability Scope Sub-Score** ($w_{\text{reach}} = 0.25$):
     $$\text{ReachScore} = \min\left(100.0, \frac{N_{\text{reachable}}}{\text{max\_reachability\_nodes}} \times 100.0\right)$$
     *(Default `max_reachability_nodes = 10`)*
  3. **Path Proximity & Depth Sub-Score** ($w_{\text{depth}} = 0.25$):
     Direct proximity to targets presents higher immediate exposure than distant indirect hops:
     $$\text{DepthScore} = \max\left(20.0, 100.0 \times \text{depth\_proximity\_decay}^{(\text{min\_depth} - 1)}\right)$$
     *(Default `depth_proximity_decay = 0.85`)*
- **Raw Propagation Score**:
  $$\text{Raw}_{\text{propagation}} = \frac{w_{\text{sens}} \cdot \text{SensScore} + w_{\text{reach}} \cdot \text{ReachScore} + w_{\text{depth}} \cdot \text{DepthScore}}{w_{\text{sens}} + w_{\text{reach}} + w_{\text{depth}}}$$

### 3.3 Authorization Denial Factor ($S_{\text{authorization}}$)
- **Weight**: `authorization_weight = 0.25`
- Evaluates policy decisions from supplied `AuthorizationResult`:
  - `ALLOW`: Raw score = `0.0`.
  - `DENY`:
    - If `auth_result.risk_score > 0.0`: uses explicit score.
    - Otherwise, maps `rule_id` to configured severity:
      - `R-008` (Sensitive resource trust violation): `85.0`
      - `R-003` (Disabled source entity): `75.0`
      - `R-004` (Disabled target entity): `70.0`
      - `R-005` (Missing configured relationship): `65.0`
      - `R-006` (Disabled configured relationship): `65.0`
      - `R-007` (Permission mismatch): `55.0`
      - `R-009` (Multi-hop indirect path): `60.0`
      - Fallback: `denial_default_score = 60.0`

### 3.4 Composite Risk Score & Normalization
When multiple evidence sources are active, the composite score is calculated using a normalized weighted average:

$$\text{Composite Risk} = \frac{\sum_{i \in \text{active}} w_i \cdot \text{Raw}_i}{\sum_{i \in \text{active}} w_i}$$

If no evidence exists (clean baseline or normal operation), composite score is `0.0`.

---

## 4. AttackPath Risk Scoring

The `risk` field on `AttackPath` (`app/models/attack_path.py`), which was preserved at default `0.0` during Phase 8, is evaluated per-path:

$$\text{PathRisk} = \min\left(100.0, \text{Base} \times \text{depth\_proximity\_decay}^{(\text{depth} - 1)} + \text{SignalBonus}\right)$$

- **Base**: $80.0$ if the path reaches or traverses sensitive targets (or explicit `target_sensitivity`); $25.0$ if no sensitive targets are involved.
- **Depth Decay**: Closer targets have higher immediacy (depth 1 = factor 1.0, depth 2 = 0.85, depth 3 = 0.72).
- **Signal Bonus**: Up to $+15.0$ points if the path's originating source has active detection alerts.
- **Copy Semantics**: `assess_attack_path` creates and returns a copy (`path.model_copy(update={"risk": round(path_risk, 2)})`). The input object is never mutated.

---

## 5. Risk Levels and Thresholds

| Risk Level | Score Range | Operational Meaning |
|---|:---:|---|
| **`LOW`** | `0.0 – 29.99` | Baseline normal operation or benign low-priority anomalies. |
| **`MEDIUM`** | `30.0 – 59.99` | Moderate anomalies or deviations requiring tracking and logging. |
| **`HIGH`** | `60.0 – 79.99` | Confirmed unauthorized attempts or high-priority policy violations. |
| **`CRITICAL`** | `80.0 – 100.0` | Severe threats targeting high-sensitivity assets ($\ge 80$) or cascading attacks. |

Validation requires $0 \le \text{medium} < \text{high} < \text{critical} \le 100$.

---

## 6. Why Reachability Does Not Imply Compromise

A critical principle of CyberSentinel's architecture:
> **Reachability is exposure, not compromise.**

1. **Topology vs State**: Just because node $A$ has a configured relationship to node $B$ does not mean node $B$ is compromised or that node $A$ is actively attacking $B$.
2. **Exposure Weighting**: Propagation exposure indicates the *potential blast perimeter* if an entity is fully compromised. It acts as an amplifying factor when active threat signals exist, but alone does not constitute an active attack.
3. **Decoupled Containment**: Containment decisions (Phase 11) weigh both risk and blast radius to selectively isolate only the minimal boundary necessary, preserving unaffected agent workflows.

---

## 7. Example Risk Assessments in Default Topology

### Example A: Benign Baseline Operation
- **Inputs**: `NORMAL_OPERATION` scenario events; zero security alerts; policy decision `ALLOW`.
- **Result**:
  - `risk_score`: **`0.0`**
  - `risk_level`: **`LOW`**
  - `explanation`: *"Risk assessment score is 0.0 (LOW). No threat indicators, sensitive exposures, or policy violations detected."*

### Example B: Unauthorized Access Attempt on Financial DB
- **Inputs**:
  - Signal: `DET-001` (`UNAUTHORIZED_ACCESS`, score `70.0`, severity `HIGH`).
  - Authorization: `DENY` under `R-005` (Missing relationship, score `65.0`).
  - Propagation: Reachable sensitive target `resource-financial-db` (sensitivity 95).
- **Evaluation**:
  - Detection Signal Raw: `70.0` (weight 0.40)
  - Propagation Raw: `75.0` (weight 0.35)
  - Authorization Raw: `65.0` (weight 0.25)
  - Composite Score: $\frac{70.0(0.40) + 75.0(0.35) + 65.0(0.25)}{1.0} = 28.0 + 26.25 + 16.25 = \mathbf{70.5}$
  - `risk_level`: **`HIGH`**

---

## 8. Verification and Test Results

The Phase 9 test suite (`tests/unit/test_risk.py`) contains 26 focused tests across all functional requirements:

```powershell
python -m pytest tests/unit/test_risk.py -v --tb=short
# Result: 26 passed in 0.73s (0 failures, 0 skipped)

python -m pytest tests/ -v --tb=short
# Result: 558 passed in 2.16s (0 failures, 0 skipped)

npx pyright app/risk/ tests/unit/test_risk.py
# Result: 0 errors, 0 warnings, 0 informations
```

### Cumulative Test Status Across All Phases

| Phase | Component | Tests Passing | Status |
|:---:|---|---:|:---:|
| 1 | Domain Models and Contracts | 128 | Complete |
| 2 | Simulated Environment & Scenarios | 84 | Complete |
| 3 | Runtime Monitoring & Ingestion | 75 | Complete |
| 4 | Dynamic Security Graph | 90 | Complete |
| 5 | Normal-Behavior Baseline | 51 | Complete |
| 6 | Authorization & Policy Engine | 31 | Complete |
| 7 | Rule-Based Threat Detection | 39 | Complete |
| 8 | Attack Propagation Analysis | 34 | Complete |
| **9** | **Risk Assessment Engine** | **26** | **Complete** |
| **Total** | **Full CyberSentinel Test Suite** | **558** | **All Passing** |
