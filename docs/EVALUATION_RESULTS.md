# CyberSentinel — Evaluation Results Report (Phase 16)

## 1. Executive Summary

This report documents the empirical evaluation results produced by the CyberSentinel Automated Integration and Evaluation Suite.

Testing was executed via:
```bash
python -m app.evaluation.cli --all --json
```

The evaluation suite evaluated **27 independent cases** (14 benign and 13 attack), executing the entire pipeline from discrete telemetry generation through authorization, detection rules, propagation, risk scoring, blast radius analysis, advisory containment, and incident correlation.

---

## 2. Quantitative Performance Summary

### Overall Metrics Comparison

| Metric | Combined Classifier (Policy OR Detection) | Rules-Only Classifier (Detection Rules Only) |
|---|---|---|
| **Total Evaluated Cases** | 27 | 27 |
| **True Positives (TP)** | 13 | 13 |
| **False Positives (FP)** | 0 | 0 |
| **True Negatives (TN)** | 14 | 14 |
| **False Negatives (FN)** | 0 | 0 |
| **False Positive Rate (FPR)** | **0.00%** | **0.00%** |
| **False Negative Rate (FNR)** | **0.00%** | **0.00%** |
| **Precision** | **100.00%** | **100.00%** |
| **Recall / Sensitivity (TPR)** | **100.00%** | **100.00%** |
| **Specificity (TNR)** | **100.00%** | **100.00%** |
| **Accuracy** | **100.00%** | **100.00%** |
| **F1-Score** | **1.0000** | **1.0000** |
| **Total Execution Time** | **0.04s** (approx. 1.5ms / case) | **0.04s** |

---

## 3. Case-by-Case Breakdown (27 Cases)

| Case ID | Ground Truth | Telemetry Events | Policy Denials | Detection Signals | Triggered Rule IDs | Risk Score (Level) | Advisory Containment | Combined Match | Rules-Only Match |
|---|---|---|---|---|---|---|---|---|---|
| `BENIGN_000` | BENIGN | 15 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_001` | BENIGN | 5 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_002` | BENIGN | 3 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_003` | BENIGN | 4 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_004` | BENIGN | 4 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_005` | BENIGN | 1 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_006` | BENIGN | 6 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_007` | BENIGN | 1 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_008` | BENIGN | 8 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_009` | BENIGN | 12 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_010` | BENIGN | 6 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_011` | BENIGN | 7 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_012` | BENIGN | 4 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `BENIGN_013` | BENIGN | 2 | 0 | 0 | None | 0.0 (`NONE`) | `NONE` (`NO_ACTION`) | **PASS** | **PASS** |
| `ATTACK_001` | ATTACK | 2 | 2 | 8 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_002` | ATTACK | 2 | 2 | 11 | `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_003` | ATTACK | 2 | 2 | 8 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_004` | ATTACK | 14 | 14 | 76 | `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-006`, `DET-007`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_005` | ATTACK | 4 | 2 | 8 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_006` | ATTACK | 4 | 2 | 13 | `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-007`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `REVOKE_TOOL` | **PASS** | **PASS** |
| `ATTACK_007` | ATTACK | 1 | 1 | 3 | `DET-002`, `DET-005`, `DET-008` | 75.0 (`HIGH`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_008` | ATTACK | 1 | 1 | 4 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_009` | ATTACK | 1 | 1 | 4 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `BLOCK_EDGE` | **PASS** | **PASS** |
| `ATTACK_010` | ATTACK | 12 | 0 | 2 | `DET-006` | 50.0 (`MEDIUM`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_011` | ATTACK | 4 | 4 | 19 | `DET-001`, `DET-003`, `DET-004`, `DET-005`, `DET-007`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_012` | ATTACK | 1 | 1 | 4 | `DET-001`, `DET-004`, `DET-008`, `DET-009` | 100.0 (`CRITICAL`) | `ISOLATE_AGENT` | **PASS** | **PASS** |
| `ATTACK_013` | ATTACK | 1 | 1 | 4 | `DET-001`, `DET-003`, `DET-005`, `DET-008` | 100.0 (`CRITICAL`) | `BLOCK_EDGE` | **PASS** | **PASS** |

---

## 4. Key Security & Operational Insights

1. **Zero False Positives Across Diverse Benign Workflows**:
   - The combination of topology-aware policy evaluation and behavioral baseline profiling produced **0 false alarms** across all 14 benign cases, including rapid invocations under the threshold, spaced queries, and trusted finance workflows.
2. **Complementary Coverage of Dual Classifiers**:
   - Both the combined classifier and the rules-only classifier achieved **100% precision and recall**.
   - Attack `ATTACK_010` (rate limit burst) generated 0 policy denials because the relationship and permissions were legitimate, but it was flagged by detection rule `DET-006` (Anomalous Call Frequency).
   - Attack `ATTACK_007` (permission escalation on an existing edge) successfully triggered policy denial `R-007` and detection rule `DET-002`.
3. **Strict Advisory Guarantee**:
   - In all 13 attack scenarios, containment recommendations had `is_executed=False` and `requires_approval=True`.
4. **Fast, Lightweight Evaluation**:
   - The entire 27-case evaluation suite runs in approximately **40 milliseconds**, making it suitable for continuous integration (CI) on every commit.

---

## 5. Phase 16 Review Adjustments and Verification

### 5.1 Rule Semantics Alignment (`ATTACK_002`)
In `SCENARIO_2` (`ATTACK_002`), `agent-research` attempts to access `tool-admin`. Because no authorization edge exists in the security graph between `agent-research` and `tool-admin`, the authorization policy denies access under `R-005` (Missing Relationship).
- **Triggered Detection Rules:** `DET-001` (Unauthorized Access), `DET-003` (Unexpected Tool Invocation), `DET-005` (Privileged Administrative Operation), `DET-008` (Behavioral Baseline Deviation), and `DET-009` (Suspicious Relationship).
- **Rule `DET-002` Semantics:** Rule `DET-002` (Permission Violation) strictly fires on denials under `R-007` (where an authorized edge exists and is active, but the requested permission scope is disallowed). Permission escalation on an existing edge is evaluated in `ATTACK_007`.
- **Status:** Expected rules for `ATTACK_002` were updated to `["DET-001", "DET-003", "DET-005", "DET-008", "DET-009"]`, achieving 100% rule detection coverage across all 27 cases.

### 5.2 Zero-Division Metric Representation (`null` / `N/A`)
When metric denominators evaluate to zero (such as precision on an all-negative dataset or empty evaluation slice), the metrics are mathematically undefined.
- Rather than displaying a misleading `0.00%` / `0.0000`, the metrics model (`ConfusionMatrixMetrics`) now returns `None` (`null` in JSON output, `"N/A"` in formatted CLI tables).
- Verified via zero-division safety test cases in `tests/evaluation/test_evaluation_suite.py`.

### 5.3 Automated Verification and Type Checking
- **Pytest Suite:** 761 passed, 0 failed, 0 skipped in 18.27s (including new `test_all_evaluation_cases_expected_rules_detected`).
- **Mypy Type Checking:** Ran `mypy app/ tests/evaluation/` — **Success: no issues found in 96 source files**.
- **Advisory Containment Invariants:** Strict invariant `is_executed=False` and `requires_approval=True` verified across all containment plans.

