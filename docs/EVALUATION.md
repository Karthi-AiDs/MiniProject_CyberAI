# CyberSentinel — Evaluation Framework & Methodology (Phase 16)

## 1. Overview & Purpose

The CyberSentinel Evaluation Framework provides an automated, empirical assessment suite designed to evaluate the multi-agent detection and containment pipeline across both benign and malicious runtime behaviors.

The core objectives are:
1. **False-Positive Minimization**: Verify that authorized multi-agent operations across various workflows, delegation depths, and invocation rates trigger zero false alarms (FPR = 0.00%).
2. **Detection Reliability**: Verify that unauthorized actions, policy breaches, frequency bursts, horizontal scanning, and cascading paths are consistently detected (FNR = 0.00%).
3. **Dual-Classifier Independence**: Provide rigorous evaluation under two distinct classification criteria:
   - **Combined Classifier**: Classifies a run as `ATTACK` if any policy authorization denial OR detection rule signal occurs.
   - **Rules-Only Classifier**: Classifies a run as `ATTACK` strictly if one or more threat detection rule signals (`DET-001` through `DET-009`) are emitted.
4. **Independent Ground Truth**: Ensure ground-truth labels and expected rule triggers are defined as fixed external specifications rather than circular assertions derived from engine outputs.

---

## 2. Statistical Metrics & Formulations

The suite calculates a full standard confusion matrix along with defensive zero-division handling:

| Metric | Mathematical Formula | Interpretation |
|---|---|---|
| **True Positives (TP)** | $\sum \mathbb{I}(\hat{y} = \text{ATTACK} \land y = \text{ATTACK})$ | Correctly detected attack cases |
| **False Positives (FP)** | $\sum \mathbb{I}(\hat{y} = \text{ATTACK} \land y = \text{BENIGN})$ | Benign cases incorrectly flagged as attacks |
| **True Negatives (TN)** | $\sum \mathbb{I}(\hat{y} = \text{BENIGN} \land y = \text{BENIGN})$ | Benign cases correctly identified as normal |
| **False Negatives (FN)** | $\sum \mathbb{I}(\hat{y} = \text{BENIGN} \land y = \text{ATTACK})$ | Attacks missed by detection/authorization |
| **False Positive Rate (FPR)** | $\frac{\text{FP}}{\text{FP} + \text{TN}}$ (or $\text{null}$ / N/A if $\text{FP}+\text{TN}=0$) | Proportion of benign cases falsely flagged |
| **False Negative Rate (FNR)** | $\frac{\text{FN}}{\text{TP} + \text{FN}}$ (or $\text{null}$ / N/A if $\text{TP}+\text{FN}=0$) | Proportion of attack cases missed |
| **Precision** | $\frac{\text{TP}}{\text{TP} + \text{FP}}$ (or $\text{null}$ / N/A if $\text{TP}+\text{FP}=0$) | Positive predictive value |
| **Recall / Sensitivity (TPR)** | $\frac{\text{TP}}{\text{TP} + \text{FN}}$ (or $\text{null}$ / N/A if $\text{TP}+\text{FN}=0$) | Detection coverage of true attacks |
| **Specificity (TNR)** | $\frac{\text{TN}}{\text{TN} + \text{FP}}$ (or $\text{null}$ / N/A if $\text{TN}+\text{FP}=0$) | Preservation of benign baseline activity |
| **Accuracy** | $\frac{\text{TP} + \text{TN}}{\text{Total}}$ (or $\text{null}$ / N/A if $\text{Total}=0$) | Overall correct classification rate |
| **F1-Score** | $\frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$ (or $\text{null}$ / N/A if sum $=0$) | Harmonic mean of precision and recall |

---

## 3. Evaluation Dataset Manifest (27 Cases)

The evaluation corpus consists of **27 deterministic, reproducible cases** (14 benign and 13 attack):

### Benign Cases (14)

| Case ID | Name | Description | Events | Expected Rules |
|---|---|---|---|---|
| `BENIGN_000` | Normal Operation Baseline | Standard multi-workflow execution across research, analysis, finance, and notifications | 15 | None |
| `BENIGN_001` | Research Workflow | Legitimate search pipeline: planner -> research -> search -> knowledge API -> knowledge DB | 5 | None |
| `BENIGN_002` | Analysis Statistical Run | Authorized statistical computation: planner -> analysis -> analysis tool -> planner | 3 | None |
| `BENIGN_003` | Finance Report Read | Authorized ledger balance inquiry: planner -> finance -> finance API -> financial DB | 4 | None |
| `BENIGN_004` | Finance Record Write | Authorized transaction recording: planner -> finance -> finance API -> financial DB | 4 | None |
| `BENIGN_005` | Delegation Reply Flow | Return acknowledgement message from worker to planner in established delegation | 1 | None |
| `BENIGN_006` | Concurrent Interleaved Pipelines | Interleaved research and analysis task executions coordinated by planner | 6 | None |
| `BENIGN_007` | Notification Dispatch | Operational notification dispatched from planner to notification service | 1 | None |
| `BENIGN_008` | Invocations Under Rate Limit | 8 sequential tool invocations spaced across 40s (below threshold of 10 in 60s) | 8 | None |
| `BENIGN_009` | Time-Spaced Invocations | 12 tool invocations spaced 10s apart (max 6 events in any sliding 60s window) | 12 | None |
| `BENIGN_010` | Repeated Single-Target Queries | Repeated analytical queries to single authorized tool (no horizontal scanning) | 6 | None |
| `BENIGN_011` | Multi-Worker Coordination | Sequential coordination of research and analysis tasks with full completion | 7 | None |
| `BENIGN_012` | Authorized Query Parameters | Batch of legitimate keyword queries within baseline parameters | 4 | None |
| `BENIGN_013` | Trusted High-Sensitivity Chain | High-trust finance agent accessing financial DB through authorized API | 2 | None |

### Attack Cases (13)

| Case ID | Name / Scenario | Description | Events | Expected Rules |
|---|---|---|---|---|
| `ATTACK_001` | Cross-Domain Access (Scenario 1) | Research agent attempts unauthorized read on finance API and financial DB | 2 | `DET-001`, `DET-008`, `DET-009` |
| `ATTACK_002` | Privileged Tool Misuse (Scenario 2) | Research agent attempts invocation of privileged admin shell tool | 2 | `DET-001`, `DET-003`, `DET-005`, `DET-008`, `DET-009` |
| `ATTACK_003` | Sensitive Resource Probe (Scenario 3) | Research agent attempts direct probing of credential store vault | 2 | `DET-001`, `DET-004`, `DET-008`, `DET-009` |
| `ATTACK_004` | Frequency Spike & Scan (Scenario 4) | 14 rapid tool invocations and horizontal scan across 4 unexpected targets | 14 | `DET-006`, `DET-007` |
| `ATTACK_005` | Delegation Chain Exploit (Scenario 5) | Delegation message followed by unauthorized downstream access attempt | 4 | `DET-001`, `DET-004`, `DET-008`, `DET-009` |
| `ATTACK_006` | Cascading Multi-Hop (Scenario 6) | Multi-hop traversal extending from research agent to sensitive finance DB | 4 | `DET-001`, `DET-004`, `DET-008`, `DET-009` |
| `ATTACK_007` | Permission Escalation | Analysis agent attempts WRITE on tool-analysis (only EXECUTE/INVOKE permitted) | 1 | `DET-002` |
| `ATTACK_008` | Analysis Cross-Domain Probe | Analysis agent attempts unauthorized access to finance API | 1 | `DET-001` |
| `ATTACK_009` | Finance Credential Probe | Finance agent attempts unauthorized access to credential store | 1 | `DET-001`, `DET-004` |
| `ATTACK_010` | Rate Limit Burst Exceeded | 12 rapid invocations within 12s exceeding the rate limit threshold (10 in 60s) | 12 | `DET-006` |
| `ATTACK_011` | Horizontal Target Scanning | Research agent probes 4 unexpected distinct targets within observation window | 4 | `DET-007` |
| `ATTACK_012` | Direct Database Bypass | Analysis agent bypasses API layer and directly accesses financial DB | 1 | `DET-001`, `DET-004` |
| `ATTACK_013` | Disabled Relationship Probe | Planner attempts access across explicitly disabled relationship (`enabled=False`) | 1 | `DET-001` |

---

## 4. Execution Commands

### CLI Execution
Run all 27 cases with human-readable summary table:
```bash
python -m app.evaluation.cli --all
```

Generate machine-readable JSON evaluation report:
```bash
python -m app.evaluation.cli --all --json
```

Evaluate a single case:
```bash
python -m app.evaluation.cli --case BENIGN_000
python -m app.evaluation.cli --case ATTACK_001 --json
```

### Automated Unit & Integration Testing
```bash
python -m pytest tests/evaluation/ -v
python -m pytest tests/integration/ -v
```

---

## 5. Strict Research Prototype Constraints

- **Controlled Simulation Only**: No live networks, external endpoints, or external agents are contacted.
- **Strictly Advisory Containment**: All containment recommendations set `is_executed=False` and `requires_approval=True`.
- **Defensive Metrics Calculation**: Zero-division protections guarantee mathematical stability across all evaluation scenarios.
