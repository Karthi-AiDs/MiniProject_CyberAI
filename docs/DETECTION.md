# CyberSentinel — Rule-Based Threat Detection Engine
## Phase 7 Architecture and Technical Specification

---

## 1. Executive Summary and Role

The **Rule-Based Threat Detection Engine** provides deterministic, explainable, and localized security monitoring for multi-agent systems. It continuously evaluates observed runtime telemetry against the dynamic security graph, authorization policy decisions, normal-behavior baseline profiles, and statistical counting windows.

The detection engine answers:
> **"Does this runtime behavior satisfy one or more configured suspicious-behavior rules, and what concrete evidence supports that conclusion?"**

It strictly decouples threat detection from policy enforcement, propagation analysis, and containment:
- **Zero Enforcement Mutation**: Does not block actions in real-time or mutate simulation state.
- **Zero Topology Mutation**: Does not modify nodes or edges in the dynamic security graph.
- **Zero Baseline Mutation**: Does not alter agent profiles or frequency thresholds.
- **Structured Findings**: Outputs immutable [SecuritySignal](file:///c:/Users/admin/Desktop/CyberSentinel/app/models/signal.py) objects carrying evidence, rule ID, category, severity, and localized score.

---

## 2. Detection Engine Architecture

```
                               ┌─────────────────────────────┐
                               │     Phase 3 Telemetry       │
                               │        RuntimeEvent         │
                               └──────────────┬──────────────┘
                                              │
                      ┌───────────────────────┼───────────────────────┐
                      ▼                       ▼                       ▼
            ┌──────────────────┐    ┌──────────────────┐    ┌──────────────────┐
            │   Phase 4 Graph  │    │ Phase 5 Baseline │    │ Phase 6 Policy   │
            │  SecurityGraph   │    │ BaselineService  │    │  Authorization   │
            └─────────┬────────┘    └────────┬─────────┘    └────────┬─────────┘
                      │                      │                       │
                      └──────────────────────┼───────────────────────┘
                                             │
                                             ▼
                             ┌───────────────────────────────┐
                             │       DetectionContext        │
                             └───────────────┬───────────────┘
                                             │
                                             ▼
                             ┌───────────────────────────────┐
                             │        DetectionEngine        │
                             │ (Rule Registry & Deduplicator)│
                             └───────────────┬───────────────┘
                                             │
                 ┌───────────────────────────┼───────────────────────────┐
                 ▼                           ▼                           ▼
        ┌─────────────────┐         ┌─────────────────┐         ┌─────────────────┐
        │  DET-001 to 003 │         │  DET-004 to 006 │         │  DET-007 to 009 │
        │ Access, Perm,   │         │ Sensitive, Priv,│         │ Scanning, Dev,  │
        │ Tool Rules      │         │ Frequency Rules │         │ Topology Rules  │
        └────────┬────────┘         └────────┬────────┘         └────────┬────────┘
                 │                           │                           │
                 └───────────────────────────┼───────────────────────────┘
                                             │
                                             ▼
                             ┌───────────────────────────────┐
                             │       SecuritySignal(s)       │
                             │ (Immutable findings stream)   │
                             └───────────────┬───────────────┘
                                             │
                                             ▼
                             ┌───────────────────────────────┐
                             │  Phase 8 — Attack Propagation │
                             │           (Planned)           │
                             └───────────────────────────────┘
```

### Components

1. **[DetectionEngine](file:///c:/Users/admin/Desktop/CyberSentinel/app/detection/engine.py)**: Central orchestrator managing the rule registry, chronological sliding window history, event deduplication, and signal caching. Implements the `EventConsumer` protocol for zero-overhead integration with Phase 3 ingestion.
2. **[DetectionConfig](file:///c:/Users/admin/Desktop/CyberSentinel/app/detection/config.py)**: Centralized configuration containing tunable sensitivity thresholds, scan limits, frequency baselines, and enabled rule sets.
3. **[DetectionContext](file:///c:/Users/admin/Desktop/CyberSentinel/app/detection/rules.py)**: Transient evaluation payload providing safe, read-only references to the security graph, baseline service, configuration, optional authorization result, and ordered event history.
4. **[BaseDetectionRule](file:///c:/Users/admin/Desktop/CyberSentinel/app/detection/rules.py)**: Abstract base contract enforcing deterministic evaluation, stable rule IDs, and structured evidence emission.

---

## 3. The Nine Detection Rules

All 9 rules map directly to the canonical [SignalCategory](file:///c:/Users/admin/Desktop/CyberSentinel/app/common/enums.py) enum values:

| Rule ID | Rule Class | Category | Severity | Score | Primary Condition |
|---|---|---|---|---:|---|
| **`DET-001`** | `UnauthorizedAccessRule` | `UNAUTHORIZED_ACCESS` | `HIGH` | 70.0 | Authorization denial under `R-005` (no relationship), `R-006` (disabled relationship), or `R-009` (indirect path without policy). |
| **`DET-002`** | `PermissionViolationRule` | `PERMISSION_VIOLATION` | `MEDIUM` | 55.0 | Authorization denial under `R-007` (permission not granted by policy). Isolated from missing-relationship denials. |
| **`DET-003`** | `UnexpectedToolRule` | `UNEXPECTED_TOOL` | `HIGH` | 75.0 | Agent invokes a tool that is not present in its baseline `expected_tool_ids`. |
| **`DET-004`** | `SensitiveResourceRule` | `SENSITIVE_RESOURCE` | `HIGH` / `CRITICAL` | 80.0 | Target/resource sensitivity $\ge 80$ combined with a suspicious condition (authorization denied, unexpected baseline target, or low agent trust). |
| **`DET-005`** | `PrivilegedOperationRule` | `PRIVILEGED_OPERATION` | `HIGH` | 70.0 | Action/permission in privileged set (`WRITE`, `DELETE`, `EXECUTE`, `ADMIN`) combined with authorization denial or baseline deviation. |
| **`DET-006`** | `FrequencySpikeRule` | `FREQUENCY_SPIKE` | `MEDIUM` | 50.0 | Event count within a sliding window strictly exceeds `FrequencyLimit.max_count` from baseline profile or configuration. |
| **`DET-007`** | `TargetScanningRule` | `TARGET_SCANNING` | `HIGH` | 65.0 | Agent contacts $\ge$ threshold (default 3) distinct unexpected targets within sliding time window (default 60s). |
| **`DET-008`** | `BehaviorDeviationRule` | `BEHAVIOR_DEVIATION` | `MEDIUM` | 50.0 | Non-tool baseline deviations (unexpected target, unexpected action, unexpected resource). Tool deviations isolated to DET-003. |
| **`DET-009`** | `SuspiciousRelationshipRule` | `SUSPICIOUS_RELATIONSHIP` | `HIGH` | 65.0 | Observed interaction lacks a direct `CONFIGURED_RELATIONSHIP` edge or documented relationship expectation (e.g. delegation response). |

---

## 4. Rule Details & Evidence Schemas

### Rule 1: `UnauthorizedAccessRule` (`DET-001`)
- **Category**: `SignalCategory.UNAUTHORIZED_ACCESS`
- **Purpose**: Detect attempts by an agent to access targets without an authorized relationship or across disabled relationships.
- **Evidence Fields**:
  - `source_id`: Source agent identifier.
  - `target_id`: Target node identifier.
  - `event_id`: Runtime event ID.
  - `auth_decision`: "DENY"
  - `auth_rule_id`: "R-005", "R-006", or "R-009"
  - `reason`: Human-readable policy justification.
  - `matched_relationship_id`: Optional relationship identifier.
  - `action`: Requested operation.

### Rule 2: `PermissionViolationRule` (`DET-002`)
- **Category**: `SignalCategory.PERMISSION_VIOLATION`
- **Purpose**: Detect attempts where an authorized relationship exists, but the requested action exceeds granted permissions.
- **Overlap Control**: Denials caused by missing or disabled relationships (`R-005`, `R-006`, `R-009`) are handled by `DET-001` and strictly suppressed from `DET-002`.
- **Evidence Fields**:
  - `source_id`, `target_id`, `event_id`.
  - `requested_permission`: Normalized requested permission (e.g., `WRITE`).
  - `allowed_permissions`: List of permissions granted by relationship (e.g., `["READ"]`).
  - `auth_rule_id`: "R-007"
  - `reason`: Policy denial reason.

### Rule 3: `UnexpectedToolRule` (`DET-003`)
- **Category**: `SignalCategory.UNEXPECTED_TOOL`
- **Purpose**: Detect an agent invoking a tool outside its normal behavior baseline (e.g., Research Agent attempting to invoke Admin Tool).
- **Evidence Fields**:
  - `source_id`, `target_id`, `event_id`, `action`.
  - `expected_tools`: List of expected tool IDs from the agent's baseline profile.
  - `reason`: Explanation of baseline tool discrepancy.

### Rule 4: `SensitiveResourceRule` (`DET-004`)
- **Category**: `SignalCategory.SENSITIVE_RESOURCE`
- **Purpose**: Detect suspicious access to critical entities (Financial DB, Credential Store).
- **False-Positive Guard**: Legitimate authorized access to expected sensitive resources (e.g. Finance API accessing Financial DB) does NOT trigger.
- **Evidence Fields**:
  - `source_id`, `target_id`, `resource_id`, `target_name`.
  - `sensitivity`: Node sensitivity (e.g., 95).
  - `sensitivity_threshold`: Configured threshold (default 80).
  - `suspicious_factors`: Specific reasons triggered (e.g., `auth_denied`, `unexpected_target`, `insufficient_trust`).

### Rule 5: `PrivilegedOperationRule` (`DET-005`)
- **Category**: `SignalCategory.PRIVILEGED_OPERATION`
- **Purpose**: Flag privileged operations (`WRITE`, `DELETE`, `EXECUTE`, `ADMIN`) that deviate from normal baseline or are rejected by authorization.
- **Evidence Fields**:
  - `source_id`, `target_id`, `event_id`, `action`, `permission`.
  - `privileged_actions`: Configured privileged actions set.
  - `suspicious_factors`: Triggering conditions.

### Rule 6: `FrequencySpikeRule` (`DET-006`)
- **Category**: `SignalCategory.FREQUENCY_SPIKE`
- **Purpose**: Detect agents executing actions at rates strictly exceeding configured limits.
- **Window Semantics**:
  - Sliding window: $[T - \text{window\_seconds}, T]$ where $T$ is event timestamp.
  - Uses deterministic event timestamps for reproducible replays.
  - Duplicate events (`event_id`) are deduplicated and do not inflate counts.
- **Evidence Fields**:
  - `source_id`, `window_seconds`, `observed_count`, `max_count`, `category`, `window_start`, `window_end`.

### Rule 7: `TargetScanningRule` (`DET-007`)
- **Category**: `SignalCategory.TARGET_SCANNING`
- **Purpose**: Detect reconnaissance activity where an agent rapidly contacts multiple distinct targets.
- **False-Positive Guard**: If `target_scan_exclude_expected` is True, targets present in the agent's baseline profile (e.g. Planner contacting Research, Analysis, Finance) are excluded from the scan count.
- **Evidence Fields**:
  - `source_id`, `distinct_targets`, `distinct_target_count`, `threshold`, `window_seconds`, `excluded_expected`.

### Rule 8: `BehaviorDeviationRule` (`DET-008`)
- **Category**: `SignalCategory.BEHAVIOR_DEVIATION`
- **Purpose**: Detect general baseline deviations (unexpected non-tool targets, unexpected actions, unexpected resources).
- **Separation**: Tool invocations are exclusively evaluated by `DET-003`.
- **Evidence Fields**:
  - `source_id`, `target_id`, `event_id`, `profile_id`.
  - `deviations`: List of deviations with observed vs expected values.

### Rule 9: `SuspiciousRelationshipRule` (`DET-009`)
- **Category**: `SignalCategory.SUSPICIOUS_RELATIONSHIP`
- **Purpose**: Detect observed interactions that have no direct configured relationship in the security graph.
- **Documented Relationship Expectations**: Automatically recognizes legitimate delegation responses (worker responding with `MESSAGE` to delegator) and baseline expected relationships.
- **Evidence Fields**:
  - `source_id`, `target_id`, `event_id`, `action`, `configured_relationships_found: 0`.

---

## 5. Deduplication, Determinism, and Fail-Closed Reliability (H01)

The engine guarantees deterministic, repeatable, and fail-closed execution:
1. **Idempotent Evaluation**: Evaluating the same `RuntimeEvent` (`event_id`) multiple times returns the cached signals without duplicating records in the signal stream.
2. **Timestamp-Based Windows**: All windowed rules (frequency spikes, target scanning) evaluate against `event.timestamp`, ensuring offline replays of simulation logs yield bit-for-bit identical signals.
3. **Deterministic Reset**: `engine.reset()` clears all internal caches, event history, and signal buffers between scenarios.
4. **Fail-Closed Rule Execution**:
   - Unexpected exceptions in any enabled rule are logged with structured metadata (`event_id`, `rule_id`, `error_type`) and re-raised as `DetectionRuleExecutionError` (chaining the original exception via `__cause__`, without exposing sensitive exception payloads).
   - Partial signals from earlier rules are **never** returned or committed on failure.
   - `event_id` is added to `_seen_events` and signals are cached **only after all enabled rules succeed**.
   - On failure, the candidate event is rolled back from `_event_history` so safe retries of the same `event_id` do not double-count frequency or scanning windows, while previously completed events remain intact.
   - Batch evaluation (`evaluate_events`), `EventIngestion` / `RuntimeMonitor` synchronous consumer dispatch (`__call__`), `ScenarioRunner`, and `EvaluationEngine` / CLI propagate `DetectionRuleExecutionError` rather than swallowing it; the CLIs exit with code `1` on analysis failure.

---

## 6. False-Positive Controls & Verification

The detection engine has been validated against legitimate multi-agent traffic:
- **`NORMAL_OPERATION` Verification**: The 15 events across the 4 canonical workflows in `NORMAL_OPERATION` produce **zero false-positive signals**.
- **Orchestrator Whitelisting**: Planner agent delegating tasks across multiple workers does not trigger `TargetScanningRule` because targets are part of its normal baseline profile.
- **Delegation Replies**: Worker agents replying to the planner with completed results do not trigger `SuspiciousRelationshipRule`.
- **Authorized Sensitive Access**: Services reading/writing to sensitive databases with valid credentials do not trigger `SensitiveResourceRule`.

---

## 7. How to Run the Tests

Execute the Phase 7 test suite:
```bash
python -m pytest tests/unit/test_detection.py -v --tb=short
```

Execute the full repository regression suite:
```bash
python -m pytest tests/ -v --tb=short
```
Expected output: **772 passed, 0 failed, 0 skipped** (46 tests in `tests/unit/test_detection.py`).
