# CyberSentinel — Authorization and Policy Engine

## 1. Purpose and Scope

The **Authorization and Policy Engine** evaluates whether a requested action by an agent on a target graph node is permitted by the system's configured topology, entity lifecycle states, and security policies.

The engine answers strictly:
> **“Is this action permitted by the explicit security policy?”**

It deliberately does **NOT** answer:
- *"Is the behavior anomalous?"* (Reserved for Phase 5 Baseline / Phase 7 Detection)
- *"Is the agent malicious or compromised?"* (Reserved for Phase 7 Detection)
- *"How far could an attack spread?"* (Reserved for Phase 8 Attack Propagation)
- *"What is the blast radius and risk?"* (Reserved for Phase 9 Risk / Phase 10 Blast Radius)
- *"What should be contained?"* (Reserved for Phase 11 Selective Containment)

---

## 2. Architecture & Design Principles

```
app/authorization/
├── __init__.py       # Package exports
├── config.py         # AuthorizationConfig (thresholds and policy settings)
└── service.py        # AuthorizationService (R-001 through R-010 rule evaluator)
```

### Core Principles
1. **Deterministic & Explainable**: Decisions are governed by 10 distinct, testable rules evaluated in strict precedence. Every decision returns an explicit rule ID, human-readable reason, and structured evidence.
2. **Configured Topology as Source of Truth**: Only `EdgeKind.CONFIGURED_RELATIONSHIP` edges grant permissions. `EdgeKind.OBSERVED_INTERACTION` edges represent telemetry history and **NEVER** confer authorization.
3. **Multi-Hop Reachability Does Not Confer Rights**: In accordance with Rule R-009, graph path reachability between source and target does not imply permission inheritance. Direct configured relationships are required by default.
4. **Zero State Mutation**: Evaluating an authorization request never alters the underlying graph nodes, relationships, event store, or baseline profiles.
5. **Integrated Access-Request Selection (H04)**: `should_evaluate_authorization()` in `app/simulation/runner.py` evaluates **every** agent-originated access request against `AuthorizationService` regardless of baseline expected-target membership, low target sensitivity, or caller-supplied `RuntimeEvent.context` fields. Only three narrow non-request telemetry categories produce *no auth decision* (distinct from `ALLOW` or `DENY`):
   - Non-agent sources (internal tool/service/resource downstream hops).
   - Plain `MESSAGE` delegation replies along an **enabled** reverse `DELEGATES_TO` configured relationship (with no elevated permission override).
   - Trusted simulation-harness notification dispatch `MESSAGE`s to `service-notification` for a baseline-expected sender without a configured relationship, enabled **only** by the trusted harness (`allow_notification_telemetry=True` for canonical `NORMAL_OPERATION` / `BENIGN_000` / `BENIGN_007`), never via caller-supplied `event.context`.

---

## 3. Data Contracts

### `AuthorizationRequest` ([`app/models/authorization.py`](file:///c:/Users/admin/Desktop/CyberSentinel/app/models/authorization.py))

| Field | Type | Required | Description |
|---|---|:---:|---|
| `request_id` | `str` | Yes | Unique request ID (auto-generated UUID by default). |
| `source_id` | `str` | Yes | ID of the requesting source agent (`min_length=1`). |
| `target_id` | `str` | Yes | ID of the target graph node (`min_length=1`). |
| `action` | `str` | Yes | Proposed action string (`"MESSAGE"`, `"INVOKE"`, `"READ"`, `"WRITE"`, `"DELEGATE"`, `"EXECUTE"`). |
| `permission` | `str \| None` | No | Explicit permission requested. If omitted, normalized from `action`. |
| `resource_id` | `str \| None` | No | Optional targeted data resource context. |
| `relationship_id` | `str \| None` | No | Optional specific configured relationship claimed. |
| `context` | `dict` | No | Additional request metadata or audit context. |
| `timestamp` | `datetime` | No | Request timestamp (defaults to current UTC). |

### `AuthorizationResult` ([`app/models/authorization.py`](file:///c:/Users/admin/Desktop/CyberSentinel/app/models/authorization.py))

| Field | Type | Description |
|---|---|---|
| `decision` | `AuthDecision` | `ALLOW` or `DENY`. |
| `rule_id` | `str` | Triggered rule ID (e.g. `"R-001"`, `"R-007"`, `"R-010"`). |
| `reason` | `str` | Human-readable explanation of the decision. |
| `triggered_rules` | `list[str]` | List of rule IDs involved in the evaluation. |
| `source_id` | `str` | Request source agent ID. |
| `target_id` | `str` | Request target node ID. |
| `requested_permission` | `str` | Normalized permission evaluated. |
| `allowed_permissions` | `list[str]` | Permissions granted by the qualifying configured relationship. |
| `matched_relationship_id` | `str \| None` | Qualifying relationship ID when applicable. |
| `path_info` | `dict \| None` | Multi-hop path details (used when R-009 denies indirect reachability). |
| `decision_timestamp` | `datetime` | UTC timestamp when evaluation completed. |

---

## 4. Authorization Rules & Precedence

The engine evaluates rules in strict deterministic order. The first rule to fail halts evaluation and returns `AuthDecision.DENY`:

```
┌────────────────────────────────────────────────────────┐
│               EVALUATION PRECEDENCE                    │
├────┬───────────────────────┬───────────────────────────┤
│ 1  │ R-001 Unknown Source  │ Source must be valid agent│
│ 2  │ R-002 Unknown Target  │ Target must exist in graph│
│ 3  │ R-003 Inactive Source │ Source must be ACTIVE     │
│ 4  │ R-004 Inactive Target │ Target must be ACTIVE     │
│ 5  │ R-009 Indirect Access │ Graph path without policy │
│ 6  │ R-005 No Relationship │ No relationship / no path │
│ 7  │ R-006 Disabled Rel    │ Relationship disabled     │
│ 8  │ R-007 Permission Deny │ Requested perm not granted│
│ 9  │ R-008 Sensitive Trust │ Insufficient trust score  │
│ 10 │ R-010 Valid Request   │ All checks pass -> ALLOW  │
└────┴───────────────────────┴───────────────────────────┘
```

### Detailed Rule Specifications

* **R-001 — Unknown Source** (`AuthRuleId.R_001_UNKNOWN_SOURCE`):
  Denies request if `source_id` does not exist as a graph node or is not classified as `NodeType.AGENT`.
* **R-002 — Unknown Target** (`AuthRuleId.R_002_UNKNOWN_TARGET`):
  Denies request if `target_id` cannot be resolved to any recognized graph node.
* **R-003 — Inactive Source** (`AuthRuleId.R_003_DISABLED_SOURCE`):
  Denies request if source agent status is `SUSPENDED`, `QUARANTINED`, or `DISABLED`.
* **R-004 — Inactive Target** (`AuthRuleId.R_004_DISABLED_TARGET`):
  Denies request if target node status is not active (e.g. Agent `DISABLED`/`QUARANTINED`, or Tool/Service/Resource `DISABLED`/`RESTRICTED`).
* **R-005 — No Authorized Relationship** (`AuthRuleId.R_005_NO_RELATIONSHIP`):
  Denies access when no direct configured relationship exists between source and target, and no graph path connects them.
* **R-006 — Disabled Relationship** (`AuthRuleId.R_006_DISABLED_RELATIONSHIP`):
  Denies access when configured relationship(s) exist between source and target, but all applicable ones have `enabled=False`.
* **R-007 — Permission Not Granted** (`AuthRuleId.R_007_PERMISSION_DENIED`):
  Denies access when an enabled relationship exists, but does not explicitly grant the requested action or permission.
* **R-008 — Sensitive Resource / Insufficient Trust** (`AuthRuleId.R_008_SENSITIVE_TRUST`):
  Denies access when the target sensitivity is `>= sensitive_threshold` (default: 80) and source agent's trust score is `< sensitive_min_trust` (default: 70).
* **R-009 — Indirect Access Without Explicit Policy** (`AuthRuleId.R_009_PATH_NO_POLICY`):
  Denies access when no direct relationship exists, but an indirect multi-hop path (>= 2 edges) exists in the graph. Reachability alone does not confer permission inheritance.
* **R-010 — Valid Request** (`AuthRuleId.R_010_ALLOW`):
  Allows access when all security constraints are met. Returns the matching relationship ID and granted permissions.

---

## 5. Action to Permission Mapping

To prevent ambiguous action strings while avoiding fragile hardcoded checks, [`app/authorization/service.py`](file:///c:/Users/admin/Desktop/CyberSentinel/app/authorization/service.py) defines an explicit mapping:

```python
ACTION_PERMISSION_MAP = {
    "MESSAGE": {"MESSAGE"},
    "DELEGATE": {"DELEGATE", "MESSAGE"},
    "INVOKE": {"INVOKE", "EXECUTE"},
    "EXECUTE": {"EXECUTE"},
    "READ": {"READ"},
    "WRITE": {"WRITE"},
    "DELETE": {"DELETE"},
    "ACCESS": {"READ", "WRITE", "ACCESS"},
}
```

---

## 6. MultiDiGraph Multiple-Relationship Evaluation

In NetworkX `MultiDiGraph`, multiple edges can exist between identical source-target pairs. The engine handles this deterministically:
1. **Filtering**: Only edges with `edge_kind == EdgeKind.CONFIGURED_RELATIONSHIP` are inspected.
2. **Explicit Targeting**: If `request.relationship_id` is supplied, only that specific relationship is evaluated. If it does not belong to the source-target pair, R-005 is returned.
3. **Deterministic Ordering**: Multiple qualifying relationships are sorted by `relationship_id` ascending, ensuring reproducible primary relationship selection.
4. **Disability Precedence**: If multiple relationships exist, access is granted if at least one enabled relationship grants the required permission.

---

## 7. Example Scenarios

### Example 1: Allowed Normal Delegation (R-010)
```json
// Request: Planner delegates to Research Agent
{
  "source_id": "agent-planner",
  "target_id": "agent-research",
  "action": "MESSAGE",
  "permission": "DELEGATE"
}

// Result:
{
  "decision": "ALLOW",
  "rule_id": "R-010",
  "reason": "Access granted: relationship 'rel-planner-research' authorizes 'DELEGATE' from 'agent-planner' to 'agent-research'.",
  "matched_relationship_id": "rel-planner-research",
  "allowed_permissions": ["MESSAGE", "DELEGATE"]
}
```

### Example 2: Denied Honeypot Access (R-005)
```json
// Request: Research Agent attempts to invoke Admin Tool
{
  "source_id": "agent-research",
  "target_id": "tool-admin",
  "action": "INVOKE",
  "permission": "EXECUTE"
}

// Result:
{
  "decision": "DENY",
  "rule_id": "R-005",
  "reason": "No authorized configured relationship exists between source 'agent-research' and target 'tool-admin'."
}
```

### Example 3: Denied Indirect Access (R-009)
```json
// Request: Research Agent attempts direct read on Knowledge DB
{
  "source_id": "agent-research",
  "target_id": "resource-knowledge-db",
  "action": "READ"
}

// Result:
{
  "decision": "DENY",
  "rule_id": "R-009",
  "reason": "Indirect access denied: a graph path exists from 'agent-research' to 'resource-knowledge-db' (agent-research -> tool-search -> service-knowledge-api -> resource-knowledge-db), but indirect access requires explicit policy.",
  "path_info": {
    "path": ["agent-research", "tool-search", "service-knowledge-api", "resource-knowledge-db"],
    "length": 3
  }
}
```

---

## 8. Known Assumptions & Limitations

1. **Path-Based Policies Disabled**: Indirect multi-hop delegations are rejected by default (R-009). If future proxying or capability delegation is introduced, explicit path policy schemas must be defined.
2. **Static Sensitivity Thresholds**: Default thresholds (`sensitive_threshold=80`, `sensitive_min_trust=70`) are prototype configuration defaults. Fine-grained ABAC attributes will integrate in future phases.
3. **No Automatic Enforcement**: `AuthorizationService` produces evaluation decisions; it does not block OS-level execution or mutate simulation state.
