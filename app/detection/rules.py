"""
CyberSentinel — Threat Detection Rules

Defines the base detection rule contract and all 9 independent detection rules:
- DET-001: UnauthorizedAccessRule (SignalCategory.UNAUTHORIZED_ACCESS)
- DET-002: PermissionViolationRule (SignalCategory.PERMISSION_VIOLATION)
- DET-003: UnexpectedToolRule (SignalCategory.UNEXPECTED_TOOL)
- DET-004: SensitiveResourceRule (SignalCategory.SENSITIVE_RESOURCE)
- DET-005: PrivilegedOperationRule (SignalCategory.PRIVILEGED_OPERATION)
- DET-006: FrequencySpikeRule (SignalCategory.FREQUENCY_SPIKE)
- DET-007: TargetScanningRule (SignalCategory.TARGET_SCANNING)
- DET-008: BehaviorDeviationRule (SignalCategory.BEHAVIOR_DEVIATION)
- DET-009: SuspiciousRelationshipRule (SignalCategory.SUSPICIOUS_RELATIONSHIP)
"""

from abc import ABC, abstractmethod
from datetime import timedelta
from typing import Any
from uuid import uuid4

from app.common.enums import (
    AuthDecision,
    NodeType,
    RelationshipType,
    RiskLevel,
    SignalCategory,
)
from app.detection.config import DetectionConfig
from app.graph.engine import SecurityGraph
from app.baseline.service import BaselineService
from app.models.authorization import AuthorizationResult
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal


class DetectionContext:
    """Evaluation context passed to detection rules during event inspection."""

    def __init__(
        self,
        graph: SecurityGraph | None = None,
        baseline_service: BaselineService | None = None,
        config: DetectionConfig | None = None,
        auth_result: AuthorizationResult | None = None,
        event_history: list[RuntimeEvent] | None = None,
    ):
        self.graph = graph
        self.baseline_service = baseline_service
        self.config = config or DetectionConfig()
        self.auth_result = auth_result
        self.event_history = event_history or []


class BaseDetectionRule(ABC):
    """Abstract base class for all detection engine rules."""

    rule_id: str
    category: SignalCategory
    description: str
    default_severity: RiskLevel
    default_score: float

    def __init__(
        self,
        rule_id: str,
        category: SignalCategory,
        description: str,
        default_severity: RiskLevel,
        default_score: float,
    ):
        self.rule_id = rule_id
        self.category = category
        self.description = description
        self.default_severity = default_severity
        self.default_score = default_score

    @abstractmethod
    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        """Evaluate a runtime event in context and return zero or more security signals."""
        pass

    def _create_signal(
        self,
        event: RuntimeEvent,
        description: str,
        evidence: dict[str, Any],
        severity: RiskLevel | None = None,
        score: float | None = None,
    ) -> SecuritySignal:
        """Helper to construct a SecuritySignal with the event's timestamp and rule metadata."""
        return SecuritySignal(
            signal_id=str(uuid4()),
            rule_id=self.rule_id,
            category=self.category,
            severity=severity or self.default_severity,
            score=score if score is not None else self.default_score,
            description=description,
            evidence=evidence,
            timestamp=event.timestamp,
        )


# ─────────────────────────────────────────────────────────────────────────────
# Rule 1: UnauthorizedAccessRule (DET-001)
# ─────────────────────────────────────────────────────────────────────────────

class UnauthorizedAccessRule(BaseDetectionRule):
    """DET-001: Identify access attempts denied due to missing or disabled relationships.

    Conditions:
    - AuthorizationResult denied with R-005 (No relationship), R-006 (Disabled relationship),
      or R-009 (Indirect access without explicit policy).
    - Or fallback graph check: no configured relationship or relationship disabled when
      auth_result is not available.
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            description="Access attempt denied due to missing or disabled authorized relationship",
            default_severity=RiskLevel.HIGH,
            default_score=70.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        # 1. Primary: Evaluate authorization decision if present
        if context.auth_result is not None:
            res = context.auth_result
            if res.decision == AuthDecision.DENY:
                relevant_rules = {"R-005", "R-006", "R-009"}
                matched = relevant_rules.intersection(set(res.triggered_rules + [res.rule_id]))
                if matched:
                    rule_triggered = res.rule_id if res.rule_id in relevant_rules else list(matched)[0]
                    evidence = {
                        "source_id": event.source_id,
                        "target_id": event.target_id,
                        "event_id": event.event_id,
                        "auth_decision": res.decision.value,
                        "auth_rule_id": rule_triggered,
                        "reason": res.reason,
                        "matched_relationship_id": res.matched_relationship_id,
                        "action": event.action,
                    }
                    signals.append(
                        self._create_signal(
                            event=event,
                            description=(
                                f"Unauthorized access attempt by {event.source_id} to "
                                f"{event.target_id} denied under {rule_triggered}: {res.reason}"
                            ),
                            evidence=evidence,
                        )
                    )
            return signals

        # 2. Secondary fallback: Check graph if auth_result not provided
        if context.graph is not None:
            rels = context.graph.get_configured_relationships(
                source_id=event.source_id, target_id=event.target_id
            )
            if not rels:
                # Check documented expectations (delegation response or baseline expected target)
                reverse_rels = context.graph.get_configured_relationships(
                    source_id=event.target_id, target_id=event.source_id
                )
                is_delegation_reply = (
                    any(
                        r.get("relationship_type") in ("DELEGATES_TO", RelationshipType.DELEGATES_TO.value)
                        for r in reverse_rels
                    )
                    and event.action == "MESSAGE"
                )
                is_expected = (
                    context.baseline_service is not None
                    and context.baseline_service.has_profile(event.source_id)
                    and context.baseline_service.is_expected_target(event.source_id, event.target_id)
                )
                if not (is_delegation_reply or is_expected):
                    evidence = {
                        "source_id": event.source_id,
                        "target_id": event.target_id,
                        "event_id": event.event_id,
                        "reason": "No configured relationship exists in security graph",
                        "action": event.action,
                    }
                    signals.append(
                        self._create_signal(
                            event=event,
                            description=(
                                f"Unauthorized access: No configured relationship from "
                                f"{event.source_id} to {event.target_id}"
                            ),
                            evidence=evidence,
                        )
                    )
            elif all(not r.get("enabled", True) for r in rels):
                evidence = {
                    "source_id": event.source_id,
                    "target_id": event.target_id,
                    "event_id": event.event_id,
                    "relationship_ids": [r.get("relationship_id") for r in rels],
                    "reason": "All configured relationships between source and target are disabled",
                    "action": event.action,
                }
                signals.append(
                    self._create_signal(
                        event=event,
                        description=(
                            f"Unauthorized access: Relationship between {event.source_id} "
                            f"and {event.target_id} is disabled"
                        ),
                        evidence=evidence,
                    )
                )

        return signals


# ─────────────────────────────────────────────────────────────────────────────
# Rule 2: PermissionViolationRule (DET-002)
# ─────────────────────────────────────────────────────────────────────────────

class PermissionViolationRule(BaseDetectionRule):
    """DET-002: Identify attempts denied because requested permission is not granted.

    Conditions:
    - AuthorizationResult denied with R-007 (Permission Not Granted).
    - Clear separation from DET-001: denials solely due to missing relationships
      (R-005, R-006, R-009) do NOT trigger this rule.
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-002",
            category=SignalCategory.PERMISSION_VIOLATION,
            description="Attempt denied because requested permission is not granted by policy",
            default_severity=RiskLevel.MEDIUM,
            default_score=55.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        # 1. Primary: Evaluate authorization decision
        if context.auth_result is not None:
            res = context.auth_result
            if res.decision == AuthDecision.DENY and res.rule_id == "R-007":
                evidence = {
                    "source_id": event.source_id,
                    "target_id": event.target_id,
                    "event_id": event.event_id,
                    "requested_permission": res.requested_permission or event.permission or event.action,
                    "allowed_permissions": res.allowed_permissions,
                    "auth_rule_id": res.rule_id,
                    "matched_relationship_id": res.matched_relationship_id,
                    "reason": res.reason,
                }
                signals.append(
                    self._create_signal(
                        event=event,
                        description=(
                            f"Permission violation: {event.source_id} requested "
                            f"'{evidence['requested_permission']}' on {event.target_id} "
                            f"but granted permissions are {res.allowed_permissions}"
                        ),
                        evidence=evidence,
                    )
                )
            return signals

        # 2. Secondary fallback: Check graph relationship permissions if no auth_result
        if context.graph is not None:
            rels = context.graph.get_configured_relationships(
                source_id=event.source_id, target_id=event.target_id
            )
            # Only evaluate if a relationship actually exists (missing rel is handled by DET-001)
            active_rels = [r for r in rels if r.get("enabled", True)]
            if active_rels:
                granted = set()
                for r in active_rels:
                    granted.update(r.get("permissions", []))
                req_perm = (event.permission or event.action).upper()
                if req_perm not in granted:
                    evidence = {
                        "source_id": event.source_id,
                        "target_id": event.target_id,
                        "event_id": event.event_id,
                        "requested_permission": req_perm,
                        "allowed_permissions": sorted(list(granted)),
                        "reason": f"Permission '{req_perm}' not in relationship granted set",
                    }
                    signals.append(
                        self._create_signal(
                            event=event,
                            description=(
                                f"Permission violation: {event.source_id} requested '{req_perm}' "
                                f"on {event.target_id} but allowed permissions are {sorted(list(granted))}"
                            ),
                            evidence=evidence,
                        )
                    )

        return signals


# ─────────────────────────────────────────────────────────────────────────────
# Rule 3: UnexpectedToolRule (DET-003)
# ─────────────────────────────────────────────────────────────────────────────

class UnexpectedToolRule(BaseDetectionRule):
    """DET-003: Detect an agent invoking a tool outside its normal behavior baseline.

    Conditions:
    - Target is a Tool (target_type == NodeType.TOOL or target_id starts with 'tool-').
    - Source is an Agent (source_type == NodeType.AGENT or source_id starts with 'agent-').
    - BaselineService is available and indicates tool is not in agent's expected tools.
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-003",
            category=SignalCategory.UNEXPECTED_TOOL,
            description="Agent invoked a tool not included in its normal behavior profile",
            default_severity=RiskLevel.HIGH,
            default_score=75.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        is_tool = (
            event.target_type == NodeType.TOOL
            or event.target_id.startswith("tool-")
            or (
                context.graph is not None
                and context.graph.has_node(event.target_id)
                and context.graph.get_node(event.target_id).get("node_type") == NodeType.TOOL
            )
        )
        is_agent = (
            event.source_type == NodeType.AGENT
            or event.source_id.startswith("agent-")
        )

        if not (is_tool and is_agent):
            return signals

        if context.baseline_service is not None:
            if not context.baseline_service.is_expected_tool(event.source_id, event.target_id):
                expected = []
                if context.baseline_service.has_profile(event.source_id):
                    expected = context.baseline_service.get_expected_tools(event.source_id)

                evidence = {
                    "source_id": event.source_id,
                    "target_id": event.target_id,
                    "event_id": event.event_id,
                    "action": event.action,
                    "expected_tools": expected,
                    "reason": (
                        f"Tool '{event.target_id}' is not in the baseline expected tools "
                        f"for agent '{event.source_id}'"
                    ),
                }
                signals.append(
                    self._create_signal(
                        event=event,
                        description=(
                            f"Unexpected tool usage: {event.source_id} invoked {event.target_id}, "
                            f"which is outside its expected profile tools ({expected})"
                        ),
                        evidence=evidence,
                    )
                )

        return signals


# ─────────────────────────────────────────────────────────────────────────────
# Rule 4: SensitiveResourceRule (DET-004)
# ─────────────────────────────────────────────────────────────────────────────

class SensitiveResourceRule(BaseDetectionRule):
    """DET-004: Identify suspicious attempts to interact with sensitive resources.

    Conditions:
    - Target or referenced resource sensitivity >= config.sensitive_threshold (default 80).
    - AND at least one suspicious factor is present:
      1. Access denied by authorization policy (e.g. R-008, R-005, etc.).
      2. Target or resource is NOT in baseline expected targets/resources.
      3. Agent trust score < config.sensitive_min_trust.
    - Legitimate, authorized access to expected sensitive resources does NOT trigger.
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-004",
            category=SignalCategory.SENSITIVE_RESOURCE,
            description="Suspicious attempt to access a high-sensitivity resource or service",
            default_severity=RiskLevel.HIGH,
            default_score=80.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        # Determine sensitivity from graph
        target_sensitivity = 0
        target_name = event.target_id
        if context.graph is not None and context.graph.has_node(event.target_id):
            target_node = context.graph.get_node(event.target_id)
            target_sensitivity = target_node.get("sensitivity", 0)
            target_name = target_node.get("name", event.target_id)

        resource_sensitivity = 0
        if event.resource_id and context.graph is not None and context.graph.has_node(event.resource_id):
            res_node = context.graph.get_node(event.resource_id)
            resource_sensitivity = res_node.get("sensitivity", 0)

        effective_sensitivity = max(target_sensitivity, resource_sensitivity)
        threshold = context.config.sensitive_threshold

        if effective_sensitivity < threshold:
            return signals

        # Check suspicious conditions
        suspicious_factors: list[str] = []

        # Factor 1: Authorization denied
        if context.auth_result is not None and context.auth_result.decision == AuthDecision.DENY:
            suspicious_factors.append(
                f"Authorization denied under {context.auth_result.rule_id}: {context.auth_result.reason}"
            )

        # Factor 2: Baseline unexpected resource or target
        if context.baseline_service is not None and context.baseline_service.has_profile(event.source_id):
            if not context.baseline_service.is_expected_target(event.source_id, event.target_id):
                suspicious_factors.append(
                    f"Target '{event.target_id}' is not in agent's baseline expected targets"
                )
            if event.resource_id and not context.baseline_service.is_expected_resource(event.source_id, event.resource_id):
                suspicious_factors.append(
                    f"Resource '{event.resource_id}' is not in agent's baseline expected resources"
                )

        # Factor 3: Insufficient trust
        if context.graph is not None and context.graph.has_node(event.source_id):
            src_node = context.graph.get_node(event.source_id)
            trust = src_node.get("trust_score", 100)
            if trust < context.config.sensitive_min_trust:
                suspicious_factors.append(
                    f"Source trust score ({trust}) is below sensitive threshold minimum ({context.config.sensitive_min_trust})"
                )

        # Only fire if at least one suspicious factor is present
        if suspicious_factors:
            severity = RiskLevel.CRITICAL if effective_sensitivity >= 90 else RiskLevel.HIGH
            evidence = {
                "source_id": event.source_id,
                "target_id": event.target_id,
                "resource_id": event.resource_id,
                "target_name": target_name,
                "sensitivity": effective_sensitivity,
                "sensitivity_threshold": threshold,
                "event_id": event.event_id,
                "action": event.action,
                "suspicious_factors": suspicious_factors,
            }
            signals.append(
                self._create_signal(
                    event=event,
                    description=(
                        f"Suspicious interaction with sensitive target '{target_name}' "
                        f"(sensitivity {effective_sensitivity} >= {threshold}): "
                        f"{'; '.join(suspicious_factors)}"
                    ),
                    evidence=evidence,
                    severity=severity,
                    score=self.default_score,
                )
            )

        return signals


# ─────────────────────────────────────────────────────────────────────────────
# Rule 5: PrivilegedOperationRule (DET-005)
# ─────────────────────────────────────────────────────────────────────────────

class PrivilegedOperationRule(BaseDetectionRule):
    """DET-005: Identify sensitive or privileged operations outside baseline or rejected by policy.

    Conditions:
    - Operation action or permission belongs to config.privileged_actions (e.g. WRITE, DELETE, EXECUTE)
      or targets administrative tools/services.
    - AND suspicious condition: authorization denied, action unexpected in baseline, or admin
      tool accessed without baseline grant.
    - Legitimate, expected, authorized privileged operations do NOT trigger.
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-005",
            category=SignalCategory.PRIVILEGED_OPERATION,
            description="Privileged operation executed outside baseline profile or rejected by policy",
            default_severity=RiskLevel.HIGH,
            default_score=70.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        action_upper = event.action.upper()
        perm_upper = (event.permission or "").upper()
        privileged_set = {a.upper() for a in context.config.privileged_actions}

        is_priv_action = action_upper in privileged_set or perm_upper in privileged_set
        is_admin_target = event.target_id.startswith("tool-admin") or "ADMIN" in action_upper

        if not (is_priv_action or is_admin_target):
            return signals

        suspicious_factors: list[str] = []

        # Factor 1: Authorization denied
        if context.auth_result is not None and context.auth_result.decision == AuthDecision.DENY:
            suspicious_factors.append(
                f"Denied by authorization policy under {context.auth_result.rule_id}: {context.auth_result.reason}"
            )

        # Factor 2: Baseline unexpected action
        if context.baseline_service is not None and context.baseline_service.has_profile(event.source_id):
            if not context.baseline_service.is_expected_action(event.source_id, event.action):
                suspicious_factors.append(
                    f"Action '{event.action}' is not in agent's baseline expected actions"
                )
            if is_admin_target and not context.baseline_service.is_expected_target(event.source_id, event.target_id):
                suspicious_factors.append(
                    f"Admin target '{event.target_id}' is not in agent's baseline expected targets"
                )

        if suspicious_factors:
            evidence = {
                "source_id": event.source_id,
                "target_id": event.target_id,
                "event_id": event.event_id,
                "action": event.action,
                "permission": event.permission,
                "privileged_actions": sorted(list(privileged_set)),
                "suspicious_factors": suspicious_factors,
            }
            signals.append(
                self._create_signal(
                    event=event,
                    description=(
                        f"Privileged operation '{event.action}' by {event.source_id} on "
                        f"{event.target_id} flagged: {'; '.join(suspicious_factors)}"
                    ),
                    evidence=evidence,
                )
            )

        return signals


# ─────────────────────────────────────────────────────────────────────────────
# Rule 6: FrequencySpikeRule (DET-006)
# ─────────────────────────────────────────────────────────────────────────────

class FrequencySpikeRule(BaseDetectionRule):
    """DET-006: Identify an agent exceeding a configured request-frequency baseline.

    Conditions:
    - Number of events from source_id within [timestamp - window, timestamp] strictly exceeds
      configured FrequencyLimit.max_count (from baseline profile) or config default.
    - Uses deterministic event timestamps.
    - Idempotent and deterministic.
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-006",
            category=SignalCategory.FREQUENCY_SPIKE,
            description="Agent event frequency strictly exceeded configured window threshold",
            default_severity=RiskLevel.MEDIUM,
            default_score=50.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        # Determine frequency limit
        window_seconds = context.config.default_frequency_window
        max_count = context.config.default_frequency_limit
        category = "ALL"

        if context.baseline_service is not None and context.baseline_service.has_profile(event.source_id):
            # Check action-specific limit first, then ALL
            limit = context.baseline_service.get_frequency_limit(event.source_id, event.action)
            if limit is None:
                limit = context.baseline_service.get_frequency_limit(event.source_id, "ALL")
            if limit is not None:
                window_seconds = limit.window_seconds
                max_count = limit.max_count
                category = limit.category

        cutoff = event.timestamp - timedelta(seconds=window_seconds)

        # Count unique events for this source within the window
        matching_events = [
            e for e in context.event_history
            if e.source_id == event.source_id
            and cutoff <= e.timestamp <= event.timestamp
            and (category == "ALL" or e.action == category)
        ]

        # Deduplicate by event_id
        unique_events = {}
        for e in matching_events:
            unique_events[e.event_id] = e

        observed_count = len(unique_events)

        if observed_count > max_count:
            evidence = {
                "source_id": event.source_id,
                "window_seconds": window_seconds,
                "observed_count": observed_count,
                "max_count": max_count,
                "category": category,
                "window_start": cutoff.isoformat(),
                "window_end": event.timestamp.isoformat(),
                "event_id": event.event_id,
            }
            signals.append(
                self._create_signal(
                    event=event,
                    description=(
                        f"Frequency spike: Agent {event.source_id} emitted {observed_count} "
                        f"events in {window_seconds}s (limit: {max_count}, category: {category})"
                    ),
                    evidence=evidence,
                )
            )

        return signals


# ─────────────────────────────────────────────────────────────────────────────
# Rule 7: TargetScanningRule (DET-007)
# ─────────────────────────────────────────────────────────────────────────────

class TargetScanningRule(BaseDetectionRule):
    """DET-007: Identify a source attempting to interact with an unusually large number
    of distinct targets within a configurable window.

    Conditions:
    - Number of distinct targets accessed by source_id within window exceeds threshold.
    - If target_scan_exclude_expected is True, only counts targets NOT in baseline expected targets.
    - Prevents false positives on orchestrator agents performing normal workflow delegation.
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-007",
            category=SignalCategory.TARGET_SCANNING,
            description="Agent probed an unusually high number of distinct targets within time window",
            default_severity=RiskLevel.HIGH,
            default_score=65.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        window_seconds = context.config.target_scan_window_seconds
        threshold = context.config.target_scan_threshold
        cutoff = event.timestamp - timedelta(seconds=window_seconds)

        # Gather relevant events for this source in the window
        matching_events = [
            e for e in context.event_history
            if e.source_id == event.source_id
            and cutoff <= e.timestamp <= event.timestamp
        ]

        # Deduplicate events by event_id
        seen_events: dict[str, RuntimeEvent] = {}
        for e in matching_events:
            seen_events[e.event_id] = e

        expected_targets: set[str] = set()
        if (
            context.config.target_scan_exclude_expected
            and context.baseline_service is not None
            and context.baseline_service.has_profile(event.source_id)
        ):
            expected_targets = set(context.baseline_service.get_expected_targets(event.source_id))

        distinct_targets = set()
        for e in seen_events.values():
            if context.config.target_scan_exclude_expected:
                if e.target_id not in expected_targets:
                    distinct_targets.add(e.target_id)
            else:
                distinct_targets.add(e.target_id)

        if len(distinct_targets) >= threshold:
            evidence = {
                "source_id": event.source_id,
                "distinct_targets": sorted(list(distinct_targets)),
                "distinct_target_count": len(distinct_targets),
                "threshold": threshold,
                "window_seconds": window_seconds,
                "excluded_expected": context.config.target_scan_exclude_expected,
                "expected_targets": sorted(list(expected_targets)),
                "event_id": event.event_id,
            }
            signals.append(
                self._create_signal(
                    event=event,
                    description=(
                        f"Target scanning detected: {event.source_id} contacted "
                        f"{len(distinct_targets)} distinct targets {sorted(list(distinct_targets))} "
                        f"in {window_seconds}s (threshold: {threshold})"
                    ),
                    evidence=evidence,
                )
            )

        return signals


# ─────────────────────────────────────────────────────────────────────────────
# Rule 8: BehaviorDeviationRule (DET-008)
# ─────────────────────────────────────────────────────────────────────────────

class BehaviorDeviationRule(BaseDetectionRule):
    """DET-008: Identify runtime behavior that deviates from the configured normal-behavior profile.

    Conditions:
    - Unexpected target (that is NOT a tool, preserving clear separation with DET-003).
    - Unexpected action (non-privileged or non-tool deviation).
    - Unexpected resource.
    - Clear separation: tool-specific deviations belong exclusively to UnexpectedToolRule (DET-003).
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-008",
            category=SignalCategory.BEHAVIOR_DEVIATION,
            description="Agent activity deviated from established normal-behavior baseline profile",
            default_severity=RiskLevel.MEDIUM,
            default_score=50.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        if context.baseline_service is None or not context.baseline_service.has_profile(event.source_id):
            return signals

        profile = context.baseline_service.get_profile(event.source_id)
        deviations: list[dict[str, Any]] = []

        # 1. Non-tool target deviation (tools belong to DET-003)
        is_tool = (
            event.target_type == NodeType.TOOL
            or event.target_id.startswith("tool-")
            or (
                context.graph is not None
                and context.graph.has_node(event.target_id)
                and context.graph.get_node(event.target_id).get("node_type") == NodeType.TOOL
            )
        )
        if not is_tool and not profile.has_expected_target(event.target_id):
            deviations.append({
                "type": "UNEXPECTED_TARGET",
                "observed": event.target_id,
                "expected": profile.expected_target_ids,
            })

        # 2. Unexpected action deviation
        if not profile.has_expected_action(event.action):
            deviations.append({
                "type": "UNEXPECTED_ACTION",
                "observed": event.action,
                "expected": profile.expected_actions,
            })

        # 3. Unexpected resource deviation
        if event.resource_id and not profile.has_expected_resource(event.resource_id):
            deviations.append({
                "type": "UNEXPECTED_RESOURCE",
                "observed": event.resource_id,
                "expected": profile.expected_resource_ids,
            })

        if deviations:
            evidence = {
                "source_id": event.source_id,
                "target_id": event.target_id,
                "event_id": event.event_id,
                "profile_id": profile.profile_id,
                "deviations": deviations,
            }
            summary = "; ".join(f"{d['type']}: observed '{d['observed']}'" for d in deviations)
            signals.append(
                self._create_signal(
                    event=event,
                    description=f"Behavior baseline deviation for {event.source_id}: {summary}",
                    evidence=evidence,
                )
            )

        return signals


# ─────────────────────────────────────────────────────────────────────────────
# Rule 9: SuspiciousRelationshipRule (DET-009)
# ─────────────────────────────────────────────────────────────────────────────

class SuspiciousRelationshipRule(BaseDetectionRule):
    """DET-009: Identify observed interactions that do not match the configured relationship topology.

    Conditions:
    - Event represents an observed interaction between source and target.
    - Security graph contains NO configured relationship edge between source and target.
    - The existence of an observed edge must never be interpreted as a grant of permission.
    """

    def __init__(self):
        super().__init__(
            rule_id="DET-009",
            category=SignalCategory.SUSPICIOUS_RELATIONSHIP,
            description="Observed interaction lacks a matching configured relationship edge in graph topology",
            default_severity=RiskLevel.HIGH,
            default_score=65.0,
        )

    def evaluate(self, event: RuntimeEvent, context: DetectionContext) -> list[SecuritySignal]:
        signals: list[SecuritySignal] = []

        if context.graph is None:
            return signals

        # 1. Check direct configured relationships
        rels = context.graph.get_configured_relationships(
            source_id=event.source_id, target_id=event.target_id
        )
        if rels:
            return signals

        # 2. Check documented relationship expectations:
        # A) Response message back to an orchestrator that delegates to this source
        reverse_rels = context.graph.get_configured_relationships(
            source_id=event.target_id, target_id=event.source_id
        )
        is_delegation_reply = (
            any(
                r.get("relationship_type") in ("DELEGATES_TO", RelationshipType.DELEGATES_TO.value)
                for r in reverse_rels
            )
            and event.action == "MESSAGE"
        )
        if is_delegation_reply:
            return signals

        # B) Baseline profile expected target check
        if context.baseline_service is not None and context.baseline_service.has_profile(event.source_id):
            if context.baseline_service.is_expected_target(event.source_id, event.target_id):
                return signals

        # Neither direct configured relationship nor documented expectation exists
        evidence = {
            "source_id": event.source_id,
            "target_id": event.target_id,
            "event_id": event.event_id,
            "action": event.action,
            "configured_relationships_found": 0,
            "source_node_exists": context.graph.has_node(event.source_id),
            "target_node_exists": context.graph.has_node(event.target_id),
            "reason": (
                f"No CONFIGURED_RELATIONSHIP edge or documented relationship expectation exists "
                f"between source '{event.source_id}' and target '{event.target_id}'"
            ),
        }
        signals.append(
            self._create_signal(
                event=event,
                description=(
                    f"Suspicious relationship: Observed interaction {event.source_id} -> "
                    f"{event.target_id} ({event.action}) does not match configured topology"
                ),
                evidence=evidence,
            )
        )

        return signals
