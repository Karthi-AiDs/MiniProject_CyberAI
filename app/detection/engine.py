"""
CyberSentinel — Threat Detection Engine

Centralized, deterministic detection engine for identifying suspicious activity
in simulated multi-agent systems.

Evaluates runtime events, authorization decisions, graph relationships, and
normal-behavior baselines against 9 modular detection rules.
Produces structured SecuritySignal findings without mutating graph topology,
runtime events, baselines, or authorization results.
"""

from typing import Any
from bisect import bisect_right

from app.common.enums import SignalCategory
from app.common.errors import EntityNotFoundError, ValidationError
from app.common.logging import get_logger
from app.detection.config import DetectionConfig
from app.detection.errors import DetectionRuleExecutionError
from app.detection.rules import (
    BaseDetectionRule,
    DetectionContext,
    UnauthorizedAccessRule,
    PermissionViolationRule,
    UnexpectedToolRule,
    SensitiveResourceRule,
    PrivilegedOperationRule,
    FrequencySpikeRule,
    TargetScanningRule,
    BehaviorDeviationRule,
    SuspiciousRelationshipRule,
)
from app.graph.engine import SecurityGraph
from app.baseline.service import BaselineService
from app.models.authorization import AuthorizationResult
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal

logger = get_logger("detection.engine")


def build_default_rules() -> list[BaseDetectionRule]:
    """Instantiate the 9 default threat detection rules."""
    return [
        UnauthorizedAccessRule(),
        PermissionViolationRule(),
        UnexpectedToolRule(),
        SensitiveResourceRule(),
        PrivilegedOperationRule(),
        FrequencySpikeRule(),
        TargetScanningRule(),
        BehaviorDeviationRule(),
        SuspiciousRelationshipRule(),
    ]


class DetectionEngine:
    """Centralized, explainable threat detection engine."""

    def __init__(
        self,
        graph: SecurityGraph | None = None,
        baseline_service: BaselineService | None = None,
        config: DetectionConfig | None = None,
        rules: list[BaseDetectionRule] | None = None,
    ):
        self._graph = graph
        self._baseline_service = baseline_service
        self._config = config or DetectionConfig()

        # Rule registry: rule_id -> rule instance
        self._rules: dict[str, BaseDetectionRule] = {}
        rule_list = rules if rules is not None else build_default_rules()
        for r in rule_list:
            self.register_rule(r)

        # Internal state for deduplication and window history
        self._seen_events: set[str] = set()
        self._signals_by_event: dict[str, list[SecuritySignal]] = {}
        self._event_history: list[RuntimeEvent] = []
        self._all_signals: list[SecuritySignal] = []

    # ── Properties & Accessors ───────────────────────────────────────────────

    @property
    def config(self) -> DetectionConfig:
        return self._config

    @property
    def graph(self) -> SecurityGraph | None:
        return self._graph

    @property
    def baseline_service(self) -> BaselineService | None:
        return self._baseline_service

    @property
    def signals(self) -> list[SecuritySignal]:
        """Return all security signals emitted so far in generation order."""
        return list(self._all_signals)

    @property
    def total_signals(self) -> int:
        return len(self._all_signals)

    # ── Rule Registry Management ─────────────────────────────────────────────

    def register_rule(self, rule: BaseDetectionRule) -> None:
        """Register a detection rule in the engine registry."""
        if not rule.rule_id:
            raise ValidationError("Detection rule must have a non-empty rule_id", field="rule_id")
        self._rules[rule.rule_id] = rule

    def get_rule(self, rule_id: str) -> BaseDetectionRule:
        """Retrieve a rule by its rule_id.

        Raises:
            EntityNotFoundError: If the rule is not registered.
        """
        if rule_id not in self._rules:
            raise EntityNotFoundError("DetectionRule", rule_id)
        return self._rules[rule_id]

    def list_rules(self) -> list[BaseDetectionRule]:
        """Return all registered rules sorted deterministically by rule_id."""
        return [self._rules[k] for k in sorted(self._rules.keys())]

    def is_rule_enabled(self, rule_id: str) -> bool:
        """Check if a rule is currently enabled in config."""
        return rule_id in self._config.enabled_rules

    def enable_rule(self, rule_id: str) -> None:
        """Enable a rule by adding its rule_id to config.enabled_rules."""
        if rule_id not in self._rules:
            raise EntityNotFoundError("DetectionRule", rule_id)
        if rule_id not in self._config.enabled_rules:
            self._config.enabled_rules.append(rule_id)

    def disable_rule(self, rule_id: str) -> None:
        """Disable a rule by removing its rule_id from config.enabled_rules."""
        if rule_id in self._config.enabled_rules:
            self._config.enabled_rules.remove(rule_id)

    # ── Evaluation ───────────────────────────────────────────────────────────

    def evaluate_event(
        self,
        event: RuntimeEvent,
        auth_result: AuthorizationResult | None = None,
    ) -> list[SecuritySignal]:
        """Evaluate a single runtime event across all enabled rules.

        Idempotent: Re-evaluating an already-processed event_id returns the previously
        cached signals for that event, preventing duplicate alert generation.

        Args:
            event: The runtime event to inspect.
            auth_result: Optional authorization decision for the event.

        Returns:
            List of generated SecuritySignal objects (may be empty).
        """
        # 1. Idempotence / deduplication check
        if event.event_id in self._seen_events:
            return list(self._signals_by_event.get(event.event_id, []))

        # 2. Tentatively add event to history for windowed evaluation rules (DET-006, DET-007)
        self._add_to_history(event)

        context = DetectionContext(
            graph=self._graph,
            baseline_service=self._baseline_service,
            config=self._config,
            auth_result=auth_result,
            event_history=self._event_history,
        )

        event_signals: list[SecuritySignal] = []

        # 3. Evaluate every enabled rule independently
        for rule_id in sorted(self._rules.keys()):
            if not self.is_rule_enabled(rule_id):
                continue
            rule = self._rules[rule_id]
            try:
                rule_signals = rule.evaluate(event, context)
                event_signals.extend(rule_signals)
            except Exception as ex:
                # Rollback candidate event from _event_history so retries or subsequent
                # events cannot observe or double-count this failed evaluation
                self._remove_from_history(event)
                logger.error(
                    "Detection rule failure during event evaluation",
                    extra={
                        "event_id": event.event_id,
                        "rule_id": rule_id,
                        "error_type": type(ex).__name__,
                    },
                )
                raise DetectionRuleExecutionError(
                    rule_id=rule_id,
                    event_id=event.event_id,
                ) from ex

        # 4. Mark seen and commit cached signals ONLY after ALL enabled rules succeed
        self._seen_events.add(event.event_id)
        self._signals_by_event[event.event_id] = event_signals
        self._all_signals.extend(event_signals)

        return event_signals

    def evaluate_events(
        self,
        events: list[RuntimeEvent],
        auth_results: dict[str, AuthorizationResult] | None = None,
    ) -> list[SecuritySignal]:
        """Evaluate a batch/sequence of events in deterministic order.

        Args:
            events: Sequence of RuntimeEvent objects.
            auth_results: Optional mapping of event_id -> AuthorizationResult.

        Returns:
            All SecuritySignal objects generated across the batch.
        """
        all_new_signals: list[SecuritySignal] = []
        auth_map = auth_results or {}

        # Sort events by timestamp to ensure deterministic window progression
        sorted_events = sorted(events, key=lambda e: (e.timestamp, e.event_id))

        for event in sorted_events:
            res = auth_map.get(event.event_id)
            sigs = self.evaluate_event(event, auth_result=res)
            all_new_signals.extend(sigs)

        return all_new_signals

    # ── Consumer Integration ─────────────────────────────────────────────────

    def on_event(
        self,
        event: RuntimeEvent,
        auth_result: AuthorizationResult | None = None,
    ) -> list[SecuritySignal]:
        """Bridge method for event ingestion callbacks."""
        return self.evaluate_event(event, auth_result=auth_result)

    def __call__(self, event: RuntimeEvent) -> None:
        """Satisfies the EventConsumer protocol from app.monitoring.ingestion."""
        self.evaluate_event(event)

    # ── Queries ──────────────────────────────────────────────────────────────

    def get_signals_for_event(self, event_id: str) -> list[SecuritySignal]:
        """Retrieve signals generated by a specific event_id."""
        return list(self._signals_by_event.get(event_id, []))

    def get_signals_by_category(self, category: SignalCategory) -> list[SecuritySignal]:
        """Retrieve all signals matching a given SignalCategory."""
        return [s for s in self._all_signals if s.category == category]

    def get_signals_by_rule(self, rule_id: str) -> list[SecuritySignal]:
        """Retrieve all signals produced by a given rule_id."""
        return [s for s in self._all_signals if s.rule_id == rule_id]

    # ── State Reset ──────────────────────────────────────────────────────────

    def reset(self) -> None:
        """Reset internal engine state for clean, repeatable test runs."""
        self._seen_events.clear()
        self._signals_by_event.clear()
        self._event_history.clear()
        self._all_signals.clear()

    # ── Internal Helpers ─────────────────────────────────────────────────────

    def _add_to_history(self, event: RuntimeEvent) -> None:
        """Add event to history maintaining timestamp ordering."""
        # Fast path if events are strictly appended in order
        if not self._event_history or event.timestamp >= self._event_history[-1].timestamp:
            self._event_history.append(event)
        else:
            # Insert maintaining sorted order
            timestamps = [e.timestamp for e in self._event_history]
            idx = bisect_right(timestamps, event.timestamp)
            self._event_history.insert(idx, event)

    def _remove_from_history(self, event: RuntimeEvent) -> None:
        """Remove candidate event from history if it was tentatively added."""
        for i in range(len(self._event_history) - 1, -1, -1):
            if self._event_history[i].event_id == event.event_id:
                del self._event_history[i]
                break

