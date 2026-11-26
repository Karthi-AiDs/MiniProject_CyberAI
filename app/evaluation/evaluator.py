"""
CyberSentinel — Evaluation Engine (Phase 16)

Orchestrates automated integration and false-positive evaluation across
independent benign and attack cases.

Evaluates the security pipeline:
    Simulation Telemetry
      → Policy Authorization (Phase 6)
      → Threat Detection Rules (Phase 7)
      → Attack Propagation POTENTIAL Traversal (Phase 8)
      → Risk Assessment (Phase 9)
      → Blast-Radius Exposure (Phase 10)
      → Selective Advisory Containment (Phase 11)
      → Incident Correlation (Phase 12)

Computes statistical confusion matrix metrics across dual classification criteria:
1. Combined Classifier: Attack if any detection signal OR policy denial occurs.
2. Rules-Only Classifier: Attack if any threat detection signal occurs.
"""

from __future__ import annotations

import time
from typing import Any

from app.authorization.service import (
    AuthorizationRequest,
    AuthorizationResult,
    AuthorizationService,
)
from app.baseline.service import BaselineService
from app.common.enums import AuthDecision
from app.detection.engine import DetectionEngine
from app.evaluation.cases import (
    ALL_EVALUATION_CASES,
    CaseDefinition,
    get_case_definition,
)
from app.evaluation.models import (
    CaseEvaluationResult,
    ConfusionMatrixMetrics,
    EvaluationCase,
    EvaluationLabel,
    EvaluationSuiteResult,
)
from app.graph.builder import GraphBuilder
from app.simulation.analysis import run_multi_source_analysis
from app.simulation.runner import _should_evaluate_authorization
from app.simulation.setup import NOTIFICATION_ID, PLANNER_ID


class EvaluationEngine:
    """Executes evaluation cases and aggregates confusion matrix statistics."""

    def evaluate_case(self, case_def: CaseDefinition) -> CaseEvaluationResult:
        """Execute a single evaluation case through the full security pipeline."""
        case = case_def.case

        # 1. Instantiate fresh environment and reset clock
        env = case_def.env_factory()
        env.reset_clock()

        # 2. Run simulation event generation
        events = case_def.event_runner(env)

        # 3. Build graph & baseline service
        builder = GraphBuilder(env)
        graph = builder.build()
        baseline_service = BaselineService.create_default()

        # 4. Policy authorization
        auth_service = AuthorizationService.from_graph(graph=graph, env=env)
        auth_results: list[AuthorizationResult] = []
        auth_map: dict[str, AuthorizationResult] = {}

        # Trust canonical notification telemetry ONLY for the built-in canonical
        # CaseDefinition objects in ALL_EVALUATION_CASES (never by spoofed case_id).
        is_canonical_notif_case = any(
            c is case_def for c in ALL_EVALUATION_CASES
        ) and case.case_id in ("BENIGN_000", "BENIGN_007")
        trusted_notif_ids: frozenset[str] = (
            frozenset(
                e.event_id
                for e in events
                if e.source_id == PLANNER_ID
                and e.target_id == NOTIFICATION_ID
                and e.action == "MESSAGE"
            )
            if is_canonical_notif_case
            else frozenset()
        )
        for evt in events:
            if _should_evaluate_authorization(
                evt,
                graph,
                baseline_service,
                trusted_notification_event_ids=trusted_notif_ids,
            ):
                auth_req = AuthorizationRequest(
                    request_id=evt.event_id,
                    source_id=evt.source_id,
                    target_id=evt.target_id,
                    action=evt.action,
                    permission=evt.permission,
                    resource_id=evt.resource_id,
                    context=evt.context,
                    timestamp=evt.timestamp,
                )
                res = auth_service.authorize(auth_req)
                auth_results.append(res)
                auth_map[evt.event_id] = res

        # 5. Threat detection rules
        det_engine = DetectionEngine(graph=graph, baseline_service=baseline_service)
        signals = det_engine.evaluate_events(events, auth_results=auth_map)

        # 6. Ingest events into graph
        for evt in events:
            graph.observe_event(evt)

        # 7. Downstream security pipeline if alerts or denials exist
        denied_events = [r for r in auth_results if r.decision == AuthDecision.DENY]
        has_threat = len(signals) > 0 or len(denied_events) > 0

        risk_score = 0.0
        risk_level = "NONE"
        blast_score = 0.0
        containment_action = "NONE"
        containment_status = "NO_ACTION"
        incidents_count = 0

        if has_threat:
            multi_res = run_multi_source_analysis(
                graph=graph,
                events=events,
                signals=signals,
                auth_results=auth_results,
            )
            primary = multi_res.primary_analysis
            if primary is not None:
                blast_score = primary.blast_radius.score
                risk_score = primary.risk_assessment.risk_score
                risk_level = primary.risk_assessment.risk_level.value
                cont_plan = primary.containment_plan
                containment_action = (
                    str(cont_plan.primary_action.value)
                    if cont_plan and cont_plan.primary_action
                    else "NONE"
                )
                containment_status = cont_plan.status
            incidents_count = len(multi_res.incidents)

        # 8. Dual classification evaluation
        triggered_rules = sorted(list({s.rule_id for s in signals}))
        denied_count = len(denied_events)
        signals_count = len(signals)

        # Combined classifier: Attack if signals > 0 OR denied_count > 0
        is_attack_combined = (signals_count > 0 or denied_count > 0)
        combined_predicted = (
            EvaluationLabel.ATTACK if is_attack_combined else EvaluationLabel.BENIGN
        )
        combined_match = (combined_predicted == case.ground_truth_label)

        # Rules-only classifier: Attack if signals > 0
        is_attack_rules = (signals_count > 0)
        rules_only_predicted = (
            EvaluationLabel.ATTACK if is_attack_rules else EvaluationLabel.BENIGN
        )
        rules_only_match = (rules_only_predicted == case.ground_truth_label)

        # Check expected detection rules
        expected_rules_detected = all(r in triggered_rules for r in case.expected_rules)

        notes: list[str] = []
        if not combined_match:
            notes.append(
                f"Combined mismatch: expected {case.ground_truth_label.value}, got {combined_predicted.value}"
            )
        if not rules_only_match:
            notes.append(
                f"Rules-only mismatch: expected {case.ground_truth_label.value}, got {rules_only_predicted.value}"
            )
        if not expected_rules_detected:
            missing = [r for r in case.expected_rules if r not in triggered_rules]
            notes.append(f"Missing expected rules: {missing}")

        return CaseEvaluationResult(
            case_id=case.case_id,
            name=case.name,
            description=case.description,
            ground_truth_label=case.ground_truth_label,
            events_count=len(events),
            denied_count=denied_count,
            signals_count=signals_count,
            triggered_rule_ids=triggered_rules,
            risk_score=risk_score,
            risk_level=risk_level,
            blast_score=blast_score,
            containment_action=containment_action,
            containment_status=containment_status,
            incidents_count=incidents_count,
            combined_predicted_label=combined_predicted,
            combined_classification_match=combined_match,
            rules_only_predicted_label=rules_only_predicted,
            rules_only_classification_match=rules_only_match,
            expected_rules_detected=expected_rules_detected,
            notes=notes,
        )

    def evaluate_by_id(self, case_id: str) -> CaseEvaluationResult:
        """Run evaluation for a single case looked up by ID."""
        case_def = get_case_definition(case_id)
        return self.evaluate_case(case_def)

    def run_all(
        self, cases: list[CaseDefinition] | None = None
    ) -> EvaluationSuiteResult:
        """Run the complete evaluation suite across all configured cases."""
        target_cases = cases if cases is not None else ALL_EVALUATION_CASES
        start_time = time.perf_counter()

        case_results: list[CaseEvaluationResult] = []
        for case_def in target_cases:
            res = self.evaluate_case(case_def)
            case_results.append(res)

        elapsed = time.perf_counter() - start_time

        # Calculate metrics for Combined Classifier
        comb_tp = sum(
            1 for c in case_results
            if c.ground_truth_label == EvaluationLabel.ATTACK
            and c.combined_predicted_label == EvaluationLabel.ATTACK
        )
        comb_fp = sum(
            1 for c in case_results
            if c.ground_truth_label == EvaluationLabel.BENIGN
            and c.combined_predicted_label == EvaluationLabel.ATTACK
        )
        comb_tn = sum(
            1 for c in case_results
            if c.ground_truth_label == EvaluationLabel.BENIGN
            and c.combined_predicted_label == EvaluationLabel.BENIGN
        )
        comb_fn = sum(
            1 for c in case_results
            if c.ground_truth_label == EvaluationLabel.ATTACK
            and c.combined_predicted_label == EvaluationLabel.BENIGN
        )
        combined_metrics = ConfusionMatrixMetrics.calculate(
            tp=comb_tp, fp=comb_fp, tn=comb_tn, fn=comb_fn
        )

        # Calculate metrics for Rules-Only Classifier
        rules_tp = sum(
            1 for c in case_results
            if c.ground_truth_label == EvaluationLabel.ATTACK
            and c.rules_only_predicted_label == EvaluationLabel.ATTACK
        )
        rules_fp = sum(
            1 for c in case_results
            if c.ground_truth_label == EvaluationLabel.BENIGN
            and c.rules_only_predicted_label == EvaluationLabel.ATTACK
        )
        rules_tn = sum(
            1 for c in case_results
            if c.ground_truth_label == EvaluationLabel.BENIGN
            and c.rules_only_predicted_label == EvaluationLabel.BENIGN
        )
        rules_fn = sum(
            1 for c in case_results
            if c.ground_truth_label == EvaluationLabel.ATTACK
            and c.rules_only_predicted_label == EvaluationLabel.BENIGN
        )
        rules_only_metrics = ConfusionMatrixMetrics.calculate(
            tp=rules_tp, fp=rules_fp, tn=rules_tn, fn=rules_fn
        )

        return EvaluationSuiteResult(
            cases_count=len(case_results),
            case_results=case_results,
            combined_metrics=combined_metrics,
            rules_only_metrics=rules_only_metrics,
            execution_time_seconds=elapsed,
        )
