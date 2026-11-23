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
from app.blast_radius.engine import BlastRadiusEngine
from app.blast_radius.models import BlastRadius, BlastRadiusResult
from app.common.enums import AuthDecision
from app.containment.engine import ContainmentEngine
from app.containment.models import ContainmentPlan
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
from app.incidents.engine import IncidentCorrelationEngine
from app.incidents.models import IncidentCorrelationResult
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.propagation.engine import PropagationEngine, PropagationMode, PropagationRequest
from app.propagation.models import PropagationResult
from app.risk.engine import RiskEngine
from app.risk.models import RiskAssessmentRequest, RiskAssessmentResult
from app.simulation.runner import should_evaluate_authorization
from app.simulation.setup import RESEARCH_ID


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

        for evt in events:
            if should_evaluate_authorization(evt, graph, baseline_service):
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
            threat_source = RESEARCH_ID
            if signals:
                threat_source = signals[0].evidence.get("source_id", RESEARCH_ID)
            elif denied_events:
                threat_source = denied_events[0].source_id

            # Phase 8: Propagation
            prop_engine = PropagationEngine(graph)
            prop_res = prop_engine.analyze(
                PropagationRequest(source_id=threat_source, mode=PropagationMode.POTENTIAL)
            )

            # Phase 10: Blast Radius
            blast_engine = BlastRadiusEngine(graph)
            blast_res = blast_engine.analyze(
                source_id=threat_source, mode=PropagationMode.POTENTIAL
            )
            blast_score = blast_res.score

            # Phase 9: Risk
            risk_engine = RiskEngine()
            risk_res = risk_engine.assess(
                RiskAssessmentRequest(
                    source_id=threat_source,
                    signals=signals,
                    propagation_result=prop_res,
                )
            )
            risk_score = risk_res.risk_score
            risk_level = risk_res.risk_level.value

            # Phase 11: Containment
            cont_engine = ContainmentEngine(graph)
            cont_plan = cont_engine.recommend(
                source_id=threat_source,
                signals=signals,
                propagation=prop_res,
                blast_radius=blast_res,
                risk_assessment=risk_res,
                prefer_relationship_restrictions=True,
            )
            containment_action = (
                str(cont_plan.primary_action.value)
                if cont_plan and cont_plan.primary_action
                else "NONE"
            )
            containment_status = cont_plan.status

            # Phase 12: Incident Correlation
            inc_engine = IncidentCorrelationEngine()
            inc_res = inc_engine.correlate(
                signals=signals,
                events=events,
                propagation_results=[prop_res],
                attack_paths=prop_res.paths,
                risk_assessments=[risk_res],
                blast_radius_results=[blast_res],
                containment_plans=[cont_plan],
            )
            incidents_count = len(inc_res.incidents)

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
