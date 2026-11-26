"""
CyberSentinel — Integration Tests: End-to-End Multi-Agent Security Pipeline (Phase 16)

Tests full pipeline execution across telemetry generation, policy authorization,
threat detection, graph propagation, risk scoring, blast radius estimation,
advisory containment, and incident correlation.

Validates:
- Normal operation baseline purity (zero false alarms)
- Attack scenario detection, propagation, and incident correlation
- Strict advisory containment invariant (is_executed=False, requires_approval=True)
- Honest safe-region preservation reporting (Finding F3)
- Machine-readable evidence serialization with --json-detail (Finding F2)
"""

import json
import pytest
from unittest.mock import patch

from app.common.enums import AuthDecision, RiskLevel
from app.detection.errors import DetectionRuleExecutionError
from app.detection.engine import DetectionEngine
from app.evaluation.evaluator import EvaluationEngine
from app.evaluation.cases import get_case_definition
from app.simulation.runner import ScenarioRunner, ScenarioRunResult


class TestEndToEndSecurityPipeline:
    """End-to-end integration tests through the full 8-phase security pipeline."""

    def test_normal_operation_end_to_end(self):
        """Normal operation traverses the pipeline cleanly without false positive alerts."""
        runner = ScenarioRunner()
        res = runner.run("NORMAL_OPERATION")

        assert len(res.events) == 15
        assert len(res.signals) == 0
        assert res.summary["denied_actions_count"] == 0
        assert res.summary["signals_count"] == 0
        assert res.summary["risk_score"] == 0.0
        assert res.summary["risk_level"] == "NONE"
        assert res.summary["containment_status"] == "NO_ACTION"
        assert res.summary["primary_containment_action"] == "NONE"
        assert len(res.incidents) == 0

        # F3 check: CLI summary truthfully reports no disruption
        summary_text = res.format_cli_summary()
        assert "None disrupted (normal operation / no containment needed)" in summary_text

    @pytest.mark.parametrize("scenario_name", [
        "SCENARIO_1",
        "SCENARIO_2",
        "SCENARIO_3",
        "SCENARIO_4",
        "SCENARIO_5",
        "SCENARIO_6",
    ])
    def test_attack_scenarios_end_to_end(self, scenario_name: str):
        """Attack scenarios trigger policy denials or detection signals, risk, and incidents."""
        runner = ScenarioRunner()
        res = runner.run(scenario_name)

        assert len(res.events) > 0
        assert len(res.signals) > 0
        assert res.risk_assessment is not None
        assert res.risk_assessment.risk_score > 0
        assert res.risk_assessment.risk_level != RiskLevel.LOW
        assert res.containment_plan is not None
        assert len(res.incidents) > 0
        assert res.ground_truth["all_rules_detected"] is True

    def test_strict_advisory_containment_safety_invariants(self):
        """Containment recommendations across all scenarios are strictly non-executable."""
        runner = ScenarioRunner()
        for sc in ["SCENARIO_1", "SCENARIO_2", "SCENARIO_3", "SCENARIO_4", "SCENARIO_5", "SCENARIO_6"]:
            res = runner.run(sc)
            assert res.containment_plan is not None
            assert res.containment_plan.is_executed is False, f"{sc} containment must not be executed"
            assert res.containment_plan.requires_approval is True, f"{sc} containment must require approval"

    def test_safe_region_preservation_honest_reporting(self):
        """CLI summary distinguishes between no disruption, preserved nodes, and 0 preserved (Finding F3)."""
        runner = ScenarioRunner()

        # Scenario 1 recommends ISOLATE_AGENT for agent-research; preserved_healthy_nodes is empty
        res_s1 = runner.run("SCENARIO_1")
        summary_s1 = res_s1.format_cli_summary()
        assert "Preserved Healthy Agents:   None (full agent isolation / 0 preserved downstream)" in summary_s1

        # Normal operation: no disruption needed
        res_normal = runner.run("NORMAL_OPERATION")
        summary_normal = res_normal.format_cli_summary()
        assert "Preserved Healthy Agents:   None disrupted (normal operation / no containment needed)" in summary_normal

    def test_evidence_rich_serialization(self):
        """to_dict and to_json support include_evidence flag for deep inspection (Finding F2)."""
        runner = ScenarioRunner()
        res = runner.run("SCENARIO_1")

        # Compact summary (default)
        compact = res.to_dict(include_evidence=False)
        assert "evidence" not in compact
        assert compact["events_count"] == 2
        assert compact["signals_count"] > 0
        assert json.loads(res.to_json(include_evidence=False)) == compact

        # Detailed summary with full evidence
        detailed = res.to_dict(include_evidence=True)
        assert "evidence" in detailed
        evidence = detailed["evidence"]
        assert len(evidence["events"]) == len(res.events)
        assert len(evidence["authorization_results"]) == len(res.authorization_results)
        assert len(evidence["signals"]) == len(res.signals)
        assert evidence["propagation_result"] is not None
        assert evidence["risk_assessment"] is not None
        assert evidence["blast_radius"] is not None
        assert evidence["containment_plan"] is not None
        assert len(evidence["incidents"]) == len(res.incidents)

        # JSON serialization roundtrip
        json_str = res.to_json(include_evidence=True)
        reloaded = json.loads(json_str)
        assert reloaded["scenario_name"] == "SCENARIO_1"
        assert len(reloaded["evidence"]["signals"]) == len(res.signals)

    def test_pipeline_fails_closed_when_detection_rule_fails(self):
        """ScenarioRunner fails closed with DetectionRuleExecutionError when a rule fails."""
        runner = ScenarioRunner()

        with patch.object(DetectionEngine, "evaluate_events", side_effect=DetectionRuleExecutionError(
            rule_id="DET-CRASH",
            event_id="evt-sim-crash",
            message="Simulated crash during scenario execution",
        )):
            with pytest.raises(DetectionRuleExecutionError) as exc_info:
                runner.run("SCENARIO_1")

        assert exc_info.value.rule_id == "DET-CRASH"
        assert exc_info.value.event_id == "evt-sim-crash"

    def test_evaluation_engine_fails_closed_when_detection_rule_fails(self):
        """EvaluationEngine fails closed with DetectionRuleExecutionError; never misreports benign/FN."""
        engine = EvaluationEngine()
        case_def = get_case_definition("ATTACK_001")

        with patch.object(DetectionEngine, "evaluate_events", side_effect=DetectionRuleExecutionError(
            rule_id="DET-CRASH",
            event_id="evt-eval-crash",
            message="Simulated crash during case evaluation",
        )):
            with pytest.raises(DetectionRuleExecutionError) as exc_info:
                engine.evaluate_case(case_def)

        assert exc_info.value.rule_id == "DET-CRASH"
        assert exc_info.value.event_id == "evt-eval-crash"

