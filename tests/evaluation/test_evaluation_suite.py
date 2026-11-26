"""
CyberSentinel — Unit & Integration Tests: Evaluation Suite (Phase 16)

Tests:
- Confusion matrix metrics calculations and zero-division defensive handling
- Independent ground truth specifications & registry invariants
- Purity and zero false-positive rate across all 14 benign cases
- Complete attack detection and zero false-negative rate across all 13 attack cases
- Evaluation engine and CLI interface options
"""

import json
from unittest.mock import patch
import pytest

from app.evaluation.cases import (
    ALL_EVALUATION_CASES,
    CASES_BY_ID,
    get_case_definition,
    get_cases_by_label,
    get_cases_by_tag,
)
from app.evaluation.cli import main as evaluation_cli_main
from app.evaluation.evaluator import EvaluationEngine
from app.evaluation.models import (
    ConfusionMatrixMetrics,
    EvaluationCase,
    EvaluationLabel,
    EvaluationSuiteResult,
)


class TestConfusionMatrixMetrics:
    """Tests for statistical confusion matrix metrics and zero-division safety."""

    def test_perfect_classification(self):
        """All predictions match ground truth perfectly."""
        m = ConfusionMatrixMetrics.calculate(tp=10, fp=0, tn=14, fn=0)
        assert m.total == 24
        assert m.tp == 10
        assert m.fp == 0
        assert m.tn == 14
        assert m.fn == 0
        assert m.fpr == 0.0
        assert m.fnr == 0.0
        assert m.precision == 1.0
        assert m.recall == 1.0
        assert m.specificity == 1.0
        assert m.accuracy == 1.0
        assert m.f1_score == 1.0

    def test_zero_division_safety_empty_dataset(self):
        """Zero counts produce None (null / N/A) rather than misleading 0.0 values."""
        m = ConfusionMatrixMetrics.calculate(tp=0, fp=0, tn=0, fn=0)
        assert m.total == 0
        assert m.fpr is None
        assert m.fnr is None
        assert m.precision is None
        assert m.recall is None
        assert m.specificity is None
        assert m.accuracy is None
        assert m.f1_score is None

    def test_zero_division_no_positives(self):
        """All samples are negative (tn > 0, tp = 0, fp = 0, fn = 0): positive metrics are None."""
        m = ConfusionMatrixMetrics.calculate(tp=0, fp=0, tn=10, fn=0)
        assert m.total == 10
        assert m.fpr == 0.0
        assert m.specificity == 1.0
        assert m.accuracy == 1.0
        assert m.precision is None
        assert m.recall is None
        assert m.fnr is None
        assert m.f1_score is None

    def test_partial_classification_metrics(self):
        """Calculates correct rates for mixed outcomes."""
        # tp=8, fp=2, tn=7, fn=3 (total=20)
        # accuracy = (8+7)/20 = 15/20 = 0.75
        # precision = 8/(8+2) = 0.8
        # recall = 8/(8+3) = 8/11 ~ 0.7273
        # specificity = 7/(7+2) = 7/9 ~ 0.7778
        # fpr = 2/(2+7) = 2/9 ~ 0.2222
        # fnr = 3/(8+3) = 3/11 ~ 0.2727
        m = ConfusionMatrixMetrics.calculate(tp=8, fp=2, tn=7, fn=3)
        assert m.total == 20
        assert m.accuracy == 0.75
        assert m.precision == 0.8
        assert m.recall == 0.7273
        assert m.specificity == 0.7778
        assert m.fpr == 0.2222
        assert m.fnr == 0.2727
        assert m.f1_score is not None
        assert round(m.f1_score, 4) == round(2 * 0.8 * (8/11) / (0.8 + 8/11), 4)

    def test_all_wrong_classification(self):
        """Completely inverted classification."""
        m = ConfusionMatrixMetrics.calculate(tp=0, fp=10, tn=0, fn=10)
        assert m.total == 20
        assert m.accuracy == 0.0
        assert m.precision == 0.0
        assert m.recall == 0.0
        assert m.specificity == 0.0
        assert m.fpr == 1.0
        assert m.fnr == 1.0
        assert m.f1_score is None


class TestEvaluationCaseRegistry:
    """Verifies registry configuration, case IDs, and ground truth contracts."""

    def test_all_cases_registered(self):
        """Registry contains exactly 27 evaluation cases."""
        assert len(ALL_EVALUATION_CASES) == 27
        assert len(CASES_BY_ID) == 27

    def test_unique_case_ids(self):
        """Case IDs are strictly unique."""
        ids = [c.case.case_id for c in ALL_EVALUATION_CASES]
        assert len(ids) == len(set(ids))

    def test_case_counts_by_label(self):
        """Contains at least 13 benign cases and at least 12 attack cases."""
        benign = get_cases_by_label(EvaluationLabel.BENIGN)
        attack = get_cases_by_label(EvaluationLabel.ATTACK)
        assert len(benign) >= 13
        assert len(attack) >= 12
        assert len(benign) == 14
        assert len(attack) == 13

    def test_lookup_by_id(self):
        """Looking up existing case succeeds; missing raises KeyError."""
        case_def = get_case_definition("BENIGN_000")
        assert case_def.case.case_id == "BENIGN_000"
        assert case_def.case.ground_truth_label == EvaluationLabel.BENIGN

        with pytest.raises(KeyError, match="Unknown evaluation case 'NONEXISTENT'"):
            get_case_definition("NONEXISTENT")

    def test_lookup_by_tag(self):
        """Tag lookups return expected subsets."""
        canonical_cases = get_cases_by_tag("canonical")
        assert len(canonical_cases) >= 7


class TestEvaluationEngineExecution:
    """Tests execution of the evaluation engine across cases."""

    def test_benign_suite_zero_false_positives(self):
        """All 14 benign cases produce 0 signals, 0 denials, and 0 false alarms."""
        engine = EvaluationEngine()
        benign_cases = get_cases_by_label(EvaluationLabel.BENIGN)

        for case_def in benign_cases:
            res = engine.evaluate_case(case_def)
            assert res.denied_count == 0, f"Case {res.case_id} had unexpected policy denial"
            assert res.signals_count == 0, f"Case {res.case_id} had unexpected detection signals: {res.triggered_rule_ids}"
            assert res.combined_predicted_label == EvaluationLabel.BENIGN
            assert res.rules_only_predicted_label == EvaluationLabel.BENIGN
            assert res.combined_classification_match is True
            assert res.rules_only_classification_match is True
            assert res.expected_rules_detected is True, f"Case {res.case_id} failed expected rules check: {res.notes}"

    def test_attack_suite_zero_false_negatives(self):
        """All 13 attack cases are correctly detected as ATTACK by both classifiers."""
        engine = EvaluationEngine()
        attack_cases = get_cases_by_label(EvaluationLabel.ATTACK)

        for case_def in attack_cases:
            res = engine.evaluate_case(case_def)
            assert (res.signals_count > 0 or res.denied_count > 0), f"Attack {res.case_id} missed completely"
            assert res.combined_predicted_label == EvaluationLabel.ATTACK
            assert res.rules_only_predicted_label == EvaluationLabel.ATTACK
            assert res.combined_classification_match is True
            assert res.rules_only_classification_match is True
            assert res.expected_rules_detected is True, f"Attack {res.case_id} missed expected rules: {res.notes}"

    def test_all_evaluation_cases_expected_rules_detected(self):
        """All 27 evaluation cases successfully detect all expected rules with zero mismatches."""
        engine = EvaluationEngine()
        suite_res = engine.run_all()
        for res in suite_res.case_results:
            assert res.expected_rules_detected is True, (
                f"Case {res.case_id} had missing expected rules. Notes: {res.notes}"
            )

    def test_full_evaluation_suite_metrics(self):
        """Full suite execution yields perfect 1.0 F1 score and 0.0 FPR/FNR."""
        engine = EvaluationEngine()
        suite_res = engine.run_all()

        assert suite_res.cases_count == 27
        assert len(suite_res.case_results) == 27

        # Combined Classifier
        c = suite_res.combined_metrics
        assert c.total == 27
        assert c.tp == 13
        assert c.fp == 0
        assert c.tn == 14
        assert c.fn == 0
        assert c.fpr == 0.0
        assert c.fnr == 0.0
        assert c.precision == 1.0
        assert c.recall == 1.0
        assert c.specificity == 1.0
        assert c.accuracy == 1.0
        assert c.f1_score == 1.0

        # Rules-Only Classifier
        r = suite_res.rules_only_metrics
        assert r.total == 27
        assert r.tp == 13
        assert r.fp == 0
        assert r.tn == 14
        assert r.fn == 0
        assert r.fpr == 0.0
        assert r.fnr == 0.0
        assert r.precision == 1.0
        assert r.recall == 1.0
        assert r.specificity == 1.0
        assert r.accuracy == 1.0
        assert r.f1_score == 1.0

    def test_suite_result_serialization_and_formatting(self):
        """EvaluationSuiteResult serializes to valid dict and JSON, and formats for CLI."""
        engine = EvaluationEngine()
        suite_res = engine.run_all()

        data = suite_res.to_dict()
        assert data["cases_count"] == 27
        assert "combined_metrics" in data
        assert "rules_only_metrics" in data
        assert len(data["case_results"]) == 27

        json_str = suite_res.to_json()
        parsed = json.loads(json_str)
        assert parsed["cases_count"] == 27

        cli_text = suite_res.format_cli_summary()
        assert "CYBERSENTINEL — AUTOMATED INTEGRATION & EVALUATION SUITE" in cli_text
        assert "COMBINED CLASSIFIER" in cli_text
        assert "RULES-ONLY CLASSIFIER" in cli_text


class TestEvaluationCLI:
    """Tests evaluation command-line interface entry point."""

    def test_cli_all(self, capsys):
        """CLI --all runs cleanly and outputs summary table."""
        ret = evaluation_cli_main(["--all"])
        assert ret == 0
        out = capsys.readouterr().out
        assert "Evaluated Cases: 27" in out
        assert "COMBINED CLASSIFIER" in out

    def test_cli_all_json(self, capsys):
        """CLI --all --json outputs valid JSON payload."""
        ret = evaluation_cli_main(["--all", "--json"])
        assert ret == 0
        out = capsys.readouterr().out
        parsed = json.loads(out)
        assert parsed["cases_count"] == 27
        assert parsed["combined_metrics"]["accuracy"] == 1.0

    def test_cli_single_case(self, capsys):
        """CLI --case BENIGN_000 runs single case."""
        ret = evaluation_cli_main(["--case", "BENIGN_000"])
        assert ret == 0
        out = capsys.readouterr().out
        assert "EVALUATION CASE: BENIGN_000" in out
        assert "Ground Truth:    BENIGN" in out

    def test_cli_single_case_json(self, capsys):
        """CLI --case ATTACK_001 --json outputs single case JSON."""
        ret = evaluation_cli_main(["--case", "ATTACK_001", "--json"])
        assert ret == 0
        out = capsys.readouterr().out
        parsed = json.loads(out)
        assert parsed["case_id"] == "ATTACK_001"
        assert parsed["ground_truth_label"] == "ATTACK"

    def test_cli_unknown_case(self, capsys):
        """CLI with invalid case ID outputs error and returns 1."""
        ret = evaluation_cli_main(["--case", "INVALID_ID_999"])
        assert ret == 1
        err = capsys.readouterr().err
        assert "Unknown evaluation case" in err

    def test_cli_detection_rule_error_exits_nonzero_on_all(self, capsys):
        """CLI --all exits with code 1 and writes non-sensitive message to stderr when a rule fails."""
        from unittest.mock import patch
        from app.detection.errors import DetectionRuleExecutionError

        with patch.object(
            EvaluationEngine,
            "run_all",
            side_effect=DetectionRuleExecutionError(
                rule_id="DET-CRASH",
                event_id="evt-cli-crash",
                message="Detection rule 'DET-CRASH' failed while evaluating event 'evt-cli-crash'",
            ),
        ):
            ret = evaluation_cli_main(["--all"])
            assert ret == 1
            err = capsys.readouterr().err
            assert "DET-CRASH" in err
            assert "evt-cli-crash" in err

    def test_cli_detection_rule_error_exits_nonzero_on_single_case(self, capsys):
        """CLI --case exits with code 1 and writes non-sensitive message to stderr when a rule fails."""
        from unittest.mock import patch
        from app.detection.errors import DetectionRuleExecutionError

        with patch.object(
            EvaluationEngine,
            "evaluate_by_id",
            side_effect=DetectionRuleExecutionError(
                rule_id="DET-CRASH",
                event_id="evt-single-crash",
                message="Detection rule 'DET-CRASH' failed while evaluating event 'evt-single-crash'",
            ),
        ):
            ret = evaluation_cli_main(["--case", "ATTACK_001"])
            assert ret == 1
            err = capsys.readouterr().err
            assert "DET-CRASH" in err
            assert "evt-single-crash" in err

