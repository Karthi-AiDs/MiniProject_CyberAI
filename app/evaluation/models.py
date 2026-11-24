"""
CyberSentinel — Evaluation Models (Phase 16)

Data contracts and metric structures for the automated integration and
false-positive evaluation suite.

Provides typed models for:
- Independent ground-truth labeling (EvaluationLabel)
- Case definitions (EvaluationCase)
- Evaluated case telemetry & classification outcomes (CaseEvaluationResult)
- Confusion matrix metrics with zero-division safety (ConfusionMatrixMetrics)
- Overall suite results & formatting (EvaluationSuiteResult)
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import json
from typing import Any

from pydantic import BaseModel, Field


class EvaluationLabel(str, Enum):
    """Ground truth and classification labels."""
    BENIGN = "BENIGN"
    ATTACK = "ATTACK"


class EvaluationCase(BaseModel):
    """Specification of an independent evaluation case."""
    case_id: str
    name: str
    description: str
    ground_truth_label: EvaluationLabel
    expected_rules: list[str] = Field(default_factory=list)
    expected_denials: int = 0
    tags: list[str] = Field(default_factory=list)

    model_config = {"frozen": True}


class CaseEvaluationResult(BaseModel):
    """Result of running an evaluation case through the CyberSentinel pipeline."""
    case_id: str
    name: str
    description: str
    ground_truth_label: EvaluationLabel
    events_count: int
    denied_count: int
    signals_count: int
    triggered_rule_ids: list[str] = Field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "NONE"
    blast_score: float = 0.0
    containment_action: str = "NONE"
    containment_status: str = "NO_ACTION"
    incidents_count: int = 0

    # Dual classifiers
    combined_predicted_label: EvaluationLabel
    combined_classification_match: bool
    rules_only_predicted_label: EvaluationLabel
    rules_only_classification_match: bool

    # Rules verification
    expected_rules_detected: bool = True
    notes: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class ConfusionMatrixMetrics(BaseModel):
    """Statistical confusion matrix and performance metrics."""
    total: int = 0
    tp: int = 0  # True Positives
    fp: int = 0  # False Positives
    tn: int = 0  # True Negatives
    fn: int = 0  # False Negatives
    fpr: float | None = None  # False Positive Rate: FP / (FP + TN)
    fnr: float | None = None  # False Negative Rate: FN / (TP + FN)
    precision: float | None = None  # TP / (TP + FP)
    recall: float | None = None  # Sensitivity / TPR: TP / (TP + FN)
    specificity: float | None = None  # Specificity / TNR: TN / (TN + FP)
    accuracy: float | None = None  # (TP + TN) / Total
    f1_score: float | None = None  # Harmonic mean of precision and recall

    @classmethod
    def calculate(cls, tp: int, fp: int, tn: int, fn: int) -> "ConfusionMatrixMetrics":
        """Compute metrics with explicit null / N/A handling for undefined denominators."""
        total = tp + fp + tn + fn
        fpr = round(float(fp / (fp + tn)), 4) if (fp + tn) > 0 else None
        fnr = round(float(fn / (tp + fn)), 4) if (tp + fn) > 0 else None
        precision = round(float(tp / (tp + fp)), 4) if (tp + fp) > 0 else None
        recall = round(float(tp / (tp + fn)), 4) if (tp + fn) > 0 else None
        specificity = round(float(tn / (tn + fp)), 4) if (tn + fp) > 0 else None
        accuracy = round(float((tp + tn) / total), 4) if total > 0 else None

        if precision is not None and recall is not None and (precision + recall) > 0:
            f1_score = round(float(2 * precision * recall / (precision + recall)), 4)
        else:
            f1_score = None

        return cls(
            total=total,
            tp=tp,
            fp=fp,
            tn=tn,
            fn=fn,
            fpr=fpr,
            fnr=fnr,
            precision=precision,
            recall=recall,
            specificity=specificity,
            accuracy=accuracy,
            f1_score=f1_score,
        )


class EvaluationSuiteResult(BaseModel):
    """Complete summary of an evaluation run across all benign and attack cases."""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    cases_count: int
    case_results: list[CaseEvaluationResult]
    combined_metrics: ConfusionMatrixMetrics
    rules_only_metrics: ConfusionMatrixMetrics
    execution_time_seconds: float = 0.0

    model_config = {"from_attributes": True}

    def to_dict(self) -> dict[str, Any]:
        """Convert results to a standard JSON-serializable dictionary."""
        def _serialize_obj(o: Any) -> Any:
            if o is None:
                return None
            if isinstance(o, BaseModel):
                return o.model_dump(mode="json")
            if isinstance(o, datetime):
                return o.isoformat()
            if isinstance(o, list):
                return [_serialize_obj(i) for i in o]
            if isinstance(o, dict):
                return {k: _serialize_obj(v) for k, v in o.items()}
            return str(o)

        return {
            "timestamp": self.timestamp.isoformat(),
            "cases_count": self.cases_count,
            "execution_time_seconds": round(self.execution_time_seconds, 3),
            "combined_metrics": self.combined_metrics.model_dump(mode="json"),
            "rules_only_metrics": self.rules_only_metrics.model_dump(mode="json"),
            "case_results": [_serialize_obj(c) for c in self.case_results],
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize full evaluation suite report to JSON."""
        return json.dumps(self.to_dict(), indent=indent)

    def format_cli_summary(self) -> str:
        """Format an evaluation report for terminal presentation."""
        def _fmt_pct(val: float | None) -> str:
            return f"{val * 100:.2f}%" if val is not None else "N/A"

        def _fmt_score(val: float | None) -> str:
            return f"{val:.4f}" if val is not None else "N/A"

        lines = [
            "================================================================================",
            " CYBERSENTINEL — AUTOMATED INTEGRATION & EVALUATION SUITE (PHASE 16)",
            f" Evaluated Cases: {self.cases_count} | Execution Time: {self.execution_time_seconds:.2f}s",
            f" Timestamp:       {self.timestamp.isoformat()}",
            "================================================================================",
            "",
            "1. COMBINED CLASSIFIER (Policy Denial OR Detection Signal):",
            f"   Total Cases:   {self.combined_metrics.total}",
            f"   TP: {self.combined_metrics.tp:<4} | FP: {self.combined_metrics.fp:<4} | TN: {self.combined_metrics.tn:<4} | FN: {self.combined_metrics.fn:<4}",
            f"   FPR: {_fmt_pct(self.combined_metrics.fpr):<10} | FNR: {_fmt_pct(self.combined_metrics.fnr):<10}",
            f"   Precision: {_fmt_pct(self.combined_metrics.precision):<10} | Recall: {_fmt_pct(self.combined_metrics.recall):<10} | Specificity: {_fmt_pct(self.combined_metrics.specificity):<10}",
            f"   Accuracy:  {_fmt_pct(self.combined_metrics.accuracy):<10} | F1-Score: {_fmt_score(self.combined_metrics.f1_score):<10}",
            "",
            "2. RULES-ONLY CLASSIFIER (Threat Detection Signal Only):",
            f"   Total Cases:   {self.rules_only_metrics.total}",
            f"   TP: {self.rules_only_metrics.tp:<4} | FP: {self.rules_only_metrics.fp:<4} | TN: {self.rules_only_metrics.tn:<4} | FN: {self.rules_only_metrics.fn:<4}",
            f"   FPR: {_fmt_pct(self.rules_only_metrics.fpr):<10} | FNR: {_fmt_pct(self.rules_only_metrics.fnr):<10}",
            f"   Precision: {_fmt_pct(self.rules_only_metrics.precision):<10} | Recall: {_fmt_pct(self.rules_only_metrics.recall):<10} | Specificity: {_fmt_pct(self.rules_only_metrics.specificity):<10}",
            f"   Accuracy:  {_fmt_pct(self.rules_only_metrics.accuracy):<10} | F1-Score: {_fmt_score(self.rules_only_metrics.f1_score):<10}",
            "",
            "--------------------------------------------------------------------------------",
            f"{'Case ID':<12} | {'Ground Truth':<8} | {'Events':<6} | {'Denied':<6} | {'Signals':<7} | {'Rules':<20} | {'Combined':<8} | {'Rules-Only'}",
            "--------------------------------------------------------------------------------",
        ]
        for c in self.case_results:
            gt = c.ground_truth_label.value
            rules_str = ",".join(c.triggered_rule_ids) if c.triggered_rule_ids else "None"
            if len(rules_str) > 20:
                rules_str = rules_str[:17] + "..."
            comb_status = "PASS" if c.combined_classification_match else "FAIL"
            rules_status = "PASS" if c.rules_only_classification_match else "FAIL"
            lines.append(
                f"{c.case_id:<12} | {gt:<8} | {c.events_count:<6} | {c.denied_count:<6} | {c.signals_count:<7} | {rules_str:<20} | {comb_status:<8} | {rules_status}"
            )
        lines.append("--------------------------------------------------------------------------------")
        return "\n".join(lines)
