"""
CyberSentinel — Automated Integration and Evaluation Suite (Phase 16)
"""

from app.evaluation.cases import (
    ALL_EVALUATION_CASES,
    CASES_BY_ID,
    CaseDefinition,
    get_case_definition,
    get_cases_by_label,
    get_cases_by_tag,
)
from app.evaluation.evaluator import EvaluationEngine
from app.evaluation.models import (
    CaseEvaluationResult,
    ConfusionMatrixMetrics,
    EvaluationCase,
    EvaluationLabel,
    EvaluationSuiteResult,
)

__all__ = [
    "ALL_EVALUATION_CASES",
    "CASES_BY_ID",
    "CaseDefinition",
    "CaseEvaluationResult",
    "ConfusionMatrixMetrics",
    "EvaluationCase",
    "EvaluationEngine",
    "EvaluationLabel",
    "EvaluationSuiteResult",
    "get_case_definition",
    "get_cases_by_label",
    "get_cases_by_tag",
]
