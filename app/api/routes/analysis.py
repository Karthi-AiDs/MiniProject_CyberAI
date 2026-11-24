"""
CyberSentinel — Analysis Result Routes

Endpoints for querying and retrieving cross-phase analytical findings:
- Attack propagation paths (Phase 8)
- Reachable graph propagation findings (Phase 8)
- Risk assessments and factor breakdowns (Phase 9)
- Blast radius and scope of exposure analyses (Phase 10)
"""

from typing import Any
from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_analysis_repo
from app.persistence.errors import RecordNotFoundError
from app.persistence.repositories.analysis_repo import AnalysisResultRepository

router = APIRouter(prefix="/analysis", tags=["Analysis"])

VALID_ANALYSIS_KINDS = {"attack-paths", "propagation", "risk", "blast-radius"}


@router.get("/{kind}")
def list_analysis_results(
    kind: str,
    source_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=100),
    repo: AnalysisResultRepository = Depends(get_analysis_repo),
) -> list[Any]:
    """Query saved analysis findings by analytical kind.

    Supported kinds:
    - attack-paths: Discovered traversable paths in security graph
    - propagation: Graph reachability and sensitive target exposures
    - risk: Composite risk evaluations and factor contributions
    - blast-radius: Potential impact scope and entity breakdowns
    """
    if kind not in VALID_ANALYSIS_KINDS:
        raise RecordNotFoundError(
            f"Unsupported analysis kind '{kind}'. Must be one of: {', '.join(sorted(VALID_ANALYSIS_KINDS))}."
        )

    if kind == "attack-paths":
        return repo.list_attack_paths(source_id=source_id, limit=limit)
    elif kind == "propagation":
        prop_items = repo.list_propagations(source_id=source_id, limit=limit)
        return [{"result_id": item_id, "result": result} for item_id, result in prop_items]
    elif kind == "risk":
        risk_items = repo.list_risk_assessments(source_id=source_id, limit=limit)
        return [{"assessment_id": item_id, "result": result} for item_id, result in risk_items]
    elif kind == "blast-radius":
        blast_items = repo.list_blast_radius(source_id=source_id, limit=limit)
        return [{"analysis_id": item_id, "result": result} for item_id, result in blast_items]
    return []


@router.get("/{kind}/{result_id}")
def get_analysis_result(
    kind: str,
    result_id: str,
    repo: AnalysisResultRepository = Depends(get_analysis_repo),
) -> Any:
    """Retrieve an individual analytical result by its kind and unique identifier."""
    if kind not in VALID_ANALYSIS_KINDS:
        raise RecordNotFoundError(
            f"Unsupported analysis kind '{kind}'. Must be one of: {', '.join(sorted(VALID_ANALYSIS_KINDS))}."
        )

    result: Any = None
    if kind == "attack-paths":
        result = repo.get_attack_path(result_id)
    elif kind == "propagation":
        result = repo.get_propagation(result_id)
    elif kind == "risk":
        result = repo.get_risk_assessment(result_id)
    elif kind == "blast-radius":
        result = repo.get_blast_radius(result_id)

    if result is None:
        raise RecordNotFoundError(
            f"Analysis result of kind '{kind}' with ID '{result_id}' not found."
        )
    return result
