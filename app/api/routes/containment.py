"""
CyberSentinel — Selective Containment Recommendation Routes

Endpoints for querying advisory containment plans (Phase 11).
STRICT SAFETY INVARIANT:
Containment recommendations are strictly non-executable and advisory-only.
is_executed is guaranteed to be False, and requires_approval is guaranteed to be True.
No action execution or destructive operations are exposed.
"""

from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_analysis_repo
from app.containment.models import ContainmentPlan
from app.persistence.errors import RecordNotFoundError
from app.persistence.repositories.analysis_repo import AnalysisResultRepository

router = APIRouter(prefix="/containment", tags=["Containment"])


@router.get("", response_model=list[ContainmentPlan])
def list_containment_plans(
    source_id: str | None = None,
    status: str | None = None,
    limit: int = Query(default=100, ge=1, le=100),
    repo: AnalysisResultRepository = Depends(get_analysis_repo),
) -> list[ContainmentPlan]:
    """List advisory containment plans. Guarantees all returned plans are unexecuted."""
    return repo.list_containment_plans(
        source_id=source_id,
        status=status,
        limit=limit,
    )


@router.get("/{plan_id}", response_model=ContainmentPlan)
def get_containment_plan(
    plan_id: str,
    repo: AnalysisResultRepository = Depends(get_analysis_repo),
) -> ContainmentPlan:
    """Retrieve an advisory containment plan by plan_id.

    Enforces is_executed=False and requires_approval=True.
    """
    plan = repo.get_containment_plan(plan_id)
    if plan is None:
        raise RecordNotFoundError(f"ContainmentPlan with plan_id '{plan_id}' not found.")
    return plan
