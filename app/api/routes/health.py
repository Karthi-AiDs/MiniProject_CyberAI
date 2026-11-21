"""
CyberSentinel — Health Routes

Health check and readiness endpoints for service monitoring.
"""

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.dependencies import get_db
from app.api.schemas import HealthResponse
from app.persistence.database import DatabaseManager

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse)
def health_check(db: DatabaseManager = Depends(get_db)) -> HealthResponse:
    """Check service health and database readiness."""
    try:
        schema_ver = db.get_schema_version()
        if schema_ver <= 0:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database schema is not ready.",
            )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service is unavailable.",
        )

    return HealthResponse(
        status="healthy",
        service="CyberSentinel",
        version="1.0.0",
        schema_version=schema_ver,
    )
