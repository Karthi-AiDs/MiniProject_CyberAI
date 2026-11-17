"""
CyberSentinel — API Dependencies

FastAPI dependency injection providers for the database manager and repositories.
Enables clean test-time overrides and decouples HTTP route handlers from storage implementations.
"""

from fastapi import Depends, Request

from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.audit_repo import AuditRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository


def get_db(request: Request) -> DatabaseManager:
    """Retrieve the application-wide DatabaseManager from app state.

    Falls back to a default manager if not yet set in state.
    """
    if hasattr(request.app.state, "db_manager") and request.app.state.db_manager is not None:
        return request.app.state.db_manager
    # Fallback instantiation
    manager = DatabaseManager(PersistenceConfig())
    request.app.state.db_manager = manager
    return manager


def get_event_repo(db: DatabaseManager = Depends(get_db)) -> EventRepository:
    """Dependency provider for EventRepository."""
    return EventRepository(db)


def get_signal_repo(db: DatabaseManager = Depends(get_db)) -> SignalRepository:
    """Dependency provider for SignalRepository."""
    return SignalRepository(db)


def get_incident_repo(db: DatabaseManager = Depends(get_db)) -> IncidentRepository:
    """Dependency provider for IncidentRepository."""
    return IncidentRepository(db)


def get_analysis_repo(db: DatabaseManager = Depends(get_db)) -> AnalysisResultRepository:
    """Dependency provider for AnalysisResultRepository."""
    return AnalysisResultRepository(db)


def get_audit_repo(db: DatabaseManager = Depends(get_db)) -> AuditRepository:
    """Dependency provider for AuditRepository."""
    return AuditRepository(db)
