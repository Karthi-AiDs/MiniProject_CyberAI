"""
CyberSentinel — Persistence Layer

SQLite-backed persistence layer providing reliable, testable storage
for runtime telemetry, security signals, correlated incidents, analysis results,
and audit trails across application restarts.
"""

from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.errors import (
    ConstraintViolationError,
    DatabaseConnectionError,
    DatabaseInitializationError,
    DeserializationError,
    PersistenceError,
    RecordConflictError,
    RecordNotFoundError,
    SerializationError,
)
from app.persistence.repositories import (
    AnalysisResultRepository,
    AuditRepository,
    BaseRepository,
    EventRepository,
    IncidentRepository,
    SignalRepository,
)

__all__ = [
    # Configuration & Database
    "PersistenceConfig",
    "DatabaseManager",
    # Repositories
    "AnalysisResultRepository",
    "AuditRepository",
    "BaseRepository",
    "EventRepository",
    "IncidentRepository",
    "SignalRepository",
    # Exceptions
    "PersistenceError",
    "DatabaseConnectionError",
    "DatabaseInitializationError",
    "RecordNotFoundError",
    "RecordConflictError",
    "ConstraintViolationError",
    "SerializationError",
    "DeserializationError",
]
