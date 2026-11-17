"""
CyberSentinel — API Test Fixtures

Provides isolated, file-backed temporary database managers and FastAPI TestClients.
Prevents cross-test contamination and ensures deterministic testing.
"""

from typing import Generator
from fastapi.testclient import TestClient
import pytest

from app.main import create_app
from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.audit_repo import AuditRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository


@pytest.fixture
def api_db(tmp_path) -> Generator[DatabaseManager, None, None]:
    """Isolated temporary file-backed DatabaseManager for API tests."""
    db_file = tmp_path / "test_api.db"
    config = PersistenceConfig(
        db_path=str(db_file),
        journal_mode="DELETE",
        synchronous="NORMAL",
        foreign_keys=True,
        auto_init_schema=True,
    )
    db = DatabaseManager(config)
    yield db
    db.close()


@pytest.fixture
def client(api_db: DatabaseManager) -> Generator[TestClient, None, None]:
    """FastAPI TestClient wired to the isolated test database manager."""
    app = create_app(db_manager=api_db)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def event_repo(api_db: DatabaseManager) -> EventRepository:
    return EventRepository(api_db)


@pytest.fixture
def signal_repo(api_db: DatabaseManager) -> SignalRepository:
    return SignalRepository(api_db)


@pytest.fixture
def incident_repo(api_db: DatabaseManager) -> IncidentRepository:
    return IncidentRepository(api_db)


@pytest.fixture
def analysis_repo(api_db: DatabaseManager) -> AnalysisResultRepository:
    return AnalysisResultRepository(api_db)


@pytest.fixture
def audit_repo(api_db: DatabaseManager) -> AuditRepository:
    return AuditRepository(api_db)
