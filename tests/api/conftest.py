"""
CyberSentinel — API Test Fixtures

Provides isolated, file-backed temporary database managers and FastAPI TestClients.
Prevents cross-test contamination and ensures deterministic testing.
"""

from typing import Generator
from fastapi.testclient import TestClient
import pytest

from app.api.security_config import ApiSecurityConfig
from app.main import create_app
from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.audit_repo import AuditRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository

# Explicit test-only credentials (never used in production runtime)
TEST_READER_KEY = "test-only-reader-key-0001"
TEST_OPERATOR_KEY = "test-only-operator-key-0001"


@pytest.fixture
def test_security_config() -> ApiSecurityConfig:
    """Explicit test-only API security configuration."""
    return ApiSecurityConfig(
        reader_keys=(TEST_READER_KEY,),
        operator_keys=(TEST_OPERATOR_KEY,),
    )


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
def client(
    api_db: DatabaseManager, test_security_config: ApiSecurityConfig
) -> Generator[TestClient, None, None]:
    """Authenticated operator TestClient wired to the isolated test database manager."""
    app = create_app(db_manager=api_db, security_config=test_security_config)
    with TestClient(app, headers={"X-API-Key": TEST_OPERATOR_KEY}) as test_client:
        yield test_client


@pytest.fixture
def reader_client(
    api_db: DatabaseManager, test_security_config: ApiSecurityConfig
) -> Generator[TestClient, None, None]:
    """Authenticated reader-only TestClient."""
    app = create_app(db_manager=api_db, security_config=test_security_config)
    with TestClient(app, headers={"X-API-Key": TEST_READER_KEY}) as test_client:
        yield test_client


@pytest.fixture
def anon_client(
    api_db: DatabaseManager, test_security_config: ApiSecurityConfig
) -> Generator[TestClient, None, None]:
    """Unauthenticated TestClient."""
    app = create_app(db_manager=api_db, security_config=test_security_config)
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
