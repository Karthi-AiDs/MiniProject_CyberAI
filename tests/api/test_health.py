"""
CyberSentinel — Health & OpenAPI API Tests
"""

from fastapi.testclient import TestClient


def test_health_endpoint(client: TestClient):
    """GET /health returns HTTP 200 with service info and schema readiness."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "CyberSentinel"
    assert data["version"] == "1.0.0"
    assert data["schema_version"] == 3


def test_openapi_documentation(client: TestClient, tmp_path):
    """Verify OpenAPI/docs are disabled by default and accessible when explicitly enabled."""
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/docs").status_code == 404

    from app.api.security_config import ApiSecurityConfig
    from app.main import create_app
    from app.persistence.config import PersistenceConfig
    from app.persistence.database import DatabaseManager

    docs_db = DatabaseManager(PersistenceConfig(db_path=str(tmp_path / "docs.db"), journal_mode="DELETE"))
    app_with_docs = create_app(
        db_manager=docs_db,
        security_config=ApiSecurityConfig(
            reader_keys=("test-only-reader-docs-0001",),
            expose_docs=True,
        ),
    )
    with TestClient(app_with_docs) as docs_client:
        openapi_res = docs_client.get("/openapi.json")
        assert openapi_res.status_code == 200
        schema = openapi_res.json()
        assert schema["info"]["title"] == "CyberSentinel API"
        assert "paths" in schema
        assert "/health" in schema["paths"]
        assert "/api/v1/events" in schema["paths"]
        assert "/api/v1/signals" in schema["paths"]
        assert "/api/v1/incidents" in schema["paths"]
        assert "/api/v1/containment" in schema["paths"]
        assert "/api/v1/audit" in schema["paths"]

        docs_res = docs_client.get("/docs")
        assert docs_res.status_code == 200


def test_health_schema_failure_returns_503(monkeypatch, client: TestClient):
    """GET /health returns HTTP 503 when the schema lookup fails or indicates unready state."""
    from app.persistence.database import DatabaseManager

    monkeypatch.setattr(DatabaseManager, "get_schema_version", lambda self: 0)
    response = client.get("/health")
    assert response.status_code == 503
    assert "not ready" in response.json()["detail"].lower()


def test_dependency_uninitialized_db_returns_503():
    """Accessing an endpoint when db_manager is missing from application state returns HTTP 503."""
    from fastapi import FastAPI
    from app.main import create_app

    # Create app directly without lifespan / without setting state.db_manager
    app = FastAPI()
    from app.api.routes import health_router
    app.include_router(health_router)

    # Use TestClient without running lifespan to simulate missing state.db_manager
    test_client = TestClient(app, raise_server_exceptions=False)
    response = test_client.get("/health")
    assert response.status_code == 503
    assert "unavailable" in response.json()["detail"].lower() or "uninitialized" in response.json()["detail"].lower()
