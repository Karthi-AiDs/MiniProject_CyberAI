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
    assert data["schema_version"] == 1


def test_openapi_documentation(client: TestClient):
    """Verify OpenAPI JSON schema and Swagger UI documentation endpoints are accessible."""
    openapi_res = client.get("/openapi.json")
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

    docs_res = client.get("/docs")
    assert docs_res.status_code == 200
