"""
CyberSentinel — Analysis Results API Tests
"""

from fastapi.testclient import TestClient

from app.blast_radius.models import BlastRadiusResult
from app.common.enums import RiskLevel
from app.models.attack_path import AttackPath
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.propagation.config import PropagationMode
from app.propagation.models import PropagationResult
from app.risk.models import RiskAssessmentResult, RiskFactorContribution


def test_attack_paths_routes(client: TestClient, analysis_repo: AnalysisResultRepository):
    """GET /api/v1/analysis/attack-paths list and detail lookup."""
    path = AttackPath(
        path_id="path-api-1",
        source_id="agent-orch",
        target_id="resource-db",
        nodes=["agent-orch", "tool-query", "resource-db"],
        edges=["rel-1", "rel-2"],
        depth=2,
        risk=75.0,
    )
    analysis_repo.save_attack_path(path)

    # List
    res_list = client.get("/api/v1/analysis/attack-paths")
    assert res_list.status_code == 200
    assert len(res_list.json()) == 1
    assert res_list.json()[0]["path_id"] == "path-api-1"

    # Detail
    res_get = client.get("/api/v1/analysis/attack-paths/path-api-1")
    assert res_get.status_code == 200
    assert res_get.json()["path_id"] == "path-api-1"
    assert res_get.json()["depth"] == 2


def test_propagation_routes(client: TestClient, analysis_repo: AnalysisResultRepository):
    """GET /api/v1/analysis/propagation list (with result_id) and detail lookup."""
    prop = PropagationResult(
        source_id="agent-prop",
        mode=PropagationMode.POTENTIAL,
        reachable_nodes=["agent-prop", "tool-1"],
        max_depth=1,
    )
    result_id = analysis_repo.save_propagation(prop)

    # List preserves result_id identifier
    res_list = client.get("/api/v1/analysis/propagation")
    assert res_list.status_code == 200
    items = res_list.json()
    assert len(items) == 1
    assert items[0]["result_id"] == result_id
    assert items[0]["result"]["source_id"] == "agent-prop"

    # Detail
    res_get = client.get(f"/api/v1/analysis/propagation/{result_id}")
    assert res_get.status_code == 200
    assert res_get.json()["source_id"] == "agent-prop"


def test_risk_routes(client: TestClient, analysis_repo: AnalysisResultRepository):
    """GET /api/v1/analysis/risk list and detail lookup."""
    risk = RiskAssessmentResult(
        assessment_id="risk-api-100",
        source_id="agent-finance",
        risk_score=85.0,
        risk_level=RiskLevel.CRITICAL,
        factors=[
            RiskFactorContribution(
                factor_name="signal_severity",
                raw_score=90.0,
                weight=0.5,
                weighted_score=45.0,
                description="High severity threat signal",
            )
        ],
    )
    analysis_repo.save_risk_assessment(risk)

    # List
    res_list = client.get("/api/v1/analysis/risk")
    assert res_list.status_code == 200
    assert len(res_list.json()) == 1
    assert res_list.json()[0]["assessment_id"] == "risk-api-100"

    # Detail
    res_get = client.get("/api/v1/analysis/risk/risk-api-100")
    assert res_get.status_code == 200
    assert res_get.json()["risk_score"] == 85.0
    assert len(res_get.json()["factors"]) == 1


def test_blast_radius_routes(client: TestClient, analysis_repo: AnalysisResultRepository):
    """GET /api/v1/analysis/blast-radius list and detail lookup."""
    blast = BlastRadiusResult(
        analysis_id="blast-api-100",
        source_id="agent-research",
        score=60.0,
        affected_count=5,
    )
    analysis_repo.save_blast_radius(blast)

    # List
    res_list = client.get("/api/v1/analysis/blast-radius")
    assert res_list.status_code == 200
    assert len(res_list.json()) == 1
    assert res_list.json()[0]["analysis_id"] == "blast-api-100"

    # Detail
    res_get = client.get("/api/v1/analysis/blast-radius/blast-api-100")
    assert res_get.status_code == 200
    assert res_get.json()["score"] == 60.0


def test_analysis_unsupported_kind(client: TestClient):
    """GET /api/v1/analysis/{kind} returns 404 for invalid analysis kinds."""
    response = client.get("/api/v1/analysis/unknown-kind")
    assert response.status_code == 404
    assert "unsupported" in response.json()["detail"].lower()


def test_analysis_missing_id(client: TestClient):
    """GET /api/v1/analysis/attack-paths/{result_id} returns 404 when item is missing."""
    response = client.get("/api/v1/analysis/attack-paths/path-missing")
    assert response.status_code == 404
