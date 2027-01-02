"""API tests for demo anomaly summary output and CORS headers."""

from __future__ import annotations

from fastapi.testclient import TestClient


class TestDemoAnomalyAndCORS:
    def test_demo_endpoint_exposes_anomaly_summary(self, client: TestClient) -> None:
        benign_res = client.post("/api/v1/demo/scenarios/NORMAL_OPERATION/run")
        assert benign_res.status_code == 200
        benign_anom = benign_res.json()["anomaly"]
        assert benign_anom["detector"] == "IsolationForest"
        assert benign_anom["flagged"] is False
        assert benign_anom["anomaly_score"] == 0.0
        assert benign_anom["signals"] == []

        attack_res = client.post("/api/v1/demo/scenarios/SCENARIO_6/run")
        assert attack_res.status_code == 200
        attack_anom = attack_res.json()["anomaly"]
        assert attack_anom["flagged"] is True
        assert attack_anom["anomaly_score"] > 0.0
        assert attack_anom["flagged_events_count"] >= 1
        assert len(attack_anom["feature_deviations"]) >= 1
        assert any(s["rule_id"] == "DET-ANOMALY" for s in attack_anom["signals"])

    def test_cors_headers_for_vite_origins(self, anon_client: TestClient) -> None:
        for origin in ("http://localhost:5173", "http://127.0.0.1:5173"):
            res = anon_client.options(
                "/api/v1/demo/scenarios",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert res.status_code == 200
            assert res.headers.get("access-control-allow-origin") == origin
