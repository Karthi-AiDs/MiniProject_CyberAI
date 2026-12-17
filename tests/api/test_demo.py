"""
CyberSentinel — Demo API Adapter Tests (Phase D01)

Verifies the local Streamlit demonstration adapter endpoints:
- GET /api/v1/demo/scenarios
- POST /api/v1/demo/scenarios/{scenario_id}/run
"""

from __future__ import annotations

import threading
from fastapi.testclient import TestClient
import pytest

from app.api.routes import demo as demo_routes
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository
from app.simulation.runner import ScenarioRunner
from tests.api.conftest import TEST_OPERATOR_KEY, TEST_READER_KEY

EXPECTED_SCENARIO_IDS = [
    "NORMAL_OPERATION",
    "SCENARIO_1",
    "SCENARIO_2",
    "SCENARIO_3",
    "SCENARIO_4",
    "SCENARIO_5",
    "SCENARIO_6",
]


class TestDemoScenarioListingAndAuth:
    def test_scenario_listing_returns_seven_canonical_scenarios(
        self, client: TestClient
    ) -> None:
        res = client.get("/api/v1/demo/scenarios")
        assert res.status_code == 200
        body = res.json()
        assert body["total"] == 7
        assert body["synthetic_only"] is True
        ids = [item["scenario_id"] for item in body["scenarios"]]
        assert ids == EXPECTED_SCENARIO_IDS
        for item in body["scenarios"]:
            assert item["title"]
            assert item["description"]
            assert item["synthetic_only"] is True

    def test_reader_key_can_list_scenarios_but_cannot_execute(
        self, reader_client: TestClient
    ) -> None:
        list_res = reader_client.get("/api/v1/demo/scenarios")
        assert list_res.status_code == 200
        assert list_res.json()["total"] == 7

        run_res = reader_client.post("/api/v1/demo/scenarios/NORMAL_OPERATION/run")
        assert run_res.status_code == 403

    def test_missing_and_invalid_credentials_rejected(
        self, anon_client: TestClient
    ) -> None:
        for method, path in (
            ("GET", "/api/v1/demo/scenarios"),
            ("POST", "/api/v1/demo/scenarios/NORMAL_OPERATION/run"),
        ):
            missing_res = anon_client.request(method, path)
            assert missing_res.status_code == 401
            assert TEST_OPERATOR_KEY not in missing_res.text
            assert TEST_READER_KEY not in missing_res.text

            bad_key = "invalid-demo-api-key-9999"
            invalid_res = anon_client.request(
                method, path, headers={"X-API-Key": bad_key}
            )
            assert invalid_res.status_code == 401
            assert bad_key not in invalid_res.text

    def test_unknown_scenario_id_returns_404(self, client: TestClient) -> None:
        for bad_id in ("UNKNOWN_SCENARIO", "scenario_1", "UNAUTHORIZED_CROSS_DOMAIN"):
            res = client.post(f"/api/v1/demo/scenarios/{bad_id}/run")
            assert res.status_code == 404


class TestDemoScenarioExecution:
    def test_operator_can_run_normal_operation_without_threats(
        self, client: TestClient
    ) -> None:
        res = client.post("/api/v1/demo/scenarios/NORMAL_OPERATION/run")
        assert res.status_code == 200
        body = res.json()

        assert body["scenario_id"] == "NORMAL_OPERATION"
        assert body["synthetic_only"] is True
        assert body["persisted_to_db"] is False
        assert body["events_count"] > 0
        assert body["denied_actions_count"] == 0
        assert body["signals_count"] == 0
        assert body["suspicious_behavior_detected"] is False
        assert body["risk_level"] is None
        assert body["risk_score"] is None
        assert body["containment"] is None
        assert body["triggered_rule_ids"] == []
        assert body["limitations"]

    def test_scenario_1_returns_unauthorized_access_evidence(
        self, client: TestClient
    ) -> None:
        res = client.post("/api/v1/demo/scenarios/SCENARIO_1/run")
        assert res.status_code == 200
        body = res.json()

        assert body["scenario_id"] == "SCENARIO_1"
        assert body["suspicious_behavior_detected"] is True
        assert body["denied_actions_count"] > 0
        assert body["signals_count"] > 0
        assert "DET-001" in body["triggered_rule_ids"]
        assert len(body["key_evidence"]) > 0
        assert body["primary_source_id"] is not None
        assert body["threat_sources_count"] >= 1

    def test_scenario_6_returns_propagation_and_advisory_containment(
        self, client: TestClient
    ) -> None:
        res = client.post("/api/v1/demo/scenarios/SCENARIO_6/run")
        assert res.status_code == 200
        body = res.json()

        assert body["scenario_id"] == "SCENARIO_6"
        assert body["suspicious_behavior_detected"] is True
        assert body["propagation_paths_count"] > 0
        assert len(body["propagation_paths"]) > 0
        assert body["blast_radius"] is not None
        assert body["risk_level"] is not None
        assert body["risk_score"] is not None and body["risk_score"] > 0
        assert any(
            "reachability" in lim.lower() for lim in body["limitations"]
        )

        containment = body["containment"]
        assert containment is not None
        assert containment["requires_approval"] is True
        assert containment["is_executed"] is False
        for rec in containment["recommendations"]:
            assert rec["requires_approval"] is True
            assert rec["is_executed"] is False
        for src in body["threat_sources"]:
            assert src["requires_approval"] is True
            assert src["is_executed"] is False

    def test_repeated_runs_are_isolated_without_state_leakage(
        self, client: TestClient
    ) -> None:
        r1 = client.post("/api/v1/demo/scenarios/SCENARIO_6/run")
        r2 = client.post("/api/v1/demo/scenarios/NORMAL_OPERATION/run")
        r3 = client.post("/api/v1/demo/scenarios/SCENARIO_6/run")

        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 200

        b1, b2, b3 = r1.json(), r2.json(), r3.json()
        assert b2["signals_count"] == 0
        assert b2["denied_actions_count"] == 0
        assert b2["suspicious_behavior_detected"] is False

        assert b1["events_count"] == b3["events_count"]
        assert b1["signals_count"] == b3["signals_count"]
        assert b1["triggered_rule_ids"] == b3["triggered_rule_ids"]
        assert b1["risk_score"] == b3["risk_score"]

    def test_running_scenario_does_not_persist_to_sqlite(
        self,
        client: TestClient,
        event_repo: EventRepository,
        signal_repo: SignalRepository,
        incident_repo: IncidentRepository,
        analysis_repo: AnalysisResultRepository,
    ) -> None:
        res = client.post("/api/v1/demo/scenarios/SCENARIO_6/run")
        assert res.status_code == 200
        assert res.json()["persisted_to_db"] is False

        assert event_repo.list_events(limit=100) == []
        assert signal_repo.list_signals(limit=100) == []
        assert incident_repo.list_incidents(limit=100) == []
        assert analysis_repo.list_containment_plans(limit=100) == []
        assert analysis_repo.list_risk_assessments(limit=100) == []

    def test_internal_error_is_sanitized_without_leaking_secrets(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret_marker = "internal-secret-token-xyz-987"

        def _boom(self: ScenarioRunner, scenario_name: str):
            raise RuntimeError(f"DB connection failed: {secret_marker}")

        monkeypatch.setattr(ScenarioRunner, "run", _boom)

        res = client.post("/api/v1/demo/scenarios/SCENARIO_1/run")
        assert res.status_code == 500
        assert secret_marker not in res.text
        assert "Traceback" not in res.text
        assert TEST_OPERATOR_KEY not in res.text
        assert res.json()["detail"] == "Scenario execution failed due to an internal error."

    def test_concurrent_execution_is_bounded_and_deterministic(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        entered = threading.Event()
        release = threading.Event()
        original_run = ScenarioRunner.run

        def _blocking_run(self: ScenarioRunner, scenario_name: str):
            entered.set()
            assert release.wait(timeout=5.0)
            return original_run(self, scenario_name)

        monkeypatch.setattr(ScenarioRunner, "run", _blocking_run)

        first_result: dict[str, int] = {}

        def _worker() -> None:
            resp = client.post("/api/v1/demo/scenarios/NORMAL_OPERATION/run")
            first_result["status_code"] = resp.status_code

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        try:
            assert entered.wait(timeout=5.0)
            overlap = client.post("/api/v1/demo/scenarios/SCENARIO_1/run")
            assert overlap.status_code == 409
        finally:
            release.set()
            t.join(timeout=5.0)

        assert first_result.get("status_code") == 200

        # Lock is released cleanly after completion
        after = client.post("/api/v1/demo/scenarios/NORMAL_OPERATION/run")
        assert after.status_code == 200

    def test_bounded_list_helper_records_explicit_truncation(self) -> None:
        notes: list[str] = []
        bounded = demo_routes._bound_list([1, 2, 3, 4, 5], 3, "items", notes)
        assert bounded == [1, 2, 3]
        assert notes == ["items truncated from 5 to 3 items."]


class TestDemoGraphOutput:
    def test_normal_operation_graph_has_configured_topology_and_no_potential_paths(
        self, client: TestClient
    ) -> None:
        res = client.post("/api/v1/demo/scenarios/NORMAL_OPERATION/run")
        assert res.status_code == 200
        graph = res.json()["graph"]
        assert graph is not None
        assert graph["nodes_count"] == 14
        assert graph["configured_edges_count"] == 9
        assert graph["potential_path_edges_count"] == 0
        assert graph["edges_count"] == 9
        assert graph["truncated"] is False

        node_ids = {n["node_id"] for n in graph["nodes"]}
        node_types = {n["node_type"] for n in graph["nodes"]}
        assert node_types == {"AGENT", "TOOL", "SERVICE", "RESOURCE"}
        assert all(n["is_primary_source"] is False for n in graph["nodes"])

        for edge in graph["edges"]:
            assert edge["source_id"] in node_ids
            assert edge["target_id"] in node_ids
            assert edge["edge_kind"] == "CONFIGURED_RELATIONSHIP"
            assert edge["is_potential_only"] is False
            assert edge["label"].startswith("CONFIGURED:")

    def test_scenario_6_graph_distinguishes_configured_and_potential_edges(
        self, client: TestClient
    ) -> None:
        res = client.post("/api/v1/demo/scenarios/SCENARIO_6/run")
        assert res.status_code == 200
        body = res.json()
        graph = body["graph"]
        assert graph is not None
        assert graph["nodes_count"] == 14
        assert graph["configured_edges_count"] == 11
        assert graph["potential_path_edges_count"] > 0
        assert graph["edges_count"] == (
            graph["configured_edges_count"] + graph["potential_path_edges_count"]
        )
        assert "reachability" in graph["edge_semantics_note"].lower()
        assert "not prove" in graph["edge_semantics_note"].lower()

        node_ids = {n["node_id"] for n in graph["nodes"]}
        primary_nodes = [n for n in graph["nodes"] if n["is_primary_source"]]
        assert len(primary_nodes) == 1
        assert primary_nodes[0]["node_id"] == body["primary_source_id"]

        configured = [
            e for e in graph["edges"] if e["edge_kind"] == "CONFIGURED_RELATIONSHIP"
        ]
        potential = [
            e for e in graph["edges"] if e["edge_kind"] == "POTENTIAL_ATTACK_PATH_EDGE"
        ]
        assert len(configured) == graph["configured_edges_count"]
        assert len(potential) == graph["potential_path_edges_count"]
        assert all(e["is_potential_only"] is False for e in configured)
        for edge in potential:
            assert edge["source_id"] in node_ids
            assert edge["target_id"] in node_ids
            assert edge["is_potential_only"] is True
            assert "reachability" in edge["label"].lower()
            assert "not proven compromise" in edge["label"].lower()

    def test_graph_bounds_enforce_truncation_and_emit_notes(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(demo_routes, "_MAX_GRAPH_NODES", 5)
        monkeypatch.setattr(demo_routes, "_MAX_GRAPH_EDGES", 4)

        res = client.post("/api/v1/demo/scenarios/SCENARIO_6/run")
        assert res.status_code == 200
        body = res.json()
        graph = body["graph"]
        assert graph["truncated"] is True
        assert len(graph["nodes"]) == 5
        assert len(graph["edges"]) == 4
        assert body["truncated"] is True
        assert any("graph.nodes truncated" in note for note in body["truncation_notes"])
        assert any("graph.edges truncated" in note for note in body["truncation_notes"])
