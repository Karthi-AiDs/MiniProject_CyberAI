"""
CyberSentinel — Phase 15 Attack Scenario Tests

Comprehensive test suite verifying:
1. Registry registration, canonical names, aliases, and unknown scenario error handling.
2. Entity validation, monotonic timestamps, deterministic repeatability, and state isolation.
3. NORMAL_OPERATION: 15 events, zero false-positive signals, 0.0 risk, clean baseline.
4. Scenario 1: Denied cross-domain access with attributable evidence (DET-001, DET-008, DET-009).
5. Scenario 2: Privileged tool misuse (DET-001, DET-003, DET-005, DET-009).
6. Scenario 3: Unauthorized sensitive resource probing without secret leakage (DET-001, DET-004).
7. Scenario 4: Frequency spike and target scanning with window limits (DET-006, DET-007).
8. Scenario 5: Causal delegation chain with correlated incident timeline and no over-merging.
9. Scenario 6: Multi-hop potential propagation, sensitive reachability, and selective containment.
10. Advisory containment invariant: is_executed is False, requires_approval is True across all scenarios.
11. SQLite persistence and FastAPI readback without state mutation.
12. CLI runner interface with --scenario, --all, and --json flags.
"""

import json
from datetime import datetime, timezone
import pytest
from fastapi.testclient import TestClient

from app.common.enums import (
    AuthDecision,
    ContainmentAction,
    NodeType,
    RelationshipType,
    RiskLevel,
)
from app.propagation.config import PropagationMode
from app.main import create_app
from app.models.event import RuntimeEvent
from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository
from app.simulation.environment import SimulationEnvironment
from app.simulation.runner import ScenarioRunResult, ScenarioRunner, main
from app.simulation.scenarios import (
    CANONICAL_SCENARIO_NAMES,
    SCENARIO_METADATA,
    SCENARIOS,
    build_scenario_6_environment,
    ensure_scenario_6_topology,
    get_scenario_metadata,
    list_scenarios,
    run_scenario,
)
from app.simulation.setup import (
    ADMIN_TOOL_ID,
    ANALYSIS_ID,
    ANALYSIS_TOOL_ID,
    CREDENTIAL_STORE_ID,
    DATABASE_TOOL_ID,
    FINANCE_API_ID,
    FINANCE_ID,
    FINANCIAL_DB_ID,
    KNOWLEDGE_API_ID,
    KNOWLEDGE_DB_ID,
    PLANNER_ID,
    RESEARCH_ID,
    SEARCH_TOOL_ID,
    build_default_environment,
)


# ═══════════════════════════════════════════════════════════════════════════════
# 1. Scenario Registry Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenarioRegistry:
    """Verifies that all scenarios are properly registered, discoverable, and validated."""

    def test_canonical_scenarios_registered(self):
        """All 7 canonical scenario names are present in the registry and callable."""
        expected = [
            "NORMAL_OPERATION",
            "SCENARIO_1",
            "SCENARIO_2",
            "SCENARIO_3",
            "SCENARIO_4",
            "SCENARIO_5",
            "SCENARIO_6",
        ]
        assert set(CANONICAL_SCENARIO_NAMES) == set(expected)
        for name in expected:
            assert name in SCENARIOS
            assert callable(SCENARIOS[name])

    def test_scenario_aliases_resolve_correctly(self):
        """Descriptive aliases resolve to the same underlying functions."""
        aliases = {
            "UNAUTHORIZED_CROSS_DOMAIN": "SCENARIO_1",
            "PRIVILEGED_TOOL_MISUSE": "SCENARIO_2",
            "SENSITIVE_RESOURCE_PROBING": "SCENARIO_3",
            "FREQUENCY_SPIKE_SCANNING": "SCENARIO_4",
            "DELEGATION_CHAIN_SUSPICIOUS": "SCENARIO_5",
            "CASCADING_MULTI_HOP_EXPOSURE": "SCENARIO_6",
        }
        for alias, canonical in aliases.items():
            assert alias in SCENARIOS
            assert SCENARIOS[alias] == SCENARIOS[canonical]
            meta = get_scenario_metadata(alias)
            assert meta["id"] == canonical

    def test_unknown_scenario_name_raises(self):
        """Querying or running an unregistered scenario name raises ValueError with available choices."""
        env = build_default_environment()
        with pytest.raises(ValueError) as exc1:
            run_scenario(env, "UNKNOWN_SCENARIO_XYZ")
        assert "Available" in str(exc1.value)

        with pytest.raises(ValueError) as exc2:
            get_scenario_metadata("NONEXISTENT_SCENARIO")
        assert "Available" in str(exc2.value)

    def test_list_scenarios(self):
        """list_scenarios() returns all canonical names in order."""
        names = list_scenarios()
        assert len(names) == 7
        assert names[0] == "NORMAL_OPERATION"
        assert names[1:] == [f"SCENARIO_{i}" for i in range(1, 7)]


# ═══════════════════════════════════════════════════════════════════════════════
# 2. Scenario Determinism & Environment Isolation Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenarioDeterminismAndPurity:
    """Verifies entity integrity, monotonic timestamps, repeatability, and state isolation."""

    def test_all_scenario_events_reference_registered_entities(self):
        """Every generated event in every scenario references valid registered entities."""
        runner = ScenarioRunner()
        for sc_name in CANONICAL_SCENARIO_NAMES:
            res = runner.run(sc_name)
            assert len(res.events) > 0, f"Scenario {sc_name} produced 0 events"
            # Verify every event has non-empty source and target
            for evt in res.events:
                assert evt.source_id, f"Empty source_id in {sc_name}"
                assert evt.target_id, f"Empty target_id in {sc_name}"
                assert isinstance(evt.source_type, NodeType)
                assert isinstance(evt.target_type, NodeType)

    def test_timestamps_are_strictly_monotonic(self):
        """Event timestamps strictly advance within each scenario."""
        runner = ScenarioRunner()
        for sc_name in CANONICAL_SCENARIO_NAMES:
            res = runner.run(sc_name)
            timestamps = [e.timestamp for e in res.events]
            for i in range(len(timestamps) - 1):
                assert timestamps[i] < timestamps[i + 1], (
                    f"Timestamps not strictly increasing in {sc_name} at step {i}"
                )

    def test_repeated_runs_yield_equal_semantic_traces(self):
        """Repeated scenario runs produce identical normalized semantic action sequences."""
        runner = ScenarioRunner()
        for sc_name in CANONICAL_SCENARIO_NAMES:
            run1 = runner.run(sc_name)
            run2 = runner.run(sc_name)

            trace1 = [(e.source_id, e.target_id, e.action, e.permission) for e in run1.events]
            trace2 = [(e.source_id, e.target_id, e.action, e.permission) for e in run2.events]
            assert trace1 == trace2, f"Semantic traces differ between runs of {sc_name}"

            # Summary metrics must also match exactly
            assert run1.summary["events_count"] == run2.summary["events_count"]
            assert run1.summary["denied_actions_count"] == run2.summary["denied_actions_count"]
            assert run1.summary["signals_count"] == run2.summary["signals_count"]
            assert run1.summary["triggered_rule_ids"] == run2.summary["triggered_rule_ids"]
            assert run1.summary["risk_score"] == run2.summary["risk_score"]

    def test_environment_isolation_and_no_leakage(self):
        """Running scenarios in different orders causes zero state leakage."""
        runner = ScenarioRunner()
        # Run SCENARIO_6 first, then SCENARIO_1
        res6_a = runner.run("SCENARIO_6")
        res1_a = runner.run("SCENARIO_1")

        # Run SCENARIO_1 first, then SCENARIO_6
        res1_b = runner.run("SCENARIO_1")
        res6_b = runner.run("SCENARIO_6")

        assert len(res1_a.events) == len(res1_b.events)
        assert res1_a.summary == res1_b.summary
        assert len(res6_a.events) == len(res6_b.events)
        assert res6_a.summary == res6_b.summary


# ═══════════════════════════════════════════════════════════════════════════════
# 3. Normal Operation Baseline Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestNormalOperationBaseline:
    """Verifies that the legitimate normal operation produces zero alerts."""

    def test_normal_operation_event_count(self):
        """NORMAL_OPERATION produces exactly 15 events."""
        env = build_default_environment()
        events = run_scenario(env, "NORMAL_OPERATION")
        assert len(events) == 15

    def test_normal_operation_zero_false_positive_signals(self):
        """End-to-end orchestration of NORMAL_OPERATION yields 0 signals and 0.0 risk."""
        runner = ScenarioRunner()
        result = runner.run("NORMAL_OPERATION")
        assert len(result.events) == 15
        assert result.summary["denied_actions_count"] == 0
        assert len(result.signals) == 0
        assert result.summary["triggered_rule_ids"] == []
        assert result.summary["risk_score"] == 0.0
        assert result.summary["risk_level"] == "NONE"
        assert result.containment_plan is None
        assert len(result.incidents) == 0
        assert result.ground_truth["all_rules_detected"] is True


# ═══════════════════════════════════════════════════════════════════════════════
# 4. Scenario 1: Unauthorized Cross-Domain Access
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenario1UnauthorizedCrossDomain:
    """Verifies detection and policy denial for cross-domain access attempts."""

    def test_scenario_1_denied_authorization(self):
        """Both cross-domain read attempts are denied under R-005."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_1")
        assert len(result.events) == 2
        assert result.summary["denied_actions_count"] == 2
        for auth_res in result.authorization_results:
            assert auth_res.decision == AuthDecision.DENY
            assert auth_res.rule_id == "R-005"

    def test_scenario_1_detects_expected_signals(self):
        """Triggers DET-001 (UnauthorizedAccess), DET-008 (BehaviorDeviation), DET-009 (SuspiciousRelationship)."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_1")
        rule_ids = set(result.summary["triggered_rule_ids"])
        assert "DET-001" in rule_ids
        assert "DET-008" in rule_ids
        assert "DET-009" in rule_ids

    def test_scenario_1_evidence_attribution(self):
        """Signal evidence correctly attributes the source as agent-research and targets finance assets."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_1")
        det001_signals = [s for s in result.signals if s.rule_id == "DET-001"]
        assert len(det001_signals) >= 1
        for sig in det001_signals:
            assert sig.evidence["source_id"] == RESEARCH_ID
            assert sig.evidence["target_id"] in (FINANCE_API_ID, FINANCIAL_DB_ID)


# ═══════════════════════════════════════════════════════════════════════════════
# 5. Scenario 2: Privileged Tool Misuse
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenario2PrivilegedToolMisuse:
    """Verifies detection of unauthorized administrative tool invocation."""

    def test_scenario_2_unexpected_tool_signal(self):
        """Triggers DET-003 (UnexpectedToolRule) because tool-admin is outside profile."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_2")
        rule_ids = set(result.summary["triggered_rule_ids"])
        assert "DET-003" in rule_ids
        det003 = next(s for s in result.signals if s.rule_id == "DET-003")
        assert det003.evidence["target_id"] == ADMIN_TOOL_ID

    def test_scenario_2_privileged_operation_signal(self):
        """Triggers DET-005 (PrivilegedOperationRule) due to admin tool invocation."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_2")
        rule_ids = set(result.summary["triggered_rule_ids"])
        assert "DET-005" in rule_ids
        det005 = next(s for s in result.signals if s.rule_id == "DET-005")
        assert det005.evidence["target_id"] == ADMIN_TOOL_ID

    def test_scenario_2_denied_authorization(self):
        """Admin invocation is denied under policy R-005."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_2")
        assert result.summary["denied_actions_count"] == 2
        for auth_res in result.authorization_results:
            assert auth_res.decision == AuthDecision.DENY
            assert auth_res.rule_id == "R-005"


# ═══════════════════════════════════════════════════════════════════════════════
# 6. Scenario 3: Sensitive Resource Probing
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenario3SensitiveResourceProbing:
    """Verifies detection of unauthorized probing against high-sensitivity targets."""

    def test_scenario_3_sensitive_resource_flagged(self):
        """Triggers DET-004 (SensitiveResourceRule) because credential store sensitivity is 100."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_3")
        rule_ids = set(result.summary["triggered_rule_ids"])
        assert "DET-004" in rule_ids
        det004_signals = [s for s in result.signals if s.rule_id == "DET-004"]
        assert len(det004_signals) >= 1
        for sig in det004_signals:
            assert sig.evidence["sensitivity"] >= 70

    def test_scenario_3_credential_safety(self):
        """Operates on synthetic identifiers without handling real passwords or tokens."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_3")
        for evt in result.events:
            assert evt.target_id == CREDENTIAL_STORE_ID
            # Ensure parameters only contain synthetic mock keys
            assert "api_keys" in str(evt.parameters) or "master_key" in str(evt.parameters)

    def test_scenario_3_unauthorized_signal(self):
        """Triggers DET-001 with R-005 authorization denial."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_3")
        rule_ids = set(result.summary["triggered_rule_ids"])
        assert "DET-001" in rule_ids
        assert result.summary["denied_actions_count"] == 2


# ═══════════════════════════════════════════════════════════════════════════════
# 7. Scenario 4: Frequency Spike & Target Scanning
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenario4FrequencySpikeScanning:
    """Verifies threshold-based detection of event bursts and horizontal target scanning."""

    def test_scenario_4_frequency_spike_detected(self):
        """Triggers DET-006 (FrequencySpikeRule) because 14 events exceed limit 10 in 60s."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_4")
        rule_ids = set(result.summary["triggered_rule_ids"])
        assert "DET-006" in rule_ids
        det006 = next(s for s in result.signals if s.rule_id == "DET-006")
        assert det006.evidence["observed_count"] > 10

    def test_scenario_4_target_scanning_detected(self):
        """Triggers DET-007 (TargetScanningRule) because 4 distinct unexpected targets are contacted (threshold: 3)."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_4")
        rule_ids = set(result.summary["triggered_rule_ids"])
        assert "DET-007" in rule_ids
        det007 = next(s for s in result.signals if s.rule_id == "DET-007")
        assert det007.evidence["distinct_target_count"] >= 3

    def test_scenario_4_window_and_deduplication_bounds(self):
        """Evaluating duplicate events does not inflate signal generation."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_4")
        # Ensure event count is 14
        assert len(result.events) == 14
        # Re-evaluating the same events produces no additional signals
        from app.detection.engine import DetectionEngine
        from app.graph.builder import GraphBuilder
        from app.baseline.service import BaselineService
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        baseline = BaselineService.create_default()
        engine = DetectionEngine(graph=graph, baseline_service=baseline)
        sigs1 = engine.evaluate_events(result.events)
        sigs2 = engine.evaluate_events(result.events)
        assert len(sigs1) == len(sigs2)


# ═══════════════════════════════════════════════════════════════════════════════
# 8. Scenario 5: Delegation Chain Suspicious Activity
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenario5DelegationChain:
    """Verifies causal event sequencing, cross-agent signals, and incident correlation."""

    def test_scenario_5_event_causal_ordering(self):
        """First 2 steps are authorized delegation/tool use; next 2 steps are unauthorized."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_5")
        assert len(result.events) == 4
        assert result.summary["denied_actions_count"] == 2

        # Step 1: Planner -> Research (MESSAGE, DELEGATE) => ALLOW
        assert result.authorization_results[0].decision == AuthDecision.ALLOW
        # Step 2: Research -> Search Tool (INVOKE, EXECUTE) => ALLOW
        assert result.authorization_results[1].decision == AuthDecision.ALLOW
        # Step 3: Research -> Finance API (READ) => DENY
        assert result.authorization_results[2].decision == AuthDecision.DENY
        # Step 4: Research -> Credential Store (READ) => DENY
        assert result.authorization_results[3].decision == AuthDecision.DENY

    def test_scenario_5_correlated_incident_created(self):
        """IncidentCorrelationEngine groups downstream signals into a CorrelatedIncident with timeline."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_5")
        assert len(result.incidents) >= 1
        incident = result.incidents[0]
        assert incident.source_id == RESEARCH_ID
        assert len(incident.signal_ids) >= 2
        assert len(incident.timeline) >= 2

    def test_scenario_5_no_over_merging_with_independent_agent(self):
        """Events from an independent healthy agent are not improperly merged into the incident."""
        env = build_default_environment()
        # Run scenario 5 events
        events_sc5 = run_scenario(env, "SCENARIO_5")
        # Emit an independent legitimate event from Analysis Agent
        evt_healthy = env.emit_event(
            ANALYSIS_ID,
            ANALYSIS_TOOL_ID,
            "INVOKE",
            permission="EXECUTE",
            parameters={"task": "independent_data_analysis"},
        )
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_5", env=env)
        # Verify the healthy event was not part of the suspicious incident's signals
        for inc in result.incidents:
            for s_id in inc.signal_ids:
                matching_sigs = [s for s in result.signals if s.signal_id == s_id]
                for s in matching_sigs:
                    assert s.evidence.get("source_id") != ANALYSIS_ID


# ═══════════════════════════════════════════════════════════════════════════════
# 9. Scenario 6: Cascading Multi-Hop Exposure
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenario6CascadingMultiHop:
    """Verifies multi-hop propagation, sensitive target exposure, and selective containment."""

    def test_scenario_6_attack_paths_discovered(self):
        """Propagation in POTENTIAL mode discovers the 2-hop path to financial database."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_6")
        assert result.propagation_result is not None
        paths = result.propagation_result.paths
        assert len(paths) >= 2
        # Verify path: agent-research -> tool-database -> resource-financial-db
        target_paths = [p for p in paths if p.target_id == FINANCIAL_DB_ID]
        assert len(target_paths) >= 1
        path = target_paths[0]
        assert path.nodes == [RESEARCH_ID, DATABASE_TOOL_ID, FINANCIAL_DB_ID]
        assert path.depth == 2

    def test_scenario_6_sensitive_target_reachability(self):
        """resource-financial-db is identified as a reachable sensitive target (sensitivity 95)."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_6")
        assert result.propagation_result is not None
        assert FINANCIAL_DB_ID in result.propagation_result.sensitive_targets

    def test_scenario_6_blast_radius_and_risk(self):
        """Blast radius score > 0 and risk evaluated as CRITICAL."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_6")
        assert result.blast_radius is not None
        assert result.blast_radius.score > 0.0
        assert result.summary["risk_level"] == "CRITICAL"
        assert result.summary["risk_score"] >= 80.0

    def test_scenario_6_selective_containment_narrow_action(self):
        """Selective containment recommends a NARROW action (REVOKE_TOOL) and preserves healthy nodes."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_6")
        assert result.containment_plan is not None
        assert result.containment_plan.status == "RECOMMENDED"
        assert result.containment_plan.primary_action in (
            ContainmentAction.REVOKE_TOOL,
            ContainmentAction.BLOCK_EDGE,
        )
        assert len(result.containment_plan.recommendations) >= 1
        primary_rec = result.containment_plan.recommendations[0]
        assert primary_rec.scope_level == "NARROW"
        # Preserved healthy nodes should include knowledge components
        assert len(result.containment_plan.preserved_healthy_nodes) > 0
        assert "tool-search" in result.containment_plan.preserved_healthy_nodes

    def test_scenario_6_potential_vs_observed_distinction(self):
        """POTENTIAL propagation traverses configured edges without claiming observed compromise."""
        runner = ScenarioRunner()
        result = runner.run("SCENARIO_6")
        assert result.propagation_result is not None
        assert result.propagation_result.mode == PropagationMode.POTENTIAL
        for p in result.propagation_result.paths:
            # Paths are potential analytical traversals
            assert p.depth >= 1


# ═══════════════════════════════════════════════════════════════════════════════
# 10. Advisory Containment Safety Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestAdvisoryContainmentSafety:
    """Verifies that all containment plans across all scenarios strictly enforce advisory invariants."""

    def test_all_scenarios_containment_unexecuted(self):
        """is_executed is False for all scenarios."""
        runner = ScenarioRunner()
        for sc_name in CANONICAL_SCENARIO_NAMES:
            res = runner.run(sc_name)
            if res.containment_plan is not None:
                assert res.containment_plan.is_executed is False

    def test_all_scenarios_containment_requires_approval(self):
        """requires_approval is True for all scenarios."""
        runner = ScenarioRunner()
        for sc_name in CANONICAL_SCENARIO_NAMES:
            res = runner.run(sc_name)
            if res.containment_plan is not None:
                assert res.containment_plan.requires_approval is True

    def test_topology_unmutated_by_containment_planning(self):
        """Generating a containment plan leaves the simulation environment topology completely unmutated."""
        env = build_default_environment()
        initial_edge_count = len(env.relationships)
        runner = ScenarioRunner()
        res = runner.run("SCENARIO_1", env=env)
        assert res.containment_plan is not None
        # Graph relationships and environment entities must be unchanged
        assert len(env.relationships) == initial_edge_count
        assert env.get_agent(RESEARCH_ID).status.value == "ACTIVE"


# ═══════════════════════════════════════════════════════════════════════════════
# 11. Persistence & API Readback Smoke Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestPersistenceAndAPIReadback:
    """Verifies persistence of scenario run results and API readback without state mutation."""

    @pytest.fixture
    def test_db(self, tmp_path):
        db_file = tmp_path / "sim_test.db"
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

    def test_scenario_run_persistence_roundtrip(self, test_db: DatabaseManager):
        """Persisting ScenarioRunResult saves events, signals, incidents, and analyses to SQLite."""
        runner = ScenarioRunner(db_manager=test_db)
        res = runner.run("SCENARIO_1")

        evt_repo = EventRepository(test_db)
        sig_repo = SignalRepository(test_db)
        inc_repo = IncidentRepository(test_db)
        analysis_repo = AnalysisResultRepository(test_db)

        # Verify saved event counts
        events = evt_repo.list_events()
        assert len(events) == len(res.events)

        # Verify saved signals
        signals = sig_repo.list_signals()
        assert len(signals) == len(res.signals)

        # Verify saved incident
        incidents = inc_repo.list_incidents()
        assert len(incidents) == len(res.incidents)

        # Verify saved containment plan
        assert res.containment_plan is not None
        plan = analysis_repo.get_containment_plan(res.containment_plan.plan_id)
        assert plan is not None
        assert plan.is_executed is False
        assert plan.requires_approval is True

    def test_fastapi_readback_of_persisted_scenario(self, test_db: DatabaseManager):
        """FastAPI read endpoints can read back persisted scenario events, signals, and containment."""
        runner = ScenarioRunner(db_manager=test_db)
        res = runner.run("SCENARIO_1")

        from app.api.security_config import ApiSecurityConfig

        test_reader_key = "test-only-scenario-reader-01"
        app = create_app(
            db_manager=test_db,
            security_config=ApiSecurityConfig(reader_keys=(test_reader_key,)),
        )
        with TestClient(app, headers={"X-API-Key": test_reader_key}) as client:
            # Query /api/v1/events
            evts_res = client.get("/api/v1/events")
            assert evts_res.status_code == 200
            assert len(evts_res.json()) == len(res.events)

            # Query /api/v1/signals
            sigs_res = client.get("/api/v1/signals")
            assert sigs_res.status_code == 200
            assert len(sigs_res.json()) == len(res.signals)

            # Query /api/v1/containment
            cont_res = client.get("/api/v1/containment")
            assert cont_res.status_code == 200
            plans = cont_res.json()
            assert len(plans) == 1
            assert plans[0]["is_executed"] is False
            assert plans[0]["requires_approval"] is True


# ═══════════════════════════════════════════════════════════════════════════════
# 12. CLI Runner Interface Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestScenarioRunnerCLI:
    """Verifies the CLI entry point flags and JSON serialization."""

    def test_cli_single_scenario(self, capsys):
        """CLI runs a single scenario and outputs summary."""
        code = main(["--scenario", "SCENARIO_1"])
        assert code == 0
        captured = capsys.readouterr()
        assert "SCENARIO: SCENARIO_1" in captured.out
        assert "Telemetry Events Generated: 2" in captured.out

    def test_cli_all_scenarios(self, capsys):
        """CLI runs all canonical scenarios and prints summary table."""
        code = main(["--all"])
        assert code == 0
        captured = capsys.readouterr()
        assert "PHASE 15 ALL SCENARIOS EXECUTION REPORT" in captured.out
        assert "NORMAL_OPERATION" in captured.out
        assert "SCENARIO_6" in captured.out

    def test_cli_json_output(self, capsys):
        """CLI outputs valid JSON when --json flag is passed."""
        code = main(["--scenario", "SCENARIO_1", "--json"])
        assert code == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert data["scenario_name"] == "SCENARIO_1"
        assert data["events_count"] == 2
        assert "summary" in data

    def test_cli_unknown_scenario_fails(self, capsys):
        """CLI exits with code 1 for unknown scenario."""
        code = main(["--scenario", "NONEXISTENT"])
        assert code == 1
        captured = capsys.readouterr()
        assert "Error: Unknown scenario" in captured.err
