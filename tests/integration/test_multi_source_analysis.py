"""
CyberSentinel — Multi-Source Threat Analysis & Persistence Tests (H03)

Tests genuine multi-agent synthetic pipelines, source attribution,
cross-source evidence isolation, incident correlation, atomic all-source
persistence, and rollback on second-source write failure.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import pytest

from app.authorization.service import AuthorizationResult
from app.common.enums import AuthDecision, EventStatus, NodeType, RiskLevel, SignalCategory
from app.evaluation.cases import CaseDefinition
from app.evaluation.evaluator import EvaluationEngine
from app.evaluation.models import EvaluationCase, EvaluationLabel
from app.graph.builder import GraphBuilder
from app.incidents.engine import IncidentCorrelationEngine
from app.models.attack_path import AttackPath
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository
from app.simulation.analysis import attribute_threat_evidence, run_multi_source_analysis
from app.simulation.runner import ScenarioRunner
from app.simulation.setup import (
    ANALYSIS_ID,
    CREDENTIAL_STORE_ID,
    FINANCE_API_ID,
    FINANCIAL_DB_ID,
    RESEARCH_ID,
    SEARCH_TOOL_ID,
    build_default_environment,
)


@pytest.fixture
def test_db():
    db = DatabaseManager(PersistenceConfig.in_memory())
    yield db
    db.close()


def _build_two_agent_events(base_ts: datetime | None = None) -> list[RuntimeEvent]:
    t0 = base_ts or datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    return [
        RuntimeEvent(
            event_id="evt-ms-research-1",
            source_id=RESEARCH_ID,
            target_id=FINANCE_API_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="READ",
            permission="READ",
            timestamp=t0,
            status=EventStatus.DENIED,
        ),
        RuntimeEvent(
            event_id="evt-ms-analysis-1",
            source_id=ANALYSIS_ID,
            target_id=CREDENTIAL_STORE_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.RESOURCE,
            action="READ",
            permission="READ",
            timestamp=t0 + timedelta(seconds=5),
            status=EventStatus.DENIED,
        ),
    ]


class TestMultiSourceAttributionAndIsolation:
    """Unit and pipeline tests for source discovery, isolation, and ordering."""

    def test_two_independent_agents_analyzed_separately(self, test_db: DatabaseManager):
        env = build_default_environment()
        events = _build_two_agent_events()

        runner = ScenarioRunner(db_manager=test_db)
        res = runner.run_events(
            scenario_name="SYNTHETIC_TWO_SOURCE",
            env=env,
            events=events,
            is_attack=True,
        )

        assert len(res.source_analyses) == 2
        assert [a.source_id for a in res.source_analyses] == sorted([ANALYSIS_ID, RESEARCH_ID])
        assert res.summary["threat_sources_count"] == 2
        assert res.summary["threat_sources"] == sorted([ANALYSIS_ID, RESEARCH_ID])

        by_src = {a.source_id: a for a in res.source_analyses}
        research_a = by_src[RESEARCH_ID]
        analysis_a = by_src[ANALYSIS_ID]

        # Strict evidence isolation: no cross-source signal or denial leakage
        assert set(research_a.signal_ids).isdisjoint(set(analysis_a.signal_ids))
        assert research_a.denied_references == [f"R-005:{FINANCE_API_ID}"]
        assert analysis_a.denied_references == [f"R-005:{CREDENTIAL_STORE_ID}"]

        # Distinct per-source downstream artifacts
        assert research_a.propagation_result.source_id == RESEARCH_ID
        assert analysis_a.propagation_result.source_id == ANALYSIS_ID
        assert research_a.risk_assessment.source_id == RESEARCH_ID
        assert analysis_a.risk_assessment.source_id == ANALYSIS_ID
        assert research_a.blast_radius.source_id == RESEARCH_ID
        assert analysis_a.blast_radius.source_id == ANALYSIS_ID
        assert research_a.containment_plan.source_id == RESEARCH_ID
        assert analysis_a.containment_plan.source_id == ANALYSIS_ID

        # H02 advisory-only invariant on all plans
        for a in res.source_analyses:
            assert a.containment_plan.is_executed is False
            assert a.containment_plan.requires_approval is True

        # Primary alias matches primary_source_id
        assert res.primary_source_id is not None
        primary_a = by_src[res.primary_source_id]
        assert res.containment_plan is not None
        assert res.containment_plan.plan_id == primary_a.containment_plan.plan_id
        assert res.risk_assessment is not None
        assert res.risk_assessment.assessment_id == primary_a.risk_assessment.assessment_id

    def test_reordered_inputs_produce_deterministic_ordering_and_primary(self):
        env1 = build_default_environment()
        env2 = build_default_environment()
        events_fwd = _build_two_agent_events()
        events_rev = list(reversed(events_fwd))

        res1 = ScenarioRunner().run_events("ORDER_FWD", env1, events_fwd, is_attack=True)
        res2 = ScenarioRunner().run_events("ORDER_REV", env2, events_rev, is_attack=True)

        assert [a.source_id for a in res1.source_analyses] == [
            a.source_id for a in res2.source_analyses
        ]
        assert res1.primary_source_id == res2.primary_source_id
        assert res1.summary["risk_score"] == res2.summary["risk_score"]

    def test_denial_only_and_signal_only_sources_discovered_without_contamination(self):
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

        # Signal-only for RESEARCH_ID, Denial-only for ANALYSIS_ID
        sig_only = SecuritySignal(
            signal_id="sig-only-research",
            rule_id="DET-006",
            category=SignalCategory.FREQUENCY_SPIKE,
            severity=RiskLevel.MEDIUM,
            score=50.0,
            description="Frequency spike on research agent",
            evidence={"source_id": RESEARCH_ID},
            timestamp=t0,
        )
        denial_only = AuthorizationResult(
            decision=AuthDecision.DENY,
            source_id=ANALYSIS_ID,
            target_id=FINANCE_API_ID,
            rule_id="R-005",
            reason="No relationship",
            decision_timestamp=t0 + timedelta(seconds=2),
        )

        multi = run_multi_source_analysis(
            graph=graph,
            events=[],
            signals=[sig_only],
            auth_results=[denial_only],
        )

        assert [a.source_id for a in multi.source_analyses] == [ANALYSIS_ID, RESEARCH_ID]
        by_src = {a.source_id: a for a in multi.source_analyses}
        assert by_src[RESEARCH_ID].signal_ids == ["sig-only-research"]
        assert by_src[RESEARCH_ID].denied_references == []
        assert by_src[ANALYSIS_ID].signal_ids == []
        assert by_src[ANALYSIS_ID].denied_references == [f"R-005:{FINANCE_API_ID}"]

    def test_unknown_missing_and_non_agent_sources_do_not_fallback_to_research(self):
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

        sig_missing = SecuritySignal(
            signal_id="sig-missing-src",
            rule_id="DET-008",
            category=SignalCategory.BEHAVIOR_DEVIATION,
            severity=RiskLevel.MEDIUM,
            score=50.0,
            description="Missing source",
            evidence={},
            timestamp=t0,
        )
        sig_unknown = SecuritySignal(
            signal_id="sig-unknown-src",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Unknown agent",
            evidence={"source_id": "agent-nonexistent"},
            timestamp=t0,
        )
        sig_tool_as_source = SecuritySignal(
            signal_id="sig-tool-src",
            rule_id="DET-009",
            category=SignalCategory.SUSPICIOUS_RELATIONSHIP,
            severity=RiskLevel.HIGH,
            score=65.0,
            description="Tool reported as source",
            evidence={"source_id": SEARCH_TOOL_ID},
            timestamp=t0,
        )
        sig_valid = SecuritySignal(
            signal_id="sig-valid-analysis",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Valid analysis agent signal",
            evidence={"source_id": ANALYSIS_ID},
            timestamp=t0,
        )

        attr = attribute_threat_evidence(
            graph=graph,
            events=[],
            signals=[sig_missing, sig_unknown, sig_tool_as_source, sig_valid],
            auth_results=[],
        )

        # Must NEVER fallback to RESEARCH_ID or treat SEARCH_TOOL_ID as an agent source
        assert attr.source_ids == [ANALYSIS_ID]
        assert RESEARCH_ID not in attr.source_ids
        assert SEARCH_TOOL_ID not in attr.source_ids
        assert attr.unassigned_signal_ids == [
            "sig-missing-src",
            "sig-tool-src",
            "sig-unknown-src",
        ]
        assert len(attr.diagnostics) == 3

    def test_common_target_incidents_do_not_inherit_other_source_attack_paths(self):
        """Two sources reaching a common target outside correlation window keep separate attack paths."""
        t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
        sig_a = SecuritySignal(
            signal_id="sig-a-common",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="A targets financial DB",
            evidence={"source_id": RESEARCH_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=t0,
        )
        sig_b = SecuritySignal(
            signal_id="sig-b-common",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="B targets financial DB much later",
            evidence={"source_id": ANALYSIS_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=t0 + timedelta(hours=2),
        )
        path_a = AttackPath(
            path_id="path-research-only",
            source_id=RESEARCH_ID,
            target_id=FINANCIAL_DB_ID,
            nodes=[RESEARCH_ID, FINANCIAL_DB_ID],
            hop_count=1,
        )
        path_b = AttackPath(
            path_id="path-analysis-only",
            source_id=ANALYSIS_ID,
            target_id=FINANCIAL_DB_ID,
            nodes=[ANALYSIS_ID, FINANCIAL_DB_ID],
            hop_count=1,
        )

        inc_res = IncidentCorrelationEngine().correlate(
            signals=[sig_a, sig_b],
            attack_paths=[path_a, path_b],
        )
        assert len(inc_res.incidents) == 2
        by_src = {inc.source_id: inc for inc in inc_res.incidents}
        assert by_src[RESEARCH_ID].attack_paths == ["path-research-only"]
        assert by_src[ANALYSIS_ID].attack_paths == ["path-analysis-only"]

    def test_evaluator_uses_multi_source_analysis_for_custom_case(self):
        events = _build_two_agent_events()
        case_def = CaseDefinition(
            case=EvaluationCase(
                case_id="SYNTH_MULTI_001",
                name="Synthetic Two-Agent Case",
                description="Tests EvaluationEngine multi-source path",
                ground_truth_label=EvaluationLabel.ATTACK,
                expected_rules=["DET-001"],
            ),
            env_factory=build_default_environment,
            event_runner=lambda _env: events,
        )
        res = EvaluationEngine().evaluate_case(case_def)
        assert res.combined_classification_match is True
        assert res.rules_only_classification_match is True
        assert res.expected_rules_detected is True
        assert res.containment_status == "RECOMMENDED"

    def test_mismatched_source_and_event_id_is_quarantined_and_never_leaks_events(self):
        """Signal with mismatched source_id vs linked event.source_id is quarantined."""
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        events = _build_two_agent_events()
        t0 = events[0].timestamp

        # Mismatched signal: claims RESEARCH_ID but points to ANALYSIS_ID's event
        sig_mismatch = SecuritySignal(
            signal_id="sig-mismatch-src-evt",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Mismatched source_id and event_id",
            evidence={"source_id": RESEARCH_ID, "event_id": "evt-ms-analysis-1"},
            timestamp=t0,
        )
        # Genuine eventless signal for RESEARCH_ID (must still be attributed)
        sig_eventless = SecuritySignal(
            signal_id="sig-eventless-research",
            rule_id="DET-006",
            category=SignalCategory.FREQUENCY_SPIKE,
            severity=RiskLevel.MEDIUM,
            score=50.0,
            description="Eventless frequency spike",
            evidence={"source_id": RESEARCH_ID},
            timestamp=t0 + timedelta(seconds=1),
        )
        # Missing source_id with valid linked event_id fallback to ANALYSIS_ID
        sig_fallback = SecuritySignal(
            signal_id="sig-fallback-analysis",
            rule_id="DET-004",
            category=SignalCategory.SENSITIVE_RESOURCE,
            severity=RiskLevel.CRITICAL,
            score=80.0,
            description="Fallback via linked event_id",
            evidence={"event_id": "evt-ms-analysis-1"},
            timestamp=t0 + timedelta(seconds=2),
        )

        attr = attribute_threat_evidence(
            graph=graph,
            events=events,
            signals=[sig_mismatch, sig_eventless, sig_fallback],
            auth_results=[],
        )

        assert attr.source_ids == [ANALYSIS_ID, RESEARCH_ID]
        assert attr.unassigned_signal_ids == ["sig-mismatch-src-evt"]
        assert any("mismatched source_id" in d for d in attr.diagnostics)

        # Verify strict cross-source event and signal isolation
        assert [s.signal_id for s in attr.bundles[RESEARCH_ID].signals] == ["sig-eventless-research"]
        assert [e.event_id for e in attr.bundles[RESEARCH_ID].events] == ["evt-ms-research-1"]
        assert "evt-ms-analysis-1" not in [e.event_id for e in attr.bundles[RESEARCH_ID].events]

        assert [s.signal_id for s in attr.bundles[ANALYSIS_ID].signals] == ["sig-fallback-analysis"]
        assert [e.event_id for e in attr.bundles[ANALYSIS_ID].events] == ["evt-ms-analysis-1"]

        # Verify end-to-end run_multi_source_analysis preserves isolation
        multi = run_multi_source_analysis(
            graph=graph,
            events=events,
            signals=[sig_mismatch, sig_eventless, sig_fallback],
            auth_results=[],
        )
        by_src = {a.source_id: a for a in multi.source_analyses}
        assert by_src[RESEARCH_ID].signal_ids == ["sig-eventless-research"]
        assert by_src[RESEARCH_ID].event_ids == ["evt-ms-research-1"]
        assert by_src[ANALYSIS_ID].signal_ids == ["sig-fallback-analysis"]
        assert by_src[ANALYSIS_ID].event_ids == ["evt-ms-analysis-1"]
        assert multi.unassigned_signal_ids == ["sig-mismatch-src-evt"]


class TestMultiSourcePersistenceAndRollback:
    """Atomic all-source persistence, retrieval without duplication, and failure rollback."""

    def test_all_sources_persisted_without_duplication_and_idempotent(self, test_db: DatabaseManager):
        env = build_default_environment()
        events = _build_two_agent_events()
        runner = ScenarioRunner(db_manager=test_db)

        res = runner.run_events("MULTI_PERSIST", env, events, is_attack=True)
        assert len(res.source_analyses) == 2

        analysis_repo = AnalysisResultRepository(test_db)
        plans = analysis_repo.list_containment_plans()
        risks = analysis_repo.list_risk_assessments()
        blasts = analysis_repo.list_blast_radius()
        props = analysis_repo.list_propagations()

        # Exactly 2 of each (one per source, no duplicate primary alias writes)
        assert len(plans) == 2
        assert {p.source_id for p in plans} == {ANALYSIS_ID, RESEARCH_ID}
        assert len(risks) == 2
        assert len(blasts) == 2
        assert len(props) == 2

        # Source-filtered retrieval works
        assert len(analysis_repo.list_containment_plans(source_id=ANALYSIS_ID)) == 1
        assert len(analysis_repo.list_containment_plans(source_id=RESEARCH_ID)) == 1

        # Idempotent replay does not duplicate rows
        runner.persist_run(
            events=res.events,
            signals=res.signals,
            incidents=res.incidents,
            source_analyses=res.source_analyses,
        )
        assert len(analysis_repo.list_containment_plans()) == 2
        assert len(EventRepository(test_db).list_events()) == len(events)
        assert len(SignalRepository(test_db).list_signals()) == len(res.signals)

    def test_failure_on_second_source_rolls_back_entire_transaction(self, test_db: DatabaseManager):
        env = build_default_environment()
        events = _build_two_agent_events()
        res = ScenarioRunner().run_events("MULTI_ROLLBACK", env, events, is_attack=True)
        assert len(res.source_analyses) == 2

        runner = ScenarioRunner(db_manager=test_db)
        orig_save = AnalysisResultRepository.save_containment_plan
        call_count = {"n": 0}

        def fail_on_second(self_repo, plan, cursor=None):
            call_count["n"] += 1
            if call_count["n"] == 2:
                raise RuntimeError("Simulated write failure on second source containment plan")
            return orig_save(self_repo, plan, cursor=cursor)

        with patch.object(AnalysisResultRepository, "save_containment_plan", new=fail_on_second):
            with pytest.raises(RuntimeError, match="second source"):
                runner.persist_run(
                    events=res.events,
                    signals=res.signals,
                    incidents=res.incidents,
                    source_analyses=res.source_analyses,
                )

        # Verify total rollback across all repositories (including first source)
        assert len(EventRepository(test_db).list_events()) == 0
        assert len(SignalRepository(test_db).list_signals()) == 0
        assert len(IncidentRepository(test_db).list_incidents()) == 0
        analysis_repo = AnalysisResultRepository(test_db)
        assert len(analysis_repo.list_containment_plans()) == 0
        assert len(analysis_repo.list_risk_assessments()) == 0
        assert len(analysis_repo.list_blast_radius()) == 0
        assert len(analysis_repo.list_propagations()) == 0
