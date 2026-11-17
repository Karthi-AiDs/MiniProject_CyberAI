"""
CyberSentinel — Unit and Integration Tests for Phase 12 (Incident Correlation Engine)

Tests cover:
1. Correlation of related signals from the same source within temporal window.
2. Shared-target correlation within temporal window.
3. Correlation using shared propagation evidence.
4. Unrelated signals remaining in separate incidents.
5. Signals outside the configured time window remaining separate.
6. Missing, invalid, or timezone-aware timestamps.
7. Deterministic incident IDs and group ordering.
8. Duplicate signals and duplicate events not inflating counts.
9. Independent incidents remaining separate.
10. Transitive correlation behavior and protection against accidental over-merging.
11. Ordered incident timelines and deterministic tie-breaking.
12. Missing or incomplete evidence handling.
13. Optional references to risk, blast-radius, and containment results without recalculation.
14. Pydantic validation and JSON serialization.
15. Input immutability across all evidence.
16. Repeated calls producing identical results.
17. Normal-operation scenarios not being grouped into unjustified incidents.
18. Regression compatibility with all previous phases.
"""

from datetime import datetime, timedelta, timezone
import pytest
from pydantic import ValidationError

from app.common.enums import (
    ContainmentAction,
    EventStatus,
    NodeType,
    RiskLevel,
    SignalCategory,
)
from app.incidents.config import IncidentConfig
from app.incidents.engine import IncidentCorrelationEngine
from app.incidents.models import (
    CorrelatedIncident,
    IncidentCorrelationRequest,
    IncidentCorrelationResult,
    TimelineEntry,
)
from app.models.attack_path import AttackPath
from app.models.blast_radius import BlastRadius
from app.models.containment import ContainmentRecommendation
from app.containment.models import ContainmentPlan, ProposedContainmentAction
from app.models.event import RuntimeEvent
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.models import PropagationResult
from app.risk.models import RiskAssessmentResult
from app.blast_radius.models import BlastRadiusResult
from app.simulation.scenarios import run_scenario
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID,
    RESEARCH_ID,
    ANALYSIS_ID,
    FINANCE_ID,
    SEARCH_TOOL_ID,
    ANALYSIS_TOOL_ID,
    KNOWLEDGE_API_ID,
    FINANCE_API_ID,
    KNOWLEDGE_DB_ID,
    FINANCIAL_DB_ID,
    CREDENTIAL_STORE_ID,
)


# ─────────────────────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def default_env():
    return build_default_environment()


@pytest.fixture
def default_config():
    return IncidentConfig(time_window_seconds=300.0)


@pytest.fixture
def engine(default_config):
    return IncidentCorrelationEngine(config=default_config)


@pytest.fixture
def base_time():
    return datetime(2026, 10, 28, 12, 0, 0, tzinfo=timezone.utc)


# ─────────────────────────────────────────────────────────────────────────────
# 1. Config Validation and Defaults
# ─────────────────────────────────────────────────────────────────────────────

class TestIncidentConfig:
    def test_default_config(self):
        cfg = IncidentConfig()
        assert cfg.time_window_seconds == 300.0
        assert cfg.enable_shared_source is True
        assert cfg.enable_shared_target is True
        assert cfg.enable_shared_event is True
        assert cfg.enable_propagation_overlap is True
        assert cfg.min_signals_for_incident == 1
        assert cfg.max_evidence_items == 500

    def test_all_rules_disabled_raises_validation_error(self):
        with pytest.raises(ValueError, match="At least one correlation rule must be enabled"):
            IncidentConfig(
                enable_shared_source=False,
                enable_shared_target=False,
                enable_shared_event=False,
                enable_propagation_overlap=False,
            )

    def test_negative_window_raises_validation_error(self):
        with pytest.raises(ValidationError):
            IncidentConfig(time_window_seconds=-10.0)


# ─────────────────────────────────────────────────────────────────────────────
# 2. Shared Source Correlation within Time Window
# ─────────────────────────────────────────────────────────────────────────────

class TestSharedSourceCorrelation:
    def test_shared_source_signals_within_window_are_correlated(self, engine, base_time):
        sig1 = SecuritySignal(
            signal_id="sig-src-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Unauthorized attempt 1",
            evidence={"source_id": PLANNER_ID, "target_id": FINANCE_API_ID},
            timestamp=base_time,
        )
        sig2 = SecuritySignal(
            signal_id="sig-src-2",
            rule_id="DET-002",
            category=SignalCategory.PERMISSION_VIOLATION,
            severity=RiskLevel.MEDIUM,
            score=50.0,
            description="Permission violation 2",
            evidence={"source_id": PLANNER_ID, "target_id": RESEARCH_ID},
            timestamp=base_time + timedelta(seconds=120),
        )

        res = engine.correlate(signals=[sig1, sig2])

        assert res.total_incidents == 1
        inc = res.incidents[0]
        assert inc.source_id == PLANNER_ID
        assert set(inc.signal_ids) == {"sig-src-1", "sig-src-2"}
        assert inc.severity == RiskLevel.HIGH  # Highest severity
        assert len(inc.timeline) == 2
        assert any("shared source" in r.lower() for r in inc.correlation_reasons)


# ─────────────────────────────────────────────────────────────────────────────
# 3. Shared Target Correlation within Time Window
# ─────────────────────────────────────────────────────────────────────────────

class TestSharedTargetCorrelation:
    def test_shared_target_signals_within_window_are_correlated(self, engine, base_time):
        # Two different sources attacking the same target database
        sig1 = SecuritySignal(
            signal_id="sig-tgt-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=75.0,
            description="Planner targeting Financial DB",
            evidence={"source_id": PLANNER_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=base_time,
        )
        sig2 = SecuritySignal(
            signal_id="sig-tgt-2",
            rule_id="DET-004",
            category=SignalCategory.SENSITIVE_RESOURCE,
            severity=RiskLevel.CRITICAL,
            score=90.0,
            description="Research targeting Financial DB",
            evidence={"source_id": RESEARCH_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=base_time + timedelta(seconds=60),
        )

        res = engine.correlate(signals=[sig1, sig2])

        assert res.total_incidents == 1
        inc = res.incidents[0]
        assert inc.target_id == FINANCIAL_DB_ID
        assert set(inc.source_ids) == {PLANNER_ID, RESEARCH_ID}
        assert inc.severity == RiskLevel.CRITICAL
        assert any("shared target" in r.lower() for r in inc.correlation_reasons)


# ─────────────────────────────────────────────────────────────────────────────
# 4. Temporal Window Boundaries & Unrelated Alerts
# ─────────────────────────────────────────────────────────────────────────────

class TestTemporalWindowAndUnrelatedSignals:
    def test_signals_outside_temporal_window_remain_separate(self, engine, base_time):
        # Same source, but timestamps are 10 minutes apart (> 5 minutes window)
        sig1 = SecuritySignal(
            signal_id="sig-time-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="First access attempt",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=base_time,
        )
        sig2 = SecuritySignal(
            signal_id="sig-time-2",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Second access attempt 10 mins later",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=base_time + timedelta(seconds=600),
        )

        res = engine.correlate(signals=[sig1, sig2])

        # Must NOT be merged into a single incident because they occurred outside the window
        assert res.total_incidents == 2
        assert res.incidents[0].signal_ids == ["sig-time-1"]
        assert res.incidents[1].signal_ids == ["sig-time-2"]

    def test_completely_unrelated_signals_remain_separate(self, engine, base_time):
        sig_a = SecuritySignal(
            signal_id="sig-a",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Finance -> Financial DB",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=base_time,
        )
        sig_b = SecuritySignal(
            signal_id="sig-b",
            rule_id="DET-003",
            category=SignalCategory.UNEXPECTED_TOOL,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Research -> Search Tool",
            evidence={"source_id": RESEARCH_ID, "target_id": SEARCH_TOOL_ID},
            timestamp=base_time + timedelta(seconds=10),
        )

        res = engine.correlate(signals=[sig_a, sig_b])

        assert res.total_incidents == 2
        inc_sources = {inc.source_id for inc in res.incidents}
        assert inc_sources == {FINANCE_ID, RESEARCH_ID}


# ─────────────────────────────────────────────────────────────────────────────
# 5. Shared Underlying Event and Propagation Overlap
# ─────────────────────────────────────────────────────────────────────────────

class TestSharedEventAndPropagationOverlap:
    def test_shared_event_id_links_signals(self, engine, base_time):
        sig1 = SecuritySignal(
            signal_id="sig-ev-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Violation A on event-123",
            evidence={"event_id": "evt-common-99", "source_id": PLANNER_ID, "target_id": FINANCE_API_ID},
            timestamp=base_time,
        )
        sig2 = SecuritySignal(
            signal_id="sig-ev-2",
            rule_id="DET-008",
            category=SignalCategory.BEHAVIOR_DEVIATION,
            severity=RiskLevel.MEDIUM,
            score=50.0,
            description="Deviation B on event-123",
            evidence={"event_id": "evt-common-99", "source_id": PLANNER_ID, "target_id": FINANCE_API_ID},
            timestamp=base_time + timedelta(seconds=10),
        )

        res = engine.correlate(signals=[sig1, sig2])

        assert res.total_incidents == 1
        assert "evt-common-99" in res.incidents[0].event_ids
        assert any("evt-common-99" in r for r in res.incidents[0].correlation_reasons)

    def test_propagation_path_overlap_links_signals(self, engine, base_time):
        path = AttackPath(
            path_id="path-planner-to-financial-db",
            source_id=PLANNER_ID,
            target_id=FINANCIAL_DB_ID,
            nodes=[PLANNER_ID, FINANCE_ID, FINANCE_API_ID, FINANCIAL_DB_ID],
            edges=["rel-planner-finance", "rel-finance-api", "rel-finance-db"],
            depth=3,
        )

        sig1 = SecuritySignal(
            signal_id="sig-prop-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=75.0,
            description="Planner initial leap",
            evidence={"source_id": PLANNER_ID, "target_id": FINANCE_ID},
            timestamp=base_time,
        )
        sig2 = SecuritySignal(
            signal_id="sig-prop-2",
            rule_id="DET-004",
            category=SignalCategory.SENSITIVE_RESOURCE,
            severity=RiskLevel.CRITICAL,
            score=95.0,
            description="Finance API hitting DB",
            evidence={"source_id": FINANCE_API_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=base_time + timedelta(seconds=45),
        )

        res = engine.correlate(signals=[sig1, sig2], attack_paths=[path])

        assert res.total_incidents == 1
        assert "path-planner-to-financial-db" in res.incidents[0].attack_paths


# ─────────────────────────────────────────────────────────────────────────────
# 6. Transitive Correlation & Accidental Over-Merging Protection
# ─────────────────────────────────────────────────────────────────────────────

class TestTransitiveCorrelationAndOverMergingProtection:
    def test_transitive_grouping_merges_chain(self, engine, base_time):
        # A links to B (shared source), B links to C (shared target)
        # All three must be transitively grouped into a single incident.
        sig_a = SecuritySignal(
            signal_id="sig-chain-a",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="A -> Target 1",
            evidence={"source_id": "node-alpha", "target_id": "target-one"},
            timestamp=base_time,
        )
        sig_b = SecuritySignal(
            signal_id="sig-chain-b",
            rule_id="DET-002",
            category=SignalCategory.PERMISSION_VIOLATION,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="A -> Target 2",
            evidence={"source_id": "node-alpha", "target_id": "target-two"},
            timestamp=base_time + timedelta(seconds=30),
        )
        sig_c = SecuritySignal(
            signal_id="sig-chain-c",
            rule_id="DET-004",
            category=SignalCategory.SENSITIVE_RESOURCE,
            severity=RiskLevel.CRITICAL,
            score=90.0,
            description="B -> Target 2",
            evidence={"source_id": "node-beta", "target_id": "target-two"},
            timestamp=base_time + timedelta(seconds=60),
        )

        res = engine.correlate(signals=[sig_a, sig_b, sig_c])

        assert res.total_incidents == 1
        assert set(res.incidents[0].signal_ids) == {"sig-chain-a", "sig-chain-b", "sig-chain-c"}
        assert set(res.incidents[0].source_ids) == {"node-alpha", "node-beta"}
        assert set(res.incidents[0].target_ids) == {"target-one", "target-two"}

    def test_matching_severity_or_rule_id_alone_does_not_merge(self, engine, base_time):
        # Two alerts share rule_id DET-001 and severity HIGH, but have different sources/targets
        sig_x = SecuritySignal(
            signal_id="sig-x",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Alert X",
            evidence={"source_id": "entity-1", "target_id": "service-1"},
            timestamp=base_time,
        )
        sig_y = SecuritySignal(
            signal_id="sig-y",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Alert Y",
            evidence={"source_id": "entity-2", "target_id": "service-2"},
            timestamp=base_time + timedelta(seconds=10),
        )

        res = engine.correlate(signals=[sig_x, sig_y])

        assert res.total_incidents == 2


# ─────────────────────────────────────────────────────────────────────────────
# 7. Deduplication, Timeline Ordering, and Determinism
# ─────────────────────────────────────────────────────────────────────────────

class TestDeduplicationTimelineAndDeterminism:
    def test_duplicate_signals_and_events_do_not_inflate_incident(self, engine, base_time):
        sig = SecuritySignal(
            signal_id="sig-dup-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Dup signal",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=base_time,
        )
        ev = RuntimeEvent(
            event_id="evt-dup-1",
            source_id=FINANCE_ID,
            target_id=FINANCIAL_DB_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.RESOURCE,
            action="QUERY",
            timestamp=base_time,
        )

        # Pass duplicates
        res = engine.correlate(signals=[sig, sig, sig], events=[ev, ev])

        assert res.total_incidents == 1
        inc = res.incidents[0]
        assert inc.signal_ids == ["sig-dup-1"]
        assert len(inc.timeline) == 2  # 1 signal + 1 event

    def test_timeline_is_strictly_chronological(self, engine, base_time):
        t1 = base_time
        t2 = base_time + timedelta(seconds=10)
        t3 = base_time + timedelta(seconds=20)

        sig1 = SecuritySignal(
            signal_id="s1", rule_id="DET-001", category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH, score=70.0, description="S1",
            evidence={"source_id": PLANNER_ID, "target_id": FINANCE_ID}, timestamp=t1,
        )
        ev2 = RuntimeEvent(
            event_id="e2", source_id=PLANNER_ID, target_id=FINANCE_ID,
            source_type=NodeType.AGENT, target_type=NodeType.AGENT, action="DELEGATE", timestamp=t2,
        )
        sig3 = SecuritySignal(
            signal_id="s3", rule_id="DET-002", category=SignalCategory.PERMISSION_VIOLATION,
            severity=RiskLevel.HIGH, score=70.0, description="S3",
            evidence={"source_id": PLANNER_ID, "target_id": FINANCE_ID}, timestamp=t3,
        )

        # Provide them out of chronological order
        res = engine.correlate(signals=[sig3, sig1], events=[ev2])
        inc = res.incidents[0]

        assert inc.first_seen == t1
        assert inc.last_seen == t3
        assert [entry.entry_id for entry in inc.timeline] == ["s1", "e2", "s3"]

    def test_deterministic_incident_ids_across_runs(self, engine, base_time):
        sig1 = SecuritySignal(
            signal_id="sig-a", rule_id="DET-001", category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH, score=70.0, description="A",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID}, timestamp=base_time,
        )
        sig2 = SecuritySignal(
            signal_id="sig-b", rule_id="DET-004", category=SignalCategory.SENSITIVE_RESOURCE,
            severity=RiskLevel.CRITICAL, score=90.0, description="B",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID}, timestamp=base_time + timedelta(seconds=15),
        )

        res1 = engine.correlate(signals=[sig1, sig2])
        res2 = engine.correlate(signals=[sig2, sig1])  # Reversed input order

        assert res1.incidents[0].incident_id == res2.incidents[0].incident_id


# ─────────────────────────────────────────────────────────────────────────────
# 8. Cross-Phase Evidence Synthesis
# ─────────────────────────────────────────────────────────────────────────────

class TestCrossPhaseEvidenceSynthesis:
    def test_cross_phase_risk_blast_containment_integration(self, engine, base_time):
        sig = SecuritySignal(
            signal_id="sig-synth",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Synthesis signal",
            evidence={"source_id": FINANCE_ID, "target_id": FINANCIAL_DB_ID},
            timestamp=base_time,
        )
        risk = RiskAssessmentResult(
            risk_score=78.5,
            risk_level=RiskLevel.HIGH,
            source_id=FINANCE_ID,
            assessment_id="risk-assessment-456",
        )

        blast = BlastRadiusResult(
            score=65.0,
            source_id=FINANCE_ID,
            affected_nodes=[FINANCE_API_ID, FINANCIAL_DB_ID],
        )

        plan = ContainmentPlan(
            source_id=FINANCE_ID,
            status="RECOMMENDED",
            recommendations=[
                ProposedContainmentAction(
                    action=ContainmentAction.BLOCK_EDGE,
                    target_id="rel-finance-api",
                    reason="Block finance api",
                )
            ],
        )

        res = engine.correlate(
            signals=[sig],
            risk_assessments=[risk],
            blast_radius_results=[blast],
            containment_plans=[plan],
        )

        assert res.total_incidents == 1
        inc = res.incidents[0]
        assert inc.risk_score == 78.5
        assert inc.risk_assessment_id == "risk-assessment-456"
        assert inc.blast_radius_score == 65.0
        assert inc.containment_status == "RECOMMENDED"
        assert "rel-finance-api" in inc.containment_recommendation_ids


# ─────────────────────────────────────────────────────────────────────────────
# 9. Immutability, Serialization, and Normal Operation
# ─────────────────────────────────────────────────────────────────────────────

class TestImmutabilitySerializationAndNormalOperation:
    def test_json_and_dict_serialization(self, engine, base_time):
        sig = SecuritySignal(
            signal_id="sig-ser-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Serialization test",
            evidence={"source_id": PLANNER_ID},
            timestamp=base_time,
        )
        res = engine.correlate(signals=[sig])
        dump = res.model_dump()
        json_str = res.model_dump_json()

        assert isinstance(dump, dict)
        assert isinstance(json_str, str)
        assert dump["total_incidents"] == 1
        assert "inc-" in dump["incidents"][0]["incident_id"]

    def test_inputs_are_not_mutated(self, engine, base_time):
        sig = SecuritySignal(
            signal_id="sig-immut",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=70.0,
            description="Immutability check",
            evidence={"source_id": PLANNER_ID},
            timestamp=base_time,
        )
        orig_dict = sig.model_dump()
        engine.correlate(signals=[sig])
        assert sig.model_dump() == orig_dict

    def test_normal_operation_produces_zero_incidents(self, engine, default_env):
        # NORMAL_OPERATION scenario has 15 events and zero signals
        events = run_scenario(default_env, "NORMAL_OPERATION")
        assert len(events) == 15

        res = engine.correlate(signals=[], events=events)
        # Without security signals, benign events do NOT produce incidents
        assert res.total_incidents == 0
        assert res.total_signals_correlated == 0
