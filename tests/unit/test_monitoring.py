"""
CyberSentinel — Phase 3 Runtime Monitoring & Event Ingestion Tests

Tests cover:
- EventStore: add, get, query, clear, duplicates, ordering
- EventIngestion: validation, rejection, consumers, batch
- RuntimeMonitor: initialization, observation, scenario execution, reset
- Integration with NORMAL_OPERATION
- No security classification occurs
- Deterministic ingestion behavior
"""

import pytest
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from app.common.enums import NodeType, EventStatus
from app.common.errors import EntityNotFoundError
from app.models.event import RuntimeEvent
from app.monitoring.event_store import EventStore
from app.monitoring.ingestion import EventIngestion, ValidationResult
from app.monitoring.monitor import RuntimeMonitor
from app.simulation.environment import SimulationEnvironment
from app.simulation.setup import (
    build_default_environment,
    PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID,
    SEARCH_TOOL_ID, KNOWLEDGE_API_ID, KNOWLEDGE_DB_ID,
)


# ── Helpers ──────────────────────────────────────

def _make_event(
    source_id="agent-planner",
    target_id="agent-research",
    source_type=NodeType.AGENT,
    target_type=NodeType.AGENT,
    action="MESSAGE",
    event_id=None,
    timestamp=None,
    status=EventStatus.PENDING,
    **kwargs,
) -> RuntimeEvent:
    """Create a valid test event with sensible defaults."""
    return RuntimeEvent(
        event_id=event_id if event_id is not None else str(uuid4()),
        timestamp=timestamp if timestamp is not None else datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        source_id=source_id,
        target_id=target_id,
        source_type=source_type,
        target_type=target_type,
        action=action,
        status=status,
        **kwargs,
    )


# ═══════════════════════════════════════════════════
# EVENT STORE TESTS
# ═══════════════════════════════════════════════════

class TestEventStore:
    """Tests for the in-memory EventStore."""

    def test_store_initializes_empty(self):
        store = EventStore()
        assert store.count == 0
        assert store.is_empty is True
        assert store.get_all() == []

    def test_add_event(self):
        store = EventStore()
        event = _make_event()
        result = store.add(event)
        assert result.event_id == event.event_id
        assert store.count == 1
        assert store.is_empty is False

    def test_get_event_by_id(self):
        store = EventStore()
        event = _make_event(event_id="evt-123")
        store.add(event)
        retrieved = store.get("evt-123")
        assert retrieved is not None
        assert retrieved.event_id == "evt-123"

    def test_get_nonexistent_returns_none(self):
        store = EventStore()
        assert store.get("nonexistent") is None

    def test_get_all_preserves_order(self):
        store = EventStore()
        e1 = _make_event(event_id="e1", action="READ")
        e2 = _make_event(event_id="e2", action="WRITE")
        e3 = _make_event(event_id="e3", action="INVOKE")
        store.add(e1)
        store.add(e2)
        store.add(e3)
        all_events = store.get_all()
        assert [e.event_id for e in all_events] == ["e1", "e2", "e3"]

    def test_duplicate_event_rejected(self):
        store = EventStore()
        event = _make_event(event_id="dup-1")
        store.add(event)
        with pytest.raises(ValueError, match="Duplicate event_id"):
            store.add(event)

    def test_clear_removes_all(self):
        store = EventStore()
        store.add(_make_event(event_id="e1"))
        store.add(_make_event(event_id="e2"))
        assert store.count == 2
        store.clear()
        assert store.count == 0
        assert store.is_empty is True
        assert store.get("e1") is None

    # ── Query Tests ──────────────────────────────

    def test_query_by_source(self):
        store = EventStore()
        store.add(_make_event(event_id="e1", source_id="agent-a", target_id="agent-b"))
        store.add(_make_event(event_id="e2", source_id="agent-b", target_id="agent-c"))
        store.add(_make_event(event_id="e3", source_id="agent-a", target_id="agent-c"))
        results = store.query_by_source("agent-a")
        assert len(results) == 2
        assert all(e.source_id == "agent-a" for e in results)

    def test_query_by_source_empty(self):
        store = EventStore()
        store.add(_make_event(event_id="e1", source_id="agent-a"))
        assert store.query_by_source("nonexistent") == []

    def test_query_by_target(self):
        store = EventStore()
        store.add(_make_event(event_id="e1", source_id="a", target_id="target-x"))
        store.add(_make_event(event_id="e2", source_id="b", target_id="target-y"))
        store.add(_make_event(event_id="e3", source_id="c", target_id="target-x"))
        results = store.query_by_target("target-x")
        assert len(results) == 2

    def test_query_by_target_empty(self):
        store = EventStore()
        assert store.query_by_target("nonexistent") == []

    def test_query_by_action(self):
        store = EventStore()
        store.add(_make_event(event_id="e1", action="READ"))
        store.add(_make_event(event_id="e2", action="WRITE"))
        store.add(_make_event(event_id="e3", action="READ"))
        results = store.query_by_action("READ")
        assert len(results) == 2

    def test_query_by_source_and_target(self):
        store = EventStore()
        store.add(_make_event(event_id="e1", source_id="a", target_id="b"))
        store.add(_make_event(event_id="e2", source_id="a", target_id="c"))
        store.add(_make_event(event_id="e3", source_id="b", target_id="a"))
        results = store.query_by_source_and_target("a", "b")
        assert len(results) == 1
        assert results[0].event_id == "e1"

    def test_query_by_time_range(self):
        store = EventStore()
        base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        store.add(_make_event(event_id="e1", timestamp=base))
        store.add(_make_event(event_id="e2", timestamp=base + timedelta(seconds=5)))
        store.add(_make_event(event_id="e3", timestamp=base + timedelta(seconds=10)))
        store.add(_make_event(event_id="e4", timestamp=base + timedelta(seconds=15)))

        # Range [5s, 10s]
        results = store.query_by_time_range(
            start=base + timedelta(seconds=5),
            end=base + timedelta(seconds=10),
        )
        assert len(results) == 2
        assert results[0].event_id == "e2"
        assert results[1].event_id == "e3"

    def test_query_by_time_range_open_start(self):
        store = EventStore()
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        store.add(_make_event(event_id="e1", timestamp=base))
        store.add(_make_event(event_id="e2", timestamp=base + timedelta(seconds=10)))
        results = store.query_by_time_range(end=base + timedelta(seconds=5))
        assert len(results) == 1

    def test_query_by_time_range_open_end(self):
        store = EventStore()
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        store.add(_make_event(event_id="e1", timestamp=base))
        store.add(_make_event(event_id="e2", timestamp=base + timedelta(seconds=10)))
        results = store.query_by_time_range(start=base + timedelta(seconds=5))
        assert len(results) == 1

    def test_query_latest(self):
        store = EventStore()
        for i in range(5):
            store.add(_make_event(event_id=f"e{i}"))
        latest = store.query_latest(3)
        assert len(latest) == 3
        assert [e.event_id for e in latest] == ["e2", "e3", "e4"]

    def test_query_latest_zero(self):
        store = EventStore()
        store.add(_make_event(event_id="e1"))
        assert store.query_latest(0) == []

    def test_query_latest_more_than_available(self):
        store = EventStore()
        store.add(_make_event(event_id="e1"))
        latest = store.query_latest(10)
        assert len(latest) == 1

    def test_query_preserves_insertion_order(self):
        """All query methods must return results in insertion order."""
        store = EventStore()
        ids = [f"e{i}" for i in range(10)]
        for eid in ids:
            store.add(_make_event(event_id=eid, source_id="agent-a"))
        results = store.query_by_source("agent-a")
        assert [e.event_id for e in results] == ids


# ═══════════════════════════════════════════════════
# EVENT INGESTION TESTS
# ═══════════════════════════════════════════════════

class TestEventIngestion:
    """Tests for the EventIngestion pipeline."""

    def test_ingest_valid_event(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        event = _make_event()
        result = ingestion.ingest(event)
        assert result.accepted is True
        assert store.count == 1

    def test_ingest_stores_event(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        event = _make_event(event_id="test-evt")
        ingestion.ingest(event)
        assert store.get("test-evt") is not None

    def test_reject_missing_event_id(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        event = _make_event(event_id="")
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "event_id" in result.reason
        assert store.count == 0

    def test_reject_whitespace_event_id(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        event = _make_event(event_id="   ")
        result = ingestion.ingest(event)
        assert result.accepted is False

    def test_reject_missing_source_id(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        event = _make_event(source_id="")
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "source_id" in result.reason

    def test_reject_missing_target_id(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        event = _make_event(target_id="")
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "target_id" in result.reason

    def test_reject_missing_action(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        event = _make_event(action="")
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "action" in result.reason

    def test_reject_duplicate_event(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        event = _make_event(event_id="dup-1")
        ingestion.ingest(event)
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "Duplicate" in result.reason
        assert store.count == 1

    def test_rejected_events_tracked(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        ingestion.ingest(_make_event(event_id=""))
        ingestion.ingest(_make_event(source_id=""))
        assert ingestion.rejected_count == 2
        assert len(ingestion.rejected_events) == 2

    def test_clear_rejected(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        ingestion.ingest(_make_event(event_id=""))
        assert ingestion.rejected_count == 1
        ingestion.clear_rejected()
        assert ingestion.rejected_count == 0

    # ── Entity Resolution Tests ──────────────────

    def test_reject_nonexistent_source_with_resolver(self):
        env = build_default_environment()
        store = EventStore()
        ingestion = EventIngestion(store, entity_resolver=env)
        event = _make_event(
            source_id="nonexistent-agent",
            target_id=RESEARCH_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
        )
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "not found" in result.reason

    def test_reject_nonexistent_target_with_resolver(self):
        env = build_default_environment()
        store = EventStore()
        ingestion = EventIngestion(store, entity_resolver=env)
        event = _make_event(
            source_id=PLANNER_ID,
            target_id="nonexistent-target",
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
        )
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "not found" in result.reason

    def test_reject_source_type_mismatch(self):
        env = build_default_environment()
        store = EventStore()
        ingestion = EventIngestion(store, entity_resolver=env)
        # PLANNER_ID is an AGENT, but we say TOOL
        event = _make_event(
            source_id=PLANNER_ID,
            target_id=RESEARCH_ID,
            source_type=NodeType.TOOL,
            target_type=NodeType.AGENT,
        )
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "mismatch" in result.reason

    def test_reject_target_type_mismatch(self):
        env = build_default_environment()
        store = EventStore()
        ingestion = EventIngestion(store, entity_resolver=env)
        event = _make_event(
            source_id=PLANNER_ID,
            target_id=SEARCH_TOOL_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,  # wrong — it's a TOOL
        )
        result = ingestion.ingest(event)
        assert result.accepted is False
        assert "mismatch" in result.reason

    def test_accept_valid_event_with_resolver(self):
        env = build_default_environment()
        store = EventStore()
        ingestion = EventIngestion(store, entity_resolver=env)
        event = _make_event(
            source_id=PLANNER_ID,
            target_id=RESEARCH_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
        )
        result = ingestion.ingest(event)
        assert result.accepted is True

    # ── Batch Ingestion ──────────────────────────

    def test_ingest_batch(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        events = [_make_event(event_id=f"batch-{i}") for i in range(5)]
        results = ingestion.ingest_batch(events)
        assert len(results) == 5
        assert all(r.accepted for r in results)
        assert store.count == 5

    def test_ingest_batch_partial_failure(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        events = [
            _make_event(event_id="good-1"),
            _make_event(event_id=""),  # bad
            _make_event(event_id="good-2"),
        ]
        results = ingestion.ingest_batch(events)
        assert results[0].accepted is True
        assert results[1].accepted is False
        assert results[2].accepted is True
        assert store.count == 2

    # ── Consumer Tests ───────────────────────────

    def test_consumer_notified_on_accept(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        received = []
        ingestion.register_consumer(lambda e: received.append(e))
        event = _make_event()
        ingestion.ingest(event)
        assert len(received) == 1
        assert received[0].event_id == event.event_id

    def test_consumer_not_notified_on_reject(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        received = []
        ingestion.register_consumer(lambda e: received.append(e))
        ingestion.ingest(_make_event(event_id=""))  # rejected
        assert len(received) == 0

    def test_multiple_consumers(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        received_a = []
        received_b = []
        ingestion.register_consumer(lambda e: received_a.append(e))
        ingestion.register_consumer(lambda e: received_b.append(e))
        ingestion.ingest(_make_event())
        assert len(received_a) == 1
        assert len(received_b) == 1

    def test_consumers_called_in_registration_order(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        call_order = []
        ingestion.register_consumer(lambda e: call_order.append("first"))
        ingestion.register_consumer(lambda e: call_order.append("second"))
        ingestion.register_consumer(lambda e: call_order.append("third"))
        ingestion.ingest(_make_event())
        assert call_order == ["first", "second", "third"]

    def test_unregister_consumer(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        received = []
        consumer = lambda e: received.append(e)
        ingestion.register_consumer(consumer)
        ingestion.ingest(_make_event(event_id="e1"))
        assert len(received) == 1
        ingestion.unregister_consumer(consumer)
        ingestion.ingest(_make_event(event_id="e2"))
        assert len(received) == 1  # not notified for e2

    def test_consumer_count(self):
        store = EventStore()
        ingestion = EventIngestion(store)
        assert ingestion.consumer_count == 0
        c1 = lambda e: None
        c2 = lambda e: None
        ingestion.register_consumer(c1)
        ingestion.register_consumer(c2)
        assert ingestion.consumer_count == 2

    # ── Without Resolver ─────────────────────────

    def test_no_resolver_skips_entity_validation(self):
        """Without entity_resolver, nonexistent IDs are accepted (structural validation only)."""
        store = EventStore()
        ingestion = EventIngestion(store, entity_resolver=None)
        event = _make_event(
            source_id="totally-fake",
            target_id="also-fake",
        )
        result = ingestion.ingest(event)
        assert result.accepted is True


# ═══════════════════════════════════════════════════
# RUNTIME MONITOR TESTS
# ═══════════════════════════════════════════════════

class TestRuntimeMonitor:
    """Tests for the RuntimeMonitor."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    @pytest.fixture
    def monitor(self, env):
        return RuntimeMonitor(env)

    def test_monitor_initialization(self, monitor):
        assert monitor.accepted_count == 0
        assert monitor.rejected_count == 0
        assert monitor.total_observed == 0
        assert monitor.event_store.is_empty is True

    def test_observe_valid_event(self, monitor):
        event = _make_event(
            source_id=PLANNER_ID,
            target_id=RESEARCH_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
        )
        result = monitor.observe(event)
        assert result.accepted is True
        assert monitor.accepted_count == 1
        assert monitor.event_store.count == 1

    def test_observe_invalid_event(self, monitor):
        event = _make_event(source_id="nonexistent")
        result = monitor.observe(event)
        assert result.accepted is False
        assert monitor.rejected_count == 1
        assert monitor.event_store.count == 0

    def test_observe_batch(self, monitor):
        events = [
            _make_event(
                event_id=f"batch-{i}",
                source_id=PLANNER_ID,
                target_id=RESEARCH_ID,
                source_type=NodeType.AGENT,
                target_type=NodeType.AGENT,
            )
            for i in range(3)
        ]
        results = monitor.observe_batch(events)
        assert all(r.accepted for r in results)
        assert monitor.accepted_count == 3

    def test_total_observed(self, monitor):
        monitor.observe(_make_event(
            source_id=PLANNER_ID, target_id=RESEARCH_ID,
            source_type=NodeType.AGENT, target_type=NodeType.AGENT,
        ))
        monitor.observe(_make_event(source_id="fake"))  # rejected
        assert monitor.total_observed == 2
        assert monitor.accepted_count == 1
        assert monitor.rejected_count == 1

    def test_reset(self, monitor):
        monitor.observe(_make_event(
            source_id=PLANNER_ID, target_id=RESEARCH_ID,
            source_type=NodeType.AGENT, target_type=NodeType.AGENT,
        ))
        monitor.observe(_make_event(source_id="fake"))
        monitor.reset()
        assert monitor.accepted_count == 0
        assert monitor.rejected_count == 0
        assert monitor.event_store.is_empty is True

    def test_consumer_registration_via_monitor(self, monitor):
        received = []
        monitor.register_consumer(lambda e: received.append(e))
        monitor.observe(_make_event(
            source_id=PLANNER_ID, target_id=RESEARCH_ID,
            source_type=NodeType.AGENT, target_type=NodeType.AGENT,
        ))
        assert len(received) == 1

    def test_consumer_unregistration_via_monitor(self, monitor):
        received = []
        consumer = lambda e: received.append(e)
        monitor.register_consumer(consumer)
        monitor.observe(_make_event(
            event_id="e1",
            source_id=PLANNER_ID, target_id=RESEARCH_ID,
            source_type=NodeType.AGENT, target_type=NodeType.AGENT,
        ))
        monitor.unregister_consumer(consumer)
        monitor.observe(_make_event(
            event_id="e2",
            source_id=PLANNER_ID, target_id=RESEARCH_ID,
            source_type=NodeType.AGENT, target_type=NodeType.AGENT,
        ))
        assert len(received) == 1

    def test_environment_accessible(self, monitor, env):
        assert monitor.environment is env

    def test_event_store_accessible(self, monitor):
        assert monitor.event_store is not None


# ═══════════════════════════════════════════════════
# NORMAL_OPERATION INTEGRATION TESTS
# ═══════════════════════════════════════════════════

class TestNormalOperationIntegration:
    """Test that NORMAL_OPERATION flows through monitor → ingestion → store."""

    @pytest.fixture
    def env(self):
        return build_default_environment()

    @pytest.fixture
    def monitor(self, env):
        return RuntimeMonitor(env)

    def test_run_scenario_returns_events(self, monitor):
        events = monitor.run_scenario("NORMAL_OPERATION")
        assert len(events) == 15

    def test_all_events_accepted(self, monitor):
        monitor.run_scenario("NORMAL_OPERATION")
        assert monitor.accepted_count == 15
        assert monitor.rejected_count == 0

    def test_events_stored_in_event_store(self, monitor):
        monitor.run_scenario("NORMAL_OPERATION")
        assert monitor.event_store.count == 15

    def test_events_retrievable_by_id(self, monitor):
        events = monitor.run_scenario("NORMAL_OPERATION")
        for event in events:
            retrieved = monitor.event_store.get(event.event_id)
            assert retrieved is not None
            assert retrieved.event_id == event.event_id

    def test_events_queryable_by_source(self, monitor):
        monitor.run_scenario("NORMAL_OPERATION")
        planner_events = monitor.event_store.query_by_source(PLANNER_ID)
        # Planner sends: delegate to research, delegate to analysis,
        # delegate to finance, notification = 4 events
        assert len(planner_events) == 4

    def test_events_queryable_by_target(self, monitor):
        monitor.run_scenario("NORMAL_OPERATION")
        # Planner receives: result from research, result from analysis,
        # result from finance = 3 events
        planner_target = monitor.event_store.query_by_target(PLANNER_ID)
        assert len(planner_target) == 3

    def test_event_ordering_preserved(self, monitor):
        events = monitor.run_scenario("NORMAL_OPERATION")
        stored = monitor.event_store.get_all()
        assert len(stored) == len(events)
        for i in range(len(events)):
            assert stored[i].event_id == events[i].event_id

    def test_event_timestamps_ordered(self, monitor):
        monitor.run_scenario("NORMAL_OPERATION")
        stored = monitor.event_store.get_all()
        for i in range(1, len(stored)):
            assert stored[i].timestamp > stored[i - 1].timestamp

    def test_consumers_notified_for_all_events(self, monitor):
        received = []
        monitor.register_consumer(lambda e: received.append(e))
        monitor.run_scenario("NORMAL_OPERATION")
        assert len(received) == 15

    def test_consumer_receives_events_in_order(self, monitor):
        received = []
        monitor.register_consumer(lambda e: received.append(e))
        events = monitor.run_scenario("NORMAL_OPERATION")
        for i in range(15):
            assert received[i].event_id == events[i].event_id

    def test_deterministic_across_runs(self):
        """Two independent monitor runs produce equivalent event sequences."""
        env1 = build_default_environment()
        m1 = RuntimeMonitor(env1)
        events1 = m1.run_scenario("NORMAL_OPERATION")

        env2 = build_default_environment()
        m2 = RuntimeMonitor(env2)
        events2 = m2.run_scenario("NORMAL_OPERATION")

        assert len(events1) == len(events2)
        for e1, e2 in zip(events1, events2):
            assert e1.action == e2.action
            assert e1.source_id == e2.source_id
            assert e1.target_id == e2.target_id
            assert e1.timestamp == e2.timestamp
            assert e1.source_type == e2.source_type
            assert e1.target_type == e2.target_type

    def test_unknown_scenario_raises(self, monitor):
        with pytest.raises(ValueError, match="Unknown scenario"):
            monitor.run_scenario("NONEXISTENT")

    def test_query_by_time_range_integration(self, monitor):
        monitor.run_scenario("NORMAL_OPERATION")
        base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        # Get first 5 events (timestamps 0s through 4s)
        results = monitor.event_store.query_by_time_range(
            start=base,
            end=base + timedelta(seconds=4),
        )
        assert len(results) == 5


# ═══════════════════════════════════════════════════
# NO SECURITY CLASSIFICATION TESTS
# ═══════════════════════════════════════════════════

class TestNoSecurityClassification:
    """Verify that the monitoring layer does NOT classify events."""

    @pytest.fixture
    def monitor(self):
        env = build_default_environment()
        return RuntimeMonitor(env)

    def test_events_remain_pending(self, monitor):
        """Monitor must NOT change event status from PENDING."""
        events = monitor.run_scenario("NORMAL_OPERATION")
        for event in events:
            assert event.status == EventStatus.PENDING

    def test_stored_events_remain_pending(self, monitor):
        """Stored events must also remain PENDING."""
        monitor.run_scenario("NORMAL_OPERATION")
        for event in monitor.event_store.get_all():
            assert event.status == EventStatus.PENDING

    def test_no_risk_score_on_events(self, monitor):
        """Events should not carry risk scores (that's the Risk Engine's job)."""
        events = monitor.run_scenario("NORMAL_OPERATION")
        for event in events:
            # RuntimeEvent has no risk_score field — confirm it's clean data
            assert not hasattr(event, "risk_score")

    def test_no_signal_generated(self, monitor):
        """Monitor should not generate SecuritySignals."""
        monitor.run_scenario("NORMAL_OPERATION")
        # No signal generation mechanism exists in the monitor
        assert not hasattr(monitor, "signals")


# ═══════════════════════════════════════════════════
# VALIDATION RESULT TESTS
# ═══════════════════════════════════════════════════

class TestValidationResult:
    def test_accept(self):
        r = ValidationResult.accept()
        assert r.accepted is True
        assert r.reason == ""

    def test_reject(self):
        r = ValidationResult.reject("bad event")
        assert r.accepted is False
        assert r.reason == "bad event"


# ═══════════════════════════════════════════════════
# EMPTY STREAM TESTS
# ═══════════════════════════════════════════════════

class TestEmptyStream:
    def test_empty_store_queries(self):
        store = EventStore()
        assert store.query_by_source("x") == []
        assert store.query_by_target("x") == []
        assert store.query_by_action("x") == []
        assert store.query_by_time_range() == []
        assert store.query_latest(5) == []

    def test_monitor_no_scenario(self):
        env = build_default_environment()
        monitor = RuntimeMonitor(env)
        assert monitor.event_store.is_empty is True
        assert monitor.accepted_count == 0
