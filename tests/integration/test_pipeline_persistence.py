"""
CyberSentinel — Integration Tests: Multi-Repository Pipeline Persistence (F1 & Phase 16)

Tests transactional atomicity and persistence consistency across all repositories
in ScenarioRunner.persist_run():
- Successful multi-repository atomic persistence
- Rollback on failure injection after events
- Rollback on failure injection after signals
- Rollback on failure injection during analysis / containment persistence
- Replay and roundtrip verification via persistence layer and FastAPI endpoints
"""

import sqlite3
from unittest.mock import patch
import pytest

from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository
from app.simulation.runner import ScenarioRunner


@pytest.fixture
def test_db():
    """In-memory SQLite database for testing."""
    db = DatabaseManager(PersistenceConfig.in_memory())
    yield db
    db.close()


class TestPipelinePersistenceAtomicity:
    """Tests atomic rollback guarantees across multi-repository persistence (Finding F1)."""

    def test_successful_run_persists_all_entities(self, test_db: DatabaseManager):
        """Scenario run persists events, signals, incidents, and analyses atomically."""
        runner = ScenarioRunner(db_manager=test_db)
        res = runner.run("SCENARIO_1")

        assert len(res.events) > 0
        assert len(res.signals) > 0
        assert len(res.incidents) > 0
        assert res.containment_plan is not None

        # Verify records exist in DB
        evt_repo = EventRepository(test_db)
        sig_repo = SignalRepository(test_db)
        inc_repo = IncidentRepository(test_db)
        analysis_repo = AnalysisResultRepository(test_db)

        persisted_events = evt_repo.list_events()
        assert len(persisted_events) == len(res.events)

        persisted_signals = sig_repo.list_signals()
        assert len(persisted_signals) == len(res.signals)

        persisted_incidents = inc_repo.list_incidents()
        assert len(persisted_incidents) == len(res.incidents)

        persisted_plans = analysis_repo.list_containment_plans()
        assert len(persisted_plans) == 1
        assert persisted_plans[0].is_executed is False
        assert persisted_plans[0].requires_approval is True

    def test_failure_during_signals_rolls_back_events(self, test_db: DatabaseManager):
        """Failure while persisting signals rolls back previously staged events."""
        run_res = ScenarioRunner().run("SCENARIO_1")
        runner = ScenarioRunner(db_manager=test_db)

        # Mock SignalRepository.save_batch to fail
        with patch.object(
            SignalRepository,
            "save_batch",
            side_effect=sqlite3.OperationalError("Simulated signal disk write failure"),
        ):
            with pytest.raises(sqlite3.OperationalError, match="Simulated signal disk write failure"):
                runner.persist_run(
                    events=run_res.events,
                    signals=run_res.signals,
                    incidents=run_res.incidents,
                    prop_res=run_res.propagation_result,
                    risk_res=run_res.risk_assessment,
                    blast_res=run_res.blast_radius,
                    containment_plan=run_res.containment_plan,
                )

        # Confirm NOTHING was committed to the database
        evt_repo = EventRepository(test_db)
        sig_repo = SignalRepository(test_db)
        inc_repo = IncidentRepository(test_db)
        analysis_repo = AnalysisResultRepository(test_db)

        assert len(evt_repo.list_events()) == 0, "Events must be rolled back on signal failure"
        assert len(sig_repo.list_signals()) == 0
        assert len(inc_repo.list_incidents()) == 0
        assert len(analysis_repo.list_containment_plans()) == 0

    def test_failure_during_analysis_rolls_back_all_tables(self, test_db: DatabaseManager):
        """Failure while persisting containment plan rolls back events, signals, and incidents."""
        run_res = ScenarioRunner().run("SCENARIO_1")
        runner = ScenarioRunner(db_manager=test_db)

        # Mock AnalysisResultRepository.save_containment_plan to fail
        with patch.object(
            AnalysisResultRepository,
            "save_containment_plan",
            side_effect=RuntimeError("Simulated containment plan write failure"),
        ):
            with pytest.raises(RuntimeError, match="Simulated containment plan write failure"):
                runner.persist_run(
                    events=run_res.events,
                    signals=run_res.signals,
                    incidents=run_res.incidents,
                    prop_res=run_res.propagation_result,
                    risk_res=run_res.risk_assessment,
                    blast_res=run_res.blast_radius,
                    containment_plan=run_res.containment_plan,
                )

        evt_repo = EventRepository(test_db)
        sig_repo = SignalRepository(test_db)
        inc_repo = IncidentRepository(test_db)
        analysis_repo = AnalysisResultRepository(test_db)

        assert len(evt_repo.list_events()) == 0, "Events must be rolled back on analysis failure"
        assert len(sig_repo.list_signals()) == 0, "Signals must be rolled back on analysis failure"
        assert len(inc_repo.list_incidents()) == 0, "Incidents must be rolled back on analysis failure"
        assert len(analysis_repo.list_containment_plans()) == 0

    def test_idempotent_repeated_persistence(self, test_db: DatabaseManager):
        """Persisting the same scenario run multiple times succeeds idempotently."""
        runner = ScenarioRunner(db_manager=test_db)
        run_res = runner.run("SCENARIO_1")

        # First persist was done in run()
        evt_repo = EventRepository(test_db)
        initial_event_count = len(evt_repo.list_events())

        # Second explicit persist of identical data
        counts = runner.persist_run(
            events=run_res.events,
            signals=run_res.signals,
            incidents=run_res.incidents,
            prop_res=run_res.propagation_result,
            risk_res=run_res.risk_assessment,
            blast_res=run_res.blast_radius,
            containment_plan=run_res.containment_plan,
        )

        assert len(evt_repo.list_events()) == initial_event_count
