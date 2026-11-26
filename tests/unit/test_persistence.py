"""
CyberSentinel — Persistence Layer Tests (Phase 13)

Comprehensive unit and integration tests for SQLite persistence:
- Connection and transaction lifecycle
- Idempotent migrations and schema versioning
- Events, signals, incidents, attack paths, propagation, risk, blast radius, containment
- Append-only audit trail
- Round-trip validation, enum/timestamp fidelity, error handling, restart persistence
"""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Generator
import pytest

from app.blast_radius.models import BlastRadiusResult, SensitiveTargetExposure
from app.common.enums import (
    AuditAction,
    ContainmentAction,
    EventStatus,
    IncidentStatus,
    NodeType,
    RiskLevel,
    SignalCategory,
)
from app.containment.models import ContainmentPlan, ProposedContainmentAction
from app.incidents.models import CorrelatedIncident, TimelineEntry
from app.models.attack_path import AttackPath
from app.models.audit import AuditRecord
from app.models.event import RuntimeEvent
from app.models.incident import Incident
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.errors import (
    DatabaseConnectionError,
    DeserializationError,
    RecordConflictError,
    RecordNotFoundError,
)
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.audit_repo import AuditRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository
from app.propagation.config import PropagationMode
from app.propagation.models import PropagationResult
from app.risk.models import RiskAssessmentResult, RiskFactorContribution


@pytest.fixture
def temp_db_config(tmp_path) -> PersistenceConfig:
    """Fixture providing a temporary file-based SQLite database configuration."""
    db_file = tmp_path / "test_cybersentinel.db"
    return PersistenceConfig(
        db_path=str(db_file),
        journal_mode="DELETE",  # Simple mode for temporary test files
        synchronous="NORMAL",
        foreign_keys=True,
        auto_init_schema=True,
    )


@pytest.fixture
def temp_db(temp_db_config: PersistenceConfig) -> Generator[DatabaseManager, None, None]:
    """Fixture providing an active DatabaseManager pointing to a temporary file."""
    manager = DatabaseManager(temp_db_config)
    yield manager
    manager.close()


@pytest.fixture
def memory_db() -> Generator[DatabaseManager, None, None]:
    """Fixture providing an in-memory DatabaseManager."""
    manager = DatabaseManager(PersistenceConfig.in_memory())
    yield manager
    manager.close()


# =============================================================================
# 1. Database Lifecycle, Schema Versioning, and Pragmas
# =============================================================================

class TestDatabaseLifecycleAndSchema:

    def test_database_initialization_and_reopening(self, tmp_path):
        """Verify DB initialization, closing, and reopening preserves schema."""
        db_path = str(tmp_path / "reopen_test.db")
        config = PersistenceConfig(db_path=db_path, journal_mode="DELETE")

        # Initial creation
        db1 = DatabaseManager(config)
        assert db1.get_schema_version() == 2
        db1.close()
        assert db1.is_closed

        # Reopen existing database
        db2 = DatabaseManager(config)
        assert db2.get_schema_version() == 2
        with db2.connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM schema_version")
            row = cursor.fetchone()
            assert row[0] == 2  # V1 and V2 migration rows recorded once each
        db2.close()

    def test_repeated_initialization_is_idempotent(self, temp_db: DatabaseManager):
        """Running initialize_schema multiple times must succeed without error or duplicate versions."""
        ver1 = temp_db.initialize_schema()
        ver2 = temp_db.initialize_schema()
        assert ver1 == 2
        assert ver2 == 2
        with temp_db.connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM schema_version WHERE version = 1")
            assert cursor.fetchone()[0] == 1

    def test_in_memory_database_behavior(self, memory_db: DatabaseManager):
        """In-memory database retains tables and data across repository operations."""
        assert memory_db.config.is_memory
        assert memory_db.get_schema_version() == 2

        repo = EventRepository(memory_db)
        event = RuntimeEvent(
            source_id="agent-orch",
            target_id="tool-search",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="query",
        )
        saved = repo.save(event)
        retrieved = repo.get_by_id(saved.event_id)
        assert retrieved is not None
        assert retrieved.event_id == event.event_id

    def test_foreign_key_and_integrity_constraints(self, temp_db: DatabaseManager):
        """Verify cascading deletion across incident junction tables."""
        inc_repo = IncidentRepository(temp_db)
        incident = CorrelatedIncident(
            severity=RiskLevel.HIGH,
            status=IncidentStatus.OPEN,
            source_id="agent-orch",
            signal_ids=["sig-1", "sig-2"],
            event_ids=["ev-1"],
            containment_recommendation_ids=["rel-1"],
        )
        inc_repo.save(incident)

        with temp_db.connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM incident_signals WHERE incident_id = ?", (incident.incident_id,))
            assert cursor.fetchone()[0] == 2
            cursor.execute("SELECT COUNT(*) FROM incident_events WHERE incident_id = ?", (incident.incident_id,))
            assert cursor.fetchone()[0] == 1

            # Delete parent incident
            cursor.execute("DELETE FROM incidents WHERE incident_id = ?", (incident.incident_id,))
            conn.commit()

            # Verify cascading deletes triggered
            cursor.execute("SELECT COUNT(*) FROM incident_signals WHERE incident_id = ?", (incident.incident_id,))
            assert cursor.fetchone()[0] == 0
            cursor.execute("SELECT COUNT(*) FROM incident_events WHERE incident_id = ?", (incident.incident_id,))
            assert cursor.fetchone()[0] == 0

    def test_closed_database_raises_connection_error(self, temp_db: DatabaseManager):
        """Attempting to acquire a connection on a closed DatabaseManager raises DatabaseConnectionError."""
        temp_db.close()
        with pytest.raises(DatabaseConnectionError):
            temp_db.get_connection()


# =============================================================================
# 2. Runtime Event Persistence
# =============================================================================

class TestRuntimeEventPersistence:

    def test_save_and_retrieve_runtime_event(self, temp_db: DatabaseManager):
        """Full roundtrip validation for RuntimeEvent preserving enums, timestamps, and parameters."""
        repo = EventRepository(temp_db)
        ts = datetime(2026, 11, 2, 14, 30, 0, tzinfo=timezone.utc)
        event = RuntimeEvent(
            event_id="ev-test-001",
            timestamp=ts,
            source_id="agent-finance",
            target_id="tool-query",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="execute_sql",
            permission="database.read",
            resource_id="db-financial-01",
            parameters={"query": "SELECT * FROM ledger", "limit": 10},
            status=EventStatus.ALLOWED,
            context={"workflow": "audit-run", "depth": 1},
        )

        saved = repo.save(event)
        assert saved.event_id == "ev-test-001"

        loaded = repo.get_by_id("ev-test-001")
        assert loaded is not None
        assert loaded.event_id == "ev-test-001"
        assert loaded.timestamp == ts
        assert loaded.source_type == NodeType.AGENT
        assert loaded.target_type == NodeType.TOOL
        assert loaded.status == EventStatus.ALLOWED
        assert loaded.parameters == {"query": "SELECT * FROM ledger", "limit": 10}
        assert loaded.context == {"workflow": "audit-run", "depth": 1}

    def test_event_idempotency_same_record(self, temp_db: DatabaseManager):
        """Saving the exact same RuntimeEvent twice must succeed without creating duplicate rows."""
        repo = EventRepository(temp_db)
        event = RuntimeEvent(
            event_id="ev-idempotent-1",
            source_id="agent-orch",
            target_id="tool-exec",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="run",
        )
        saved1 = repo.save(event)
        saved2 = repo.save(event)
        assert saved1.event_id == saved2.event_id
        assert repo.count() == 1

    def test_event_conflicting_duplicate_id_raises(self, temp_db: DatabaseManager):
        """Saving a different RuntimeEvent with an existing event_id raises RecordConflictError."""
        repo = EventRepository(temp_db)
        event1 = RuntimeEvent(
            event_id="ev-conflict-1",
            source_id="agent-orch",
            target_id="tool-exec",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="action-1",
        )
        repo.save(event1)

        event2 = RuntimeEvent(
            event_id="ev-conflict-1",
            source_id="agent-orch",
            target_id="tool-exec",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="DIFFERENT-ACTION",
        )
        with pytest.raises(RecordConflictError) as exc_info:
            repo.save(event2)
        assert "already exists with conflicting data" in str(exc_info.value)

    def test_event_atomic_batch_writes_and_rollback(self, temp_db: DatabaseManager):
        """If any event in a batch causes a conflict, the entire batch rolls back atomically."""
        repo = EventRepository(temp_db)
        event1 = RuntimeEvent(
            event_id="ev-batch-1",
            source_id="agent-orch",
            target_id="tool-1",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="act",
        )
        event2 = RuntimeEvent(
            event_id="ev-batch-2",
            source_id="agent-orch",
            target_id="tool-2",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="act",
        )
        repo.save_batch([event1, event2])
        assert repo.count() == 2

        # Now attempt batch with new event3 and conflicting event1
        event3 = RuntimeEvent(
            event_id="ev-batch-3",
            source_id="agent-orch",
            target_id="tool-3",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="act",
        )
        conflicting_event1 = RuntimeEvent(
            event_id="ev-batch-1",
            source_id="agent-orch",
            target_id="tool-1",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="CONFLICTING-ACT",
        )

        with pytest.raises(RecordConflictError):
            repo.save_batch([event3, conflicting_event1])

        # ev-batch-3 must NOT have been saved due to atomic rollback
        assert repo.get_by_id("ev-batch-3") is None
        assert repo.count() == 2

    def test_event_deterministic_ordering_and_filtering(self, temp_db: DatabaseManager):
        """Querying events with filters respects timestamps and returns ordered results."""
        repo = EventRepository(temp_db)
        base_time = datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc)

        events = [
            RuntimeEvent(
                event_id=f"ev-ord-{i}",
                timestamp=datetime(2026, 11, 2, 10, i, 0, tzinfo=timezone.utc),
                source_id="agent-finance" if i % 2 == 0 else "agent-research",
                target_id="tool-calc",
                source_type=NodeType.AGENT,
                target_type=NodeType.TOOL,
                action="calc",
                status=EventStatus.ALLOWED if i > 2 else EventStatus.PENDING,
            )
            for i in range(5)
        ]
        repo.save_batch(events)

        # Filter by source_id
        finance_events = repo.list_events(source_id="agent-finance")
        assert len(finance_events) == 3
        assert [e.event_id for e in finance_events] == ["ev-ord-0", "ev-ord-2", "ev-ord-4"]

        # Filter by status
        approved_events = repo.list_events(status=EventStatus.ALLOWED)
        assert len(approved_events) == 2


# =============================================================================
# 3. Security Signal Persistence
# =============================================================================

class TestSecuritySignalPersistence:

    def test_save_and_retrieve_security_signal(self, temp_db: DatabaseManager):
        """Full roundtrip validation for SecuritySignal model."""
        repo = SignalRepository(temp_db)
        ts = datetime(2026, 11, 2, 12, 0, 0, tzinfo=timezone.utc)
        signal = SecuritySignal(
            signal_id="sig-test-101",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=75.5,
            description="Attempted access across unauthorized boundary",
            evidence={
                "event_id": "ev-001",
                "source_id": "agent-research",
                "target_id": "service-finance",
            },
            timestamp=ts,
        )

        repo.save(signal)
        loaded = repo.get_by_id("sig-test-101")
        assert loaded is not None
        assert loaded.signal_id == "sig-test-101"
        assert loaded.rule_id == "DET-001"
        assert loaded.category == SignalCategory.UNAUTHORIZED_ACCESS
        assert loaded.severity == RiskLevel.HIGH
        assert loaded.score == 75.5
        assert loaded.evidence["source_id"] == "agent-research"
        assert loaded.timestamp == ts

    def test_signal_idempotency_and_conflict(self, temp_db: DatabaseManager):
        """Re-saving identical signal succeeds; conflicting signal raises RecordConflictError."""
        repo = SignalRepository(temp_db)
        signal = SecuritySignal(
            signal_id="sig-idem-1",
            rule_id="DET-002",
            category=SignalCategory.UNEXPECTED_TOOL,
            severity=RiskLevel.MEDIUM,
            score=50.0,
            description="Unexpected tool call",
        )
        repo.save(signal)
        repo.save(signal)  # Idempotent
        assert repo.count() == 1

        conflicting_sig = SecuritySignal(
            signal_id="sig-idem-1",
            rule_id="DET-002",
            category=SignalCategory.UNEXPECTED_TOOL,
            severity=RiskLevel.CRITICAL,  # Conflict
            score=99.0,
            description="Modified severity",
        )
        with pytest.raises(RecordConflictError):
            repo.save(conflicting_sig)

    def test_signal_filtering(self, temp_db: DatabaseManager):
        """Filter signals by rule_id, severity, and category."""
        repo = SignalRepository(temp_db)
        s1 = SecuritySignal(
            signal_id="s1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=80.0,
            description="sig1",
        )
        s2 = SecuritySignal(
            signal_id="s2",
            rule_id="DET-002",
            category=SignalCategory.UNEXPECTED_TOOL,
            severity=RiskLevel.LOW,
            score=20.0,
            description="sig2",
        )
        repo.save_batch([s1, s2])

        high_sigs = repo.list_signals(severity=RiskLevel.HIGH)
        assert len(high_sigs) == 1
        assert high_sigs[0].signal_id == "s1"

        det002_sigs = repo.list_signals(rule_id="DET-002")
        assert len(det002_sigs) == 1
        assert det002_sigs[0].signal_id == "s2"


# =============================================================================
# 4. Incident and CorrelatedIncident Persistence
# =============================================================================

class TestIncidentPersistence:

    def test_save_and_retrieve_correlated_incident(self, temp_db: DatabaseManager):
        """Reconstruction of CorrelatedIncident preserving timelines, signals, and cross-phase IDs."""
        repo = IncidentRepository(temp_db)
        t1 = datetime(2026, 11, 2, 11, 0, 0, tzinfo=timezone.utc)
        t2 = datetime(2026, 11, 2, 11, 5, 0, tzinfo=timezone.utc)

        incident = CorrelatedIncident(
            incident_id="inc-corr-001",
            severity=RiskLevel.CRITICAL,
            status=IncidentStatus.OPEN,
            source_id="agent-research",
            target_id="resource-credentials",
            risk_score=92.5,
            blast_radius_score=85.0,
            detection_reason="Cascading credential exfiltration attempt",
            containment_status="RECOMMENDED",
            first_seen=t1,
            last_seen=t2,
            created_at=t1,
            updated_at=t2,
            signal_ids=["sig-101", "sig-102"],
            event_ids=["ev-201"],
            source_ids=["agent-research", "agent-finance"],
            target_ids=["resource-credentials"],
            correlation_reasons=["Shared source agent across 5m window", "Reachable sensitive target"],
            timeline=[
                TimelineEntry(
                    timestamp=t1,
                    entry_type="EVENT",
                    entry_id="ev-201",
                    source_id="agent-research",
                    target_id="tool-query",
                    description="Tool query dispatched",
                ),
                TimelineEntry(
                    timestamp=t2,
                    entry_type="SIGNAL",
                    entry_id="sig-101",
                    source_id="agent-research",
                    target_id="resource-credentials",
                    description="DET-001 triggered",
                ),
            ],
            risk_assessment_id="risk-eval-999",
            containment_recommendation_ids=["rel-agent-research-tool-query"],
            limitations=["Simulated environment assessment"],
        )

        repo.save(incident)
        loaded = repo.get_by_id("inc-corr-001")
        assert loaded is not None
        assert isinstance(loaded, CorrelatedIncident)
        assert loaded.incident_id == "inc-corr-001"
        assert loaded.severity == RiskLevel.CRITICAL
        assert loaded.risk_score == 92.5
        assert loaded.blast_radius_score == 85.0
        assert len(loaded.timeline) == 2
        assert loaded.timeline[0].entry_type == "EVENT"
        assert loaded.timeline[1].entry_type == "SIGNAL"
        assert loaded.risk_assessment_id == "risk-eval-999"
        assert loaded.containment_recommendation_ids == ["rel-agent-research-tool-query"]

    def test_save_and_retrieve_base_incident(self, temp_db: DatabaseManager):
        """Standard Incident model without correlation extensions is handled seamlessly."""
        repo = IncidentRepository(temp_db)
        inc = Incident(
            incident_id="inc-base-001",
            severity=RiskLevel.MEDIUM,
            status=IncidentStatus.INVESTIGATING,
            source_id="agent-orch",
            event_ids=["ev-10"],
            risk_score=45.0,
        )
        repo.save(inc)
        loaded = repo.get_by_id("inc-base-001")
        assert loaded is not None
        assert loaded.incident_id == "inc-base-001"
        assert loaded.status == IncidentStatus.INVESTIGATING
        assert loaded.risk_score == 45.0

    def test_incident_status_update(self, temp_db: DatabaseManager):
        """Update incident status and resolution while updating updated_at timestamp."""
        repo = IncidentRepository(temp_db)
        inc = Incident(
            incident_id="inc-upd-001",
            severity=RiskLevel.HIGH,
            status=IncidentStatus.OPEN,
            source_id="agent-orch",
        )
        repo.save(inc)

        updated = repo.update_status(
            "inc-upd-001",
            status=IncidentStatus.RESOLVED,
            resolution="Containment applied to relationship edge.",
        )
        assert updated.status == IncidentStatus.RESOLVED
        assert updated.resolution == "Containment applied to relationship edge."

        # Fetch afresh from database
        fetched = repo.get_by_id("inc-upd-001")
        assert fetched is not None
        assert fetched.status == IncidentStatus.RESOLVED
        assert fetched.resolution == "Containment applied to relationship edge."

    def test_update_non_existent_incident_raises(self, temp_db: DatabaseManager):
        """Attempting to update an incident that does not exist raises RecordNotFoundError."""
        repo = IncidentRepository(temp_db)
        audit_repo = AuditRepository(temp_db)
        with pytest.raises(RecordNotFoundError):
            repo.update_status("inc-missing", status=IncidentStatus.DISMISSED)
        assert audit_repo.count() == 0

    def test_update_status_appends_atomic_audit_and_preserves_correlated_fields(
        self, temp_db: DatabaseManager
    ):
        """Updating Incident or CorrelatedIncident writes one INCIDENT_UPDATED audit record and preserves fields."""
        t1 = datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc)
        repo = IncidentRepository(temp_db)
        audit_repo = AuditRepository(temp_db)

        corr = CorrelatedIncident(
            incident_id="inc-corr-audit-1",
            severity=RiskLevel.CRITICAL,
            status=IncidentStatus.OPEN,
            source_id="agent-research",
            first_seen=t1,
            last_seen=t1,
            signal_ids=["sig-1"],
            event_ids=["ev-1"],
            source_ids=["agent-research"],
            correlation_reasons=["Shared source"],
            timeline=[
                TimelineEntry(
                    timestamp=t1,
                    entry_type="EVENT",
                    entry_id="ev-1",
                    source_id="agent-research",
                    target_id="tool-admin",
                    description="Sensitive probe",
                )
            ],
        )
        repo.save(corr)

        updated = repo.update_status(
            "inc-corr-audit-1",
            status=IncidentStatus.INVESTIGATING,
            resolution="Triaging research agent alert.",
            actor_origin="api-unauthenticated",
        )
        assert isinstance(updated, CorrelatedIncident)
        assert updated.status == IncidentStatus.INVESTIGATING
        assert updated.signal_ids == ["sig-1"]
        assert updated.event_ids == ["ev-1"]
        assert updated.source_ids == ["agent-research"]
        assert len(updated.timeline) == 1

        records = audit_repo.list_records(entity_id="inc-corr-audit-1")
        assert len(records) == 1
        rec = records[0]
        assert rec.action == AuditAction.INCIDENT_UPDATED
        assert rec.entity_type == "incident"
        assert rec.entity_id == "inc-corr-audit-1"
        assert rec.actor_id == "api-unauthenticated"
        assert rec.before is not None and rec.after is not None
        assert set(rec.before.keys()) == {"status", "resolution", "updated_at"}
        assert set(rec.after.keys()) == {"status", "resolution", "updated_at"}
        assert rec.before["status"] == "OPEN"
        assert rec.after["status"] == "INVESTIGATING"
        assert rec.after["resolution"] == "Triaging research agent alert."
        # Ensure full incident/timeline payloads are not copied into audit
        assert "timeline" not in rec.before and "timeline" not in rec.after

    def test_update_status_noop_and_sequential_transitions(self, temp_db: DatabaseManager):
        """No-op update creates no audit or timestamp change; resolution-only and sequential changes are audited."""
        repo = IncidentRepository(temp_db)
        audit_repo = AuditRepository(temp_db)
        inc = Incident(
            incident_id="inc-seq-1",
            severity=RiskLevel.HIGH,
            status=IncidentStatus.OPEN,
            source_id="agent-1",
        )
        saved = repo.save(inc)

        # No-op: same status and resolution=None
        noop1 = repo.update_status("inc-seq-1", status=IncidentStatus.OPEN)
        assert noop1.updated_at == saved.updated_at
        assert len(audit_repo.list_records(entity_id="inc-seq-1")) == 0

        # Real transition 1: OPEN -> INVESTIGATING
        step1 = repo.update_status(
            "inc-seq-1",
            status=IncidentStatus.INVESTIGATING,
            resolution="Initial triage",
        )
        assert len(audit_repo.list_records(entity_id="inc-seq-1")) == 1

        # No-op: same status and same resolution string
        noop2 = repo.update_status(
            "inc-seq-1",
            status=IncidentStatus.INVESTIGATING,
            resolution="Initial triage",
        )
        assert noop2.updated_at == step1.updated_at
        assert len(audit_repo.list_records(entity_id="inc-seq-1")) == 1

        # Resolution-only change with same status IS audited
        step2 = repo.update_status(
            "inc-seq-1",
            status=IncidentStatus.INVESTIGATING,
            resolution="Updated triage notes",
        )
        assert step2.resolution == "Updated triage notes"
        assert len(audit_repo.list_records(entity_id="inc-seq-1")) == 2

        # Real transition 2: INVESTIGATING -> RESOLVED
        repo.update_status("inc-seq-1", status=IncidentStatus.RESOLVED)
        records = audit_repo.list_records(entity_id="inc-seq-1")
        assert len(records) == 3
        assert [r.after["status"] for r in records if r.after] == [
            "INVESTIGATING",
            "INVESTIGATING",
            "RESOLVED",
        ]

    def test_update_status_audit_failure_rolls_back_incident_update(
        self, temp_db: DatabaseManager
    ):
        """If AuditRepository.save raises on the shared cursor, the incident update rolls back completely."""
        from unittest.mock import patch

        repo = IncidentRepository(temp_db)
        audit_repo = AuditRepository(temp_db)
        inc = Incident(
            incident_id="inc-rollback-1",
            severity=RiskLevel.HIGH,
            status=IncidentStatus.OPEN,
            source_id="agent-1",
            resolution="Initial",
        )
        saved = repo.save(inc)

        with patch.object(
            AuditRepository,
            "save",
            side_effect=RuntimeError("Simulated audit write failure"),
        ):
            with pytest.raises(RuntimeError, match="Simulated audit write failure"):
                repo.update_status(
                    "inc-rollback-1",
                    status=IncidentStatus.RESOLVED,
                    resolution="Should be rolled back",
                )

        # Verify real SQLite readback shows zero mutation
        fetched = repo.get_by_id("inc-rollback-1")
        assert fetched is not None
        assert fetched.status == IncidentStatus.OPEN
        assert fetched.resolution == "Initial"
        assert fetched.updated_at == saved.updated_at
        assert audit_repo.count() == 0

    def test_audit_repository_shared_cursor_participates_in_rollback(
        self, temp_db: DatabaseManager
    ):
        """AuditRepository.save(record, cursor=cur) does not commit independently."""
        audit_repo = AuditRepository(temp_db)
        rec = AuditRecord(
            audit_id="audit-shared-cur-1",
            actor_id="system",
            action=AuditAction.INCIDENT_UPDATED,
            entity_type="incident",
            entity_id="inc-1",
        )
        with pytest.raises(RuntimeError, match="abort"):
            with temp_db.transaction() as cur:
                audit_repo.save(rec, cursor=cur)
                raise RuntimeError("abort")

        assert audit_repo.get_by_id("audit-shared-cur-1") is None
        assert audit_repo.count() == 0

    def test_junction_queries_by_signal_and_event(self, temp_db: DatabaseManager):
        """Querying incidents by linked signal_id and event_id using junction tables."""
        repo = IncidentRepository(temp_db)
        inc = CorrelatedIncident(
            incident_id="inc-junc-1",
            severity=RiskLevel.HIGH,
            source_id="agent-1",
            signal_ids=["sig-linked-A"],
            event_ids=["ev-linked-B"],
        )
        repo.save(inc)

        by_sig = repo.list_by_signal_id("sig-linked-A")
        assert len(by_sig) == 1
        assert by_sig[0].incident_id == "inc-junc-1"

        by_ev = repo.list_by_event_id("ev-linked-B")
        assert len(by_ev) == 1
        assert by_ev[0].incident_id == "inc-junc-1"


# =============================================================================
# 5. Cross-Phase Analysis Results Persistence
# =============================================================================

class TestCrossPhaseAnalysisPersistence:

    def test_save_and_retrieve_attack_paths(self, temp_db: DatabaseManager):
        """Roundtrip storage of AttackPath models."""
        repo = AnalysisResultRepository(temp_db)
        path = AttackPath(
            path_id="path-001",
            source_id="agent-research",
            target_id="resource-credentials",
            nodes=["agent-research", "tool-query", "service-db", "resource-credentials"],
            edges=["rel-1", "rel-2", "rel-3"],
            depth=3,
            sensitive_targets=["resource-credentials"],
            risk=88.0,
        )
        repo.save_attack_path(path)
        loaded = repo.get_attack_path("path-001")
        assert loaded is not None
        assert loaded.path_id == "path-001"
        assert loaded.nodes == ["agent-research", "tool-query", "service-db", "resource-credentials"]
        assert loaded.risk == 88.0

    def test_save_and_retrieve_propagation_result(self, temp_db: DatabaseManager):
        """PropagationResult generates stable ID and reconstructs accurately."""
        repo = AnalysisResultRepository(temp_db)
        prop = PropagationResult(
            source_id="agent-orch",
            target_id="resource-credentials",
            mode=PropagationMode.POTENTIAL,
            paths=[
                AttackPath(
                    path_id="p1",
                    source_id="agent-orch",
                    target_id="resource-credentials",
                    nodes=["agent-orch", "resource-credentials"],
                    edges=["rel-1"],
                    depth=1,
                    risk=70.0,
                )
            ],
            reachable_nodes=["agent-orch", "tool-1", "resource-credentials"],
            sensitive_targets=["resource-credentials"],
            max_depth=2,
            affected_nodes=["agent-orch", "tool-1", "resource-credentials"],
            affected_edges=["rel-1"],
            is_truncated=False,
            signal_id="sig-trigger-1",
            event_id="ev-trigger-1",
        )
        result_id = repo.save_propagation(prop)
        assert result_id.startswith("prop-")

        loaded = repo.get_propagation(result_id)
        assert loaded is not None
        assert loaded.source_id == "agent-orch"
        assert loaded.mode == PropagationMode.POTENTIAL
        assert len(loaded.paths) == 1
        assert loaded.sensitive_targets == ["resource-credentials"]

    def test_save_and_retrieve_risk_assessment_result(self, temp_db: DatabaseManager):
        """Roundtrip storage of RiskAssessmentResult with factor breakdown."""
        repo = AnalysisResultRepository(temp_db)
        risk = RiskAssessmentResult(
            assessment_id="risk-res-001",
            source_id="agent-finance",
            risk_score=84.2,
            risk_level=RiskLevel.CRITICAL,
            factors=[
                RiskFactorContribution(
                    factor_name="signal_severity",
                    raw_score=90.0,
                    weight=0.4,
                    weighted_score=36.0,
                    description="High severity DET-001 signal",
                )
            ],
            explanation="Critical risk due to sensitive database exposure",
            limitations=["Static simulation scope"],
        )
        res_id = repo.save_risk_assessment(risk)
        assert res_id == "risk-res-001"

        loaded = repo.get_risk_assessment("risk-res-001")
        assert loaded is not None
        assert isinstance(loaded, RiskAssessmentResult)
        assert loaded.risk_score == 84.2
        assert loaded.risk_level == RiskLevel.CRITICAL
        assert len(loaded.factors) == 1
        assert loaded.factors[0].factor_name == "signal_severity"

    def test_save_and_retrieve_blast_radius_result(self, temp_db: DatabaseManager):
        """Roundtrip storage of BlastRadiusResult with sensitive target exposures."""
        repo = AnalysisResultRepository(temp_db)
        blast = BlastRadiusResult(
            analysis_id="blast-res-001",
            source_id="agent-research",
            mode=PropagationMode.POTENTIAL,
            score=62.5,
            affected_count=7,
            affected_by_type={"TOOL": 3, "SERVICE": 2, "RESOURCE": 2},
            sensitive_targets=["resource-credentials", "resource-fin"],
            sensitive_target_count=2,
            sensitive_target_details=[
                SensitiveTargetExposure(
                    node_id="resource-credentials",
                    name="Honeypot Credentials",
                    node_type="RESOURCE",
                    sensitivity=100,
                    min_depth=2,
                )
            ],
            depth_distribution={1: 3, 2: 4},
        )
        res_id = repo.save_blast_radius(blast)
        assert res_id == "blast-res-001"

        loaded = repo.get_blast_radius("blast-res-001")
        assert loaded is not None
        assert isinstance(loaded, BlastRadiusResult)
        assert loaded.score == 62.5
        assert loaded.affected_count == 7
        assert len(loaded.sensitive_target_details) == 1
        assert loaded.sensitive_target_details[0].node_id == "resource-credentials"

    def test_containment_plan_recommendation_only_guarantee(self, temp_db: DatabaseManager):
        """STRICT SAFETY TEST: Containment plans are recommendation-only.

        1. Cannot be saved with is_executed = True.
        2. Always loaded with is_executed = False and requires_approval = True.
        """
        repo = AnalysisResultRepository(temp_db)
        plan = ContainmentPlan(
            plan_id="plan-test-001",
            source_id="agent-research",
            status="RECOMMENDED",
            primary_action=ContainmentAction.BLOCK_EDGE,
            total_recommendations=1,
            projected_risk_reduction=65.0,
            recommendations=[
                ProposedContainmentAction(
                    action=ContainmentAction.BLOCK_EDGE,
                    target_id="rel-research-query",
                    reason="Block unauthorized delegation edge",
                    target_type="RELATIONSHIP",
                    priority=1,
                )
            ],
            requires_approval=True,
            is_executed=False,
        )
        repo.save_containment_plan(plan)

        loaded = repo.get_containment_plan("plan-test-001")
        assert loaded is not None
        assert loaded.is_executed is False
        assert loaded.requires_approval is True
        assert len(loaded.recommendations) == 1
        assert loaded.recommendations[0].action == ContainmentAction.BLOCK_EDGE

        # Attempting to persist an executed plan (constructed via model_construct bypass) must fail
        executed_plan = ContainmentPlan.model_construct(
            plan_id="plan-executed-invalid",
            source_id="agent-research",
            is_executed=True,  # VIOLATION
            requires_approval=True,
        )
        with pytest.raises(ValueError) as exc:
            repo.save_containment_plan(executed_plan)
        assert "recommendation-only" in str(exc.value).lower()

        # Attempting to persist a plan that does not require approval must fail
        unapproved_plan = ContainmentPlan.model_construct(
            plan_id="plan-unapproved-invalid",
            source_id="agent-research",
            requires_approval=False,  # VIOLATION
            is_executed=False,
        )
        with pytest.raises(ValueError) as exc2:
            repo.save_containment_plan(unapproved_plan)
        assert "approval" in str(exc2.value).lower() or "recommendation-only" in str(exc2.value).lower()

    def test_containment_plan_corrupted_storage_raises_instead_of_sanitizing(self, temp_db: DatabaseManager):
        """Corrupted raw_payload or indexed column mismatch must raise DeserializationError on readback."""
        from app.persistence.errors import DeserializationError

        repo = AnalysisResultRepository(temp_db)
        plan = ContainmentPlan(
            plan_id="plan-corrupt-read-1",
            source_id="agent-research",
            requires_approval=True,
            is_executed=False,
        )
        repo.save_containment_plan(plan)

        # Case 1: Corrupted raw_payload (is_executed: true) — bypass V2 CHECK via PRAGMA for readback test
        import json

        with temp_db.transaction() as cur:
            cur.execute("PRAGMA ignore_check_constraints = ON;")
            cur.execute(
                "SELECT raw_payload FROM containment_plans WHERE plan_id = ?",
                ("plan-corrupt-read-1",),
            )
            payload = json.loads(cur.fetchone()["raw_payload"])
            payload["is_executed"] = True
            cur.execute(
                "UPDATE containment_plans SET raw_payload = ? WHERE plan_id = ?",
                (json.dumps(payload), "plan-corrupt-read-1"),
            )
            cur.execute("PRAGMA ignore_check_constraints = OFF;")

        with pytest.raises(DeserializationError):
            repo.get_containment_plan("plan-corrupt-read-1")
        with pytest.raises(DeserializationError):
            repo.list_containment_plans()

        # Restore raw_payload, corrupt indexed column mismatch (is_executed = 1)
        plan2 = ContainmentPlan(
            plan_id="plan-corrupt-col-1",
            source_id="agent-finance",
            requires_approval=True,
            is_executed=False,
        )
        repo.save_containment_plan(plan2)
        with temp_db.transaction() as cur:
            cur.execute("PRAGMA ignore_check_constraints = ON;")
            cur.execute(
                "UPDATE containment_plans SET is_executed = 1 WHERE plan_id = ?",
                ("plan-corrupt-col-1",),
            )
            cur.execute("PRAGMA ignore_check_constraints = OFF;")

        with pytest.raises(DeserializationError):
            repo.get_containment_plan("plan-corrupt-col-1")


# =============================================================================
# 6. Audit Trail Persistence
# =============================================================================

class TestAuditPersistence:

    def test_save_and_retrieve_audit_record(self, temp_db: DatabaseManager):
        """Append-only audit trail records security actions."""
        repo = AuditRepository(temp_db)
        ts = datetime(2026, 11, 2, 13, 0, 0, tzinfo=timezone.utc)
        record = AuditRecord(
            audit_id="audit-001",
            timestamp=ts,
            actor_id="admin-user",
            action=AuditAction.POLICY_UPDATED,
            entity_type="RELATIONSHIP",
            entity_id="rel-123",
            before={"enabled": True},
            after={"enabled": False},
            metadata={"justification": "Manual override test"},
        )
        repo.save(record)

        loaded = repo.get_by_id("audit-001")
        assert loaded is not None
        assert loaded.audit_id == "audit-001"
        assert loaded.actor_id == "admin-user"
        assert loaded.action == AuditAction.POLICY_UPDATED
        assert loaded.before == {"enabled": True}
        assert loaded.after == {"enabled": False}

    def test_audit_list_and_count(self, temp_db: DatabaseManager):
        """Audit records can be listed chronologically and filtered."""
        repo = AuditRepository(temp_db)
        r1 = AuditRecord(
            audit_id="a1",
            actor_id="agent-orch",
            action=AuditAction.ACCESS_REQUESTED,
            entity_type="EVENT",
            entity_id="ev-1",
        )
        r2 = AuditRecord(
            audit_id="a2",
            actor_id="admin",
            action=AuditAction.CONTAINMENT_RECOMMENDED,
            entity_type="PLAN",
            entity_id="plan-1",
        )
        repo.save(r1)
        repo.save(r2)

        records = repo.list_records()
        assert len(records) == 2
        assert repo.count(actor_id="admin") == 1


# =============================================================================
# 7. Robustness, Immutability, and Restart Persistence
# =============================================================================

class TestRobustnessAndRestartPersistence:

    def test_input_immutability(self, temp_db: DatabaseManager):
        """Saving domain objects must not mutate the original caller object."""
        repo = EventRepository(temp_db)
        original_event = RuntimeEvent(
            event_id="ev-immutable-1",
            source_id="agent-1",
            target_id="tool-1",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="call",
            parameters={"key": "original"},
        )
        original_dict_before = original_event.model_dump()
        repo.save(original_event)
        original_dict_after = original_event.model_dump()

        assert original_dict_before == original_dict_after

    def test_corrupt_payload_raises_deserialization_error(self, temp_db: DatabaseManager):
        """If a stored payload in the database is corrupt or invalid JSON, DeserializationError is raised."""
        repo = EventRepository(temp_db)
        with temp_db.connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO runtime_events (
                    event_id, timestamp, source_id, target_id,
                    source_type, target_type, action, status, raw_payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "ev-corrupt",
                    datetime.now(timezone.utc).isoformat(),
                    "agent-1",
                    "tool-1",
                    "AGENT",
                    "TOOL",
                    "call",
                    "PENDING",
                    "{CORRUPTED-JSON-PAYLOAD}",
                ),
            )
            conn.commit()

        with pytest.raises(DeserializationError) as exc_info:
            repo.get_by_id("ev-corrupt")
        assert "Failed to reconstruct RuntimeEvent" in str(exc_info.value)

    def test_restart_persistence_cycle(self, tmp_path):
        """Demonstrate saving an event, signal, and incident, closing DB, reopening, and verifying integrity."""
        db_file = str(tmp_path / "restart_cycle.db")
        config = PersistenceConfig(db_path=db_file, journal_mode="DELETE")

        # Session 1: Create DatabaseManager, write records
        db1 = DatabaseManager(config)
        event_repo1 = EventRepository(db1)
        signal_repo1 = SignalRepository(db1)
        incident_repo1 = IncidentRepository(db1)

        event = RuntimeEvent(
            event_id="ev-restart-1",
            source_id="agent-research",
            target_id="tool-query",
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="search",
        )
        signal = SecuritySignal(
            signal_id="sig-restart-1",
            rule_id="DET-001",
            category=SignalCategory.UNAUTHORIZED_ACCESS,
            severity=RiskLevel.HIGH,
            score=85.0,
            description="Unauthorized traversal",
            evidence={"event_id": "ev-restart-1"},
        )
        incident = CorrelatedIncident(
            incident_id="inc-restart-1",
            severity=RiskLevel.HIGH,
            source_id="agent-research",
            signal_ids=["sig-restart-1"],
            event_ids=["ev-restart-1"],
            detection_reason="Restart persistence validation incident",
        )

        event_repo1.save(event)
        signal_repo1.save(signal)
        incident_repo1.save(incident)

        # Explicitly close Session 1
        db1.close()

        # Session 2: Fresh DatabaseManager pointing to same file
        db2 = DatabaseManager(config)
        event_repo2 = EventRepository(db2)
        signal_repo2 = SignalRepository(db2)
        incident_repo2 = IncidentRepository(db2)

        loaded_event = event_repo2.get_by_id("ev-restart-1")
        assert loaded_event is not None
        assert loaded_event.event_id == "ev-restart-1"
        assert loaded_event.action == "search"

        loaded_signal = signal_repo2.get_by_id("sig-restart-1")
        assert loaded_signal is not None
        assert loaded_signal.signal_id == "sig-restart-1"
        assert loaded_signal.score == 85.0

        loaded_incident = incident_repo2.get_by_id("inc-restart-1")
        assert loaded_incident is not None
        assert isinstance(loaded_incident, CorrelatedIncident)
        assert loaded_incident.incident_id == "inc-restart-1"
        assert loaded_incident.signal_ids == ["sig-restart-1"]
        assert loaded_incident.event_ids == ["ev-restart-1"]

        # Cross-reference query via junction table
        linked_incidents = incident_repo2.list_by_signal_id("sig-restart-1")
        assert len(linked_incidents) == 1
        assert linked_incidents[0].incident_id == "inc-restart-1"

        db2.close()
