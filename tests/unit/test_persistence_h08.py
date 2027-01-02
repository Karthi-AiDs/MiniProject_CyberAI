"""
CyberSentinel — H08 SQLite Safety, V1->V2 Migration, and Concurrency Tests
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import sqlite3
import threading
from unittest.mock import patch
import pytest

from app.common.enums import IncidentStatus, NodeType, RiskLevel
from app.containment.models import ContainmentPlan
from app.models.event import RuntimeEvent
from app.models.incident import Incident
from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager
from app.persistence.errors import DatabaseInitializationError
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.audit_repo import AuditRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.schema import CURRENT_SCHEMA_VERSION, SCHEMA_V1_STATEMENTS


def _create_v1_database(db_path: str, insert_unsafe_row: bool = False) -> None:
    """Create an authentic V1 SQLite database without V2 CHECK constraints."""
    v1_stmts = [
        s.replace(
            "requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (requires_approval = 1),\n"
            "        is_executed INTEGER NOT NULL DEFAULT 0 CHECK (is_executed = 0),\n"
            "        timestamp TEXT NOT NULL,\n"
            "        raw_payload TEXT NOT NULL CHECK (\n"
            "            json_valid(raw_payload) IS 1\n"
            "            AND json_type(raw_payload, '$.requires_approval') IS 'true'\n"
            "            AND json_type(raw_payload, '$.is_executed') IS 'false'\n"
            "        )",
            "requires_approval INTEGER NOT NULL DEFAULT 1,\n"
            "        is_executed INTEGER NOT NULL DEFAULT 0,\n"
            "        timestamp TEXT NOT NULL,\n"
            "        raw_payload TEXT NOT NULL",
        )
        for s in SCHEMA_V1_STATEMENTS
    ]
    conn = sqlite3.connect(db_path)
    try:
        for stmt in v1_stmts:
            conn.execute(stmt)
        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
            (1, now_iso, "Legacy V1 schema"),
        )
        valid_plan = ContainmentPlan(
            plan_id="plan-v1-valid",
            source_id="agent-research",
            requires_approval=True,
            is_executed=False,
        )
        conn.execute(
            """
            INSERT INTO containment_plans (
                plan_id, source_id, status, primary_action,
                total_recommendations, projected_risk_reduction,
                requires_approval, is_executed, timestamp, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                valid_plan.plan_id,
                valid_plan.source_id,
                valid_plan.status,
                None,
                0,
                0.0,
                1,
                0,
                now_iso,
                valid_plan.model_dump_json(),
            ),
        )
        if insert_unsafe_row:
            tampered = json.loads(valid_plan.model_dump_json())
            tampered["plan_id"] = "plan-v1-unsafe"
            tampered["is_executed"] = True
            conn.execute(
                """
                INSERT INTO containment_plans (
                    plan_id, source_id, status, primary_action,
                    total_recommendations, projected_risk_reduction,
                    requires_approval, is_executed, timestamp, raw_payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "plan-v1-unsafe",
                    "agent-research",
                    "RECOMMENDED",
                    None,
                    0,
                    0.0,
                    1,
                    1,
                    now_iso,
                    json.dumps(tampered),
                ),
            )
        conn.commit()
    finally:
        conn.close()


_INVALID_RAW_PAYLOADS = [
    "{}",
    '{"requires_approval": true}',
    '{"is_executed": false}',
    '{"requires_approval": null, "is_executed": false}',
    '{"requires_approval": true, "is_executed": null}',
    '{"requires_approval": 1, "is_executed": 0}',
    '{"requires_approval": "true", "is_executed": "false"}',
    '{"requires_approval": false, "is_executed": false}',
    '{"requires_approval": true, "is_executed": true}',
    "not-valid-json",
]


class TestSchemaV2AndSqlConstraints:
    """Tests SQLite CHECK constraints on fresh V2 and migrated V1->V2 databases."""

    @pytest.mark.parametrize("bad_payload", _INVALID_RAW_PAYLOADS)
    def test_fresh_v2_rejects_null_missing_wrong_type_and_unsafe_json_payloads(
        self, tmp_path, bad_payload: str
    ):
        db_file = tmp_path / "fresh_json_check.db"
        db = DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="DELETE"))
        try:
            valid = ContainmentPlan(plan_id="plan-valid-seed", source_id="agent-research")
            AnalysisResultRepository(db).save_containment_plan(valid)

            with db.connection() as conn:
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO containment_plans (
                            plan_id, source_id, status, total_recommendations,
                            projected_risk_reduction, requires_approval, is_executed, timestamp, raw_payload
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        ("bad-ins", "agent-1", "RECOMMENDED", 0, 0.0, 1, 0, "2026-01-01T00:00:00Z", bad_payload),
                    )
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        "UPDATE containment_plans SET raw_payload = ? WHERE plan_id = ?",
                        (bad_payload, "plan-valid-seed"),
                    )
        finally:
            db.close()

    @pytest.mark.parametrize("bad_payload", _INVALID_RAW_PAYLOADS)
    def test_migrated_v1_to_v2_rejects_null_missing_wrong_type_and_unsafe_json_payloads(
        self, tmp_path, bad_payload: str
    ):
        db_file = tmp_path / "migrated_json_check.db"
        _create_v1_database(str(db_file), insert_unsafe_row=False)
        db = DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="DELETE"))
        try:
            assert db.get_schema_version() == 3
            with db.connection() as conn:
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO containment_plans (
                            plan_id, source_id, status, total_recommendations,
                            projected_risk_reduction, requires_approval, is_executed, timestamp, raw_payload
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        ("bad-mig-ins", "agent-1", "RECOMMENDED", 0, 0.0, 1, 0, "2026-01-01T00:00:00Z", bad_payload),
                    )
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        "UPDATE containment_plans SET raw_payload = ? WHERE plan_id = ?",
                        (bad_payload, "plan-v1-valid"),
                    )
        finally:
            db.close()

    def test_fresh_db_reaches_v2_and_rejects_direct_sql_tampering(self, tmp_path):
        db_file = tmp_path / "fresh_v2.db"
        db = DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="DELETE"))
        try:
            assert db.get_schema_version() == CURRENT_SCHEMA_VERSION == 3
            repo = AnalysisResultRepository(db)
            valid = ContainmentPlan(plan_id="plan-v2-ok", source_id="agent-research")
            repo.save_containment_plan(valid)

            with db.connection() as conn:
                ddl = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='containment_plans'"
                ).fetchone()[0]
                assert "CHECK" in ddl
                assert "is_executed = 0" in ddl
                assert "requires_approval = 1" in ddl

                # Direct SQL INSERT with is_executed=1 must fail
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO containment_plans (
                            plan_id, source_id, status, total_recommendations,
                            projected_risk_reduction, requires_approval, is_executed, timestamp, raw_payload
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        ("bad-1", "agent-1", "RECOMMENDED", 0, 0.0, 1, 1, "2026-01-01T00:00:00Z", valid.model_dump_json()),
                    )

                # Direct SQL INSERT with requires_approval=0 must fail
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO containment_plans (
                            plan_id, source_id, status, total_recommendations,
                            projected_risk_reduction, requires_approval, is_executed, timestamp, raw_payload
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        ("bad-2", "agent-1", "RECOMMENDED", 0, 0.0, 0, 0, "2026-01-01T00:00:00Z", valid.model_dump_json()),
                    )

                # Direct SQL UPDATE tampering raw_payload JSON while columns stay 1/0 must fail
                bad_json = valid.model_dump_json().replace('"is_executed":false', '"is_executed":true')
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        "UPDATE containment_plans SET raw_payload = ? WHERE plan_id = ?",
                        (bad_json, "plan-v2-ok"),
                    )

                # Direct SQL UPDATE setting is_executed=1 must fail
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        "UPDATE containment_plans SET is_executed = 1 WHERE plan_id = ?",
                        ("plan-v2-ok",),
                    )
        finally:
            db.close()

    def test_v1_to_v2_migration_preserves_valid_data_and_is_idempotent(self, tmp_path):
        db_file = tmp_path / "migrate_ok.db"
        _create_v1_database(str(db_file), insert_unsafe_row=False)

        db = DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="DELETE"))
        try:
            assert db.get_schema_version() == 3
            # Repeated init is idempotent
            assert db.initialize_schema() == 3

            loaded = AnalysisResultRepository(db).get_containment_plan("plan-v1-valid")
            assert loaded is not None
            assert loaded.is_executed is False
            assert loaded.requires_approval is True

            # Migrated table now rejects direct SQL tampering
            with db.connection() as conn:
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        "UPDATE containment_plans SET is_executed = 1 WHERE plan_id = ?",
                        ("plan-v1-valid",),
                    )
        finally:
            db.close()

        # Restart persistence check
        db_reopened = DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="DELETE"))
        try:
            assert db_reopened.get_schema_version() == 3
            assert AnalysisResultRepository(db_reopened).get_containment_plan("plan-v1-valid") is not None
        finally:
            db_reopened.close()

    def test_corrupt_v1_migration_fails_closed_and_preserves_original_evidence(self, tmp_path):
        db_file = tmp_path / "migrate_corrupt.db"
        _create_v1_database(str(db_file), insert_unsafe_row=True)

        with pytest.raises(DatabaseInitializationError):
            DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="DELETE"))

        # Verify original V1 DB was NOT bumped to V2 and unsafe evidence row was NOT silently altered
        conn = sqlite3.connect(str(db_file))
        try:
            ver = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
            assert ver == 1
            row = conn.execute(
                "SELECT is_executed FROM containment_plans WHERE plan_id = 'plan-v1-unsafe'"
            ).fetchone()
            assert row is not None and row[0] == 1
        finally:
            conn.close()

    def test_concurrent_v1_to_v2_initializers_succeed_cleanly(self, tmp_path):
        db_file = tmp_path / "migrate_race.db"
        _create_v1_database(str(db_file), insert_unsafe_row=False)

        barrier = threading.Barrier(2)

        def init_worker() -> int:
            barrier.wait(timeout=5.0)
            mgr = DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="DELETE"))
            try:
                return mgr.get_schema_version()
            finally:
                mgr.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            versions = list(pool.map(lambda _: init_worker(), range(2)))
        assert versions == [CURRENT_SCHEMA_VERSION, CURRENT_SCHEMA_VERSION]


class TestSqliteConcurrencyAndAtomicity:
    """Tests thread-safe in-memory locking and file-backed concurrent transactions."""

    def test_threaded_in_memory_transactions_do_not_collide(self):
        db = DatabaseManager(PersistenceConfig.in_memory())
        try:
            evt_repo = EventRepository(db)
            barrier = threading.Barrier(4)

            def insert_worker(idx: int) -> None:
                barrier.wait(timeout=5.0)
                for j in range(5):
                    evt_repo.save(
                        RuntimeEvent(
                            event_id=f"ev-mem-t{idx}-{j}",
                            source_id="agent-research",
                            target_id="tool-search",
                            source_type=NodeType.AGENT,
                            target_type=NodeType.TOOL,
                            action="READ",
                        )
                    )

            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(insert_worker, range(4)))

            assert evt_repo.count() == 20
        finally:
            db.close()

    def test_concurrent_incident_updates_and_audit_rollback_on_file_db(self, tmp_path):
        db_file = tmp_path / "concurrent_inc.db"
        db = DatabaseManager(PersistenceConfig(db_path=str(db_file), journal_mode="WAL"))
        try:
            inc_repo = IncidentRepository(db)
            audit_repo = AuditRepository(db)
            for i in range(4):
                inc_repo.save(
                    Incident(
                        incident_id=f"inc-conc-{i}",
                        severity=RiskLevel.HIGH,
                        status=IncidentStatus.OPEN,
                        source_id="agent-research",
                    )
                )

            barrier = threading.Barrier(4)

            def update_worker(idx: int) -> IncidentStatus:
                barrier.wait(timeout=5.0)
                res = inc_repo.update_status(
                    f"inc-conc-{idx}",
                    status=IncidentStatus.RESOLVED,
                    resolution=f"Resolved by worker {idx}",
                    actor_origin=f"api-key:operator:worker-{idx}",
                )
                return res.status

            with ThreadPoolExecutor(max_workers=4) as pool:
                statuses = list(pool.map(update_worker, range(4)))

            assert all(s == IncidentStatus.RESOLVED for s in statuses)
            assert audit_repo.count() == 4

            # Forced audit failure rolls back cleanly without corrupting prior records
            with patch.object(AuditRepository, "save", side_effect=RuntimeError("disk full")):
                with pytest.raises(RuntimeError, match="disk full"):
                    inc_repo.update_status(
                        "inc-conc-0",
                        status=IncidentStatus.DISMISSED,
                        resolution="Should rollback",
                    )
            fetched = inc_repo.get_by_id("inc-conc-0")
            assert fetched is not None
            assert fetched.status == IncidentStatus.RESOLVED
            assert audit_repo.count() == 4
        finally:
            db.close()

    def test_explicit_connection_transaction_and_close_race_on_memory_db(self):
        """Explicit conn= transactions serialize cleanly and close() waits for active tx."""
        db = DatabaseManager(PersistenceConfig.in_memory())
        evt_repo = EventRepository(db)
        shared_conn = db.get_connection()

        entered_tx = threading.Event()
        allow_commit = threading.Event()
        tx_completed = threading.Event()

        def explicit_conn_worker() -> None:
            with db.transaction(conn=shared_conn) as cur:
                entered_tx.set()
                allow_commit.wait(timeout=5.0)
                cur.execute(
                    """
                    INSERT INTO runtime_events (
                        event_id, timestamp, source_id, target_id,
                        source_type, target_type, action, status, raw_payload
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "ev-explicit-conn-1",
                        "2026-01-01T00:00:00+00:00",
                        "agent-research",
                        "tool-search",
                        "AGENT",
                        "TOOL",
                        "READ",
                        "ALLOWED",
                        RuntimeEvent(
                            event_id="ev-explicit-conn-1",
                            source_id="agent-research",
                            target_id="tool-search",
                            source_type=NodeType.AGENT,
                            target_type=NodeType.TOOL,
                            action="READ",
                        ).model_dump_json(),
                    ),
                )
            tx_completed.set()

        t = threading.Thread(target=explicit_conn_worker)
        t.start()
        assert entered_tx.wait(timeout=5.0)

        # Start close() in another thread while explicit transaction is still open
        close_thread = threading.Thread(target=db.close)
        close_thread.start()

        # Verify close() did NOT prematurely close while tx is active; let tx finish
        assert not tx_completed.is_set()
        allow_commit.set()
        t.join(timeout=5.0)
        close_thread.join(timeout=5.0)

        assert tx_completed.is_set()
        assert db.is_closed
        with pytest.raises(DatabaseInitializationError):
            db.initialize_schema()
