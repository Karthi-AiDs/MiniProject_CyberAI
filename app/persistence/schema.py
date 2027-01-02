"""
CyberSentinel — SQLite Database Schema & Migrations

Defines DDL specifications, versioning, indexing, and migration logic
for storing telemetry, detection signals, incidents, and cross-phase analysis results.
"""

from datetime import datetime, timezone
import json
import sqlite3

CURRENT_SCHEMA_VERSION = 3

SCHEMA_V1_STATEMENTS = [
    # Schema version tracking
    """
    CREATE TABLE IF NOT EXISTS schema_version (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL,
        description TEXT NOT NULL
    );
    """,

    # Runtime Events (Phase 3)
    """
    CREATE TABLE IF NOT EXISTS runtime_events (
        event_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        source_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        source_type TEXT NOT NULL,
        target_type TEXT NOT NULL,
        action TEXT NOT NULL,
        permission TEXT,
        resource_id TEXT,
        status TEXT NOT NULL,
        raw_payload TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON runtime_events(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_events_source ON runtime_events(source_id);",
    "CREATE INDEX IF NOT EXISTS idx_events_target ON runtime_events(target_id);",
    "CREATE INDEX IF NOT EXISTS idx_events_action ON runtime_events(action);",
    "CREATE INDEX IF NOT EXISTS idx_events_status ON runtime_events(status);",

    # Security Signals (Phase 7)
    """
    CREATE TABLE IF NOT EXISTS security_signals (
        signal_id TEXT PRIMARY KEY,
        rule_id TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        score REAL NOT NULL,
        description TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        event_id TEXT,
        source_id TEXT,
        target_id TEXT,
        raw_payload TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_signals_timestamp ON security_signals(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_signals_rule ON security_signals(rule_id);",
    "CREATE INDEX IF NOT EXISTS idx_signals_category ON security_signals(category);",
    "CREATE INDEX IF NOT EXISTS idx_signals_severity ON security_signals(severity);",
    "CREATE INDEX IF NOT EXISTS idx_signals_event ON security_signals(event_id);",
    "CREATE INDEX IF NOT EXISTS idx_signals_source ON security_signals(source_id);",

    # Correlated Incidents (Phase 12)
    """
    CREATE TABLE IF NOT EXISTS incidents (
        incident_id TEXT PRIMARY KEY,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        source_id TEXT NOT NULL,
        target_id TEXT,
        risk_score REAL NOT NULL DEFAULT 0.0,
        blast_radius_score REAL NOT NULL DEFAULT 0.0,
        detection_reason TEXT NOT NULL DEFAULT '',
        containment_status TEXT NOT NULL DEFAULT 'NONE',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        resolution TEXT,
        risk_assessment_id TEXT,
        raw_payload TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);",
    "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);",
    "CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);",
    "CREATE INDEX IF NOT EXISTS idx_incidents_source ON incidents(source_id);",
    "CREATE INDEX IF NOT EXISTS idx_incidents_risk_assessment ON incidents(risk_assessment_id);",

    # Junction table: Incident <-> SecuritySignal
    """
    CREATE TABLE IF NOT EXISTS incident_signals (
        incident_id TEXT NOT NULL,
        signal_id TEXT NOT NULL,
        PRIMARY KEY (incident_id, signal_id),
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_inc_signals_signal ON incident_signals(signal_id);",

    # Junction table: Incident <-> RuntimeEvent
    """
    CREATE TABLE IF NOT EXISTS incident_events (
        incident_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        PRIMARY KEY (incident_id, event_id),
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_inc_events_event ON incident_events(event_id);",

    # Junction table: Incident <-> Containment Recommendation Ref
    """
    CREATE TABLE IF NOT EXISTS incident_containment_refs (
        incident_id TEXT NOT NULL,
        recommendation_ref TEXT NOT NULL,
        PRIMARY KEY (incident_id, recommendation_ref),
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_inc_containment_ref ON incident_containment_refs(recommendation_ref);",

    # Attack Paths (Phase 8)
    """
    CREATE TABLE IF NOT EXISTS attack_paths (
        path_id TEXT PRIMARY KEY,
        source_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        depth INTEGER NOT NULL,
        risk REAL NOT NULL DEFAULT 0.0,
        raw_payload TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_paths_source ON attack_paths(source_id);",
    "CREATE INDEX IF NOT EXISTS idx_paths_target ON attack_paths(target_id);",
    "CREATE INDEX IF NOT EXISTS idx_paths_risk ON attack_paths(risk);",

    # Propagation Results (Phase 8)
    """
    CREATE TABLE IF NOT EXISTS propagation_results (
        result_id TEXT PRIMARY KEY,
        source_id TEXT NOT NULL,
        target_id TEXT,
        mode TEXT NOT NULL,
        max_depth INTEGER NOT NULL,
        signal_id TEXT,
        event_id TEXT,
        created_at TEXT NOT NULL,
        raw_payload TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_prop_source ON propagation_results(source_id);",
    "CREATE INDEX IF NOT EXISTS idx_prop_signal ON propagation_results(signal_id);",
    "CREATE INDEX IF NOT EXISTS idx_prop_event ON propagation_results(event_id);",
    "CREATE INDEX IF NOT EXISTS idx_prop_created ON propagation_results(created_at);",

    # Risk Assessments (Phase 9)
    """
    CREATE TABLE IF NOT EXISTS risk_assessments (
        assessment_id TEXT PRIMARY KEY,
        source_id TEXT,
        risk_score REAL NOT NULL,
        risk_level TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        raw_payload TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_risk_source ON risk_assessments(source_id);",
    "CREATE INDEX IF NOT EXISTS idx_risk_level ON risk_assessments(risk_level);",
    "CREATE INDEX IF NOT EXISTS idx_risk_timestamp ON risk_assessments(timestamp);",

    # Blast Radius Results (Phase 10)
    """
    CREATE TABLE IF NOT EXISTS blast_radius_results (
        analysis_id TEXT PRIMARY KEY,
        source_id TEXT NOT NULL,
        mode TEXT NOT NULL,
        score REAL NOT NULL,
        affected_count INTEGER NOT NULL,
        sensitive_target_count INTEGER NOT NULL,
        timestamp TEXT NOT NULL,
        raw_payload TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_blast_source ON blast_radius_results(source_id);",
    "CREATE INDEX IF NOT EXISTS idx_blast_score ON blast_radius_results(score);",
    "CREATE INDEX IF NOT EXISTS idx_blast_timestamp ON blast_radius_results(timestamp);",

    # Containment Plans (Phase 11 / V2 SQL-level advisory-only CHECK constraints)
    """
    CREATE TABLE IF NOT EXISTS containment_plans (
        plan_id TEXT PRIMARY KEY,
        source_id TEXT NOT NULL,
        status TEXT NOT NULL,
        primary_action TEXT,
        total_recommendations INTEGER NOT NULL,
        projected_risk_reduction REAL NOT NULL,
        requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (requires_approval = 1),
        is_executed INTEGER NOT NULL DEFAULT 0 CHECK (is_executed = 0),
        timestamp TEXT NOT NULL,
        raw_payload TEXT NOT NULL CHECK (
            json_valid(raw_payload) IS 1
            AND json_type(raw_payload, '$.requires_approval') IS 'true'
            AND json_type(raw_payload, '$.is_executed') IS 'false'
        )
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_containment_source ON containment_plans(source_id);",
    "CREATE INDEX IF NOT EXISTS idx_containment_status ON containment_plans(status);",
    "CREATE INDEX IF NOT EXISTS idx_containment_timestamp ON containment_plans(timestamp);",

    # Audit Records
    """
    CREATE TABLE IF NOT EXISTS audit_records (
        audit_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        action TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        raw_payload TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_records(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_records(actor_id);",
    "CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_records(entity_id);",
    "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_records(action);",

    # Containment Approval Decisions (V3)
    """
    CREATE TABLE IF NOT EXISTS containment_approval_decisions (
        decision_id TEXT PRIMARY KEY,
        scenario_id TEXT NOT NULL,
        plan_id TEXT,
        action_summary TEXT NOT NULL,
        approval_status TEXT NOT NULL CHECK (approval_status IN ('PENDING', 'APPROVED', 'REJECTED')),
        decided_by TEXT NOT NULL,
        decided_at TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (requires_approval = 1),
        is_executed INTEGER NOT NULL DEFAULT 0 CHECK (is_executed = 0)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_approval_decisions_scenario ON containment_approval_decisions(scenario_id);",
    "CREATE INDEX IF NOT EXISTS idx_approval_decisions_plan ON containment_approval_decisions(plan_id);",
    "CREATE INDEX IF NOT EXISTS idx_approval_decisions_status ON containment_approval_decisions(approval_status);",
    "CREATE INDEX IF NOT EXISTS idx_approval_decisions_decided_at ON containment_approval_decisions(decided_at);",
]


def get_current_schema_version(conn: sqlite3.Connection) -> int:
    """Retrieve the highest applied schema version from the database.

    Returns 0 if schema_version table does not yet exist.
    """
    cursor = conn.cursor()
    try:
        cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'"
        )
        if not cursor.fetchone():
            return 0

        cursor.execute("SELECT MAX(version) FROM schema_version")
        row = cursor.fetchone()
        if row and row[0] is not None:
            return int(row[0])
        return 0
    finally:
        cursor.close()


def _validate_existing_v1_containment_rows(cursor: sqlite3.Cursor) -> None:
    """Fail closed if any existing V1 containment_plans row violates advisory-only invariants."""
    cursor.execute(
        "SELECT plan_id, requires_approval, is_executed, raw_payload FROM containment_plans"
    )
    for row in cursor.fetchall():
        plan_id = row[0]
        req_app = row[1]
        is_exec = row[2]
        raw_payload = row[3]

        if req_app != 1 or is_exec != 0:
            raise ValueError(
                f"Cannot migrate V1 database to V2: containment_plans row '{plan_id}' "
                "violates advisory-only column invariant (requires_approval=1, is_executed=0)."
            )
        try:
            data = json.loads(raw_payload)
        except Exception as exc:
            raise ValueError(
                f"Cannot migrate V1 database to V2: containment_plans row '{plan_id}' has invalid JSON payload."
            ) from exc

        if (
            not isinstance(data, dict)
            or data.get("requires_approval") is not True
            or data.get("is_executed") is not False
        ):
            raise ValueError(
                f"Cannot migrate V1 database to V2: containment_plans row '{plan_id}' "
                "violates advisory-only payload invariant."
            )


def _migrate_v1_to_v2(conn: sqlite3.Connection) -> None:
    """Rebuild containment_plans with SQLite CHECK constraints, preserving valid V1 data."""
    cursor = conn.cursor()
    try:
        conn.execute("BEGIN IMMEDIATE")
        # Re-check version inside BEGIN IMMEDIATE to serialize concurrent initializers
        cursor.execute("SELECT MAX(version) FROM schema_version")
        row = cursor.fetchone()
        if row and row[0] is not None and int(row[0]) >= 2:
            conn.rollback()
            return

        _validate_existing_v1_containment_rows(cursor)

        cursor.execute(
            """
            CREATE TABLE containment_plans_v2 (
                plan_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                status TEXT NOT NULL,
                primary_action TEXT,
                total_recommendations INTEGER NOT NULL,
                projected_risk_reduction REAL NOT NULL,
                requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (requires_approval = 1),
                is_executed INTEGER NOT NULL DEFAULT 0 CHECK (is_executed = 0),
                timestamp TEXT NOT NULL,
                raw_payload TEXT NOT NULL CHECK (
                    json_valid(raw_payload) IS 1
                    AND json_type(raw_payload, '$.requires_approval') IS 'true'
                    AND json_type(raw_payload, '$.is_executed') IS 'false'
                )
            );
            """
        )
        cursor.execute(
            """
            INSERT INTO containment_plans_v2 (
                plan_id, source_id, status, primary_action,
                total_recommendations, projected_risk_reduction,
                requires_approval, is_executed, timestamp, raw_payload
            )
            SELECT
                plan_id, source_id, status, primary_action,
                total_recommendations, projected_risk_reduction,
                requires_approval, is_executed, timestamp, raw_payload
            FROM containment_plans;
            """
        )
        cursor.execute("DROP TABLE containment_plans;")
        cursor.execute("ALTER TABLE containment_plans_v2 RENAME TO containment_plans;")
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_containment_source ON containment_plans(source_id);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_containment_status ON containment_plans(status);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_containment_timestamp ON containment_plans(timestamp);"
        )

        cursor.execute("PRAGMA foreign_key_check;")
        fk_errors = cursor.fetchall()
        if fk_errors:
            raise ValueError(f"Foreign key integrity check failed after V2 migration: {len(fk_errors)} issue(s).")

        cursor.execute("PRAGMA integrity_check;")
        ic_row = cursor.fetchone()
        if not ic_row or ic_row[0] != "ok":
            raise ValueError(f"SQLite integrity_check failed after V2 migration: {ic_row}.")

        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT OR IGNORE INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
            (2, now_iso, "Enforce SQLite CHECK constraints on containment_plans (H08)"),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()


def _migrate_v2_to_v3(conn: sqlite3.Connection) -> None:
    """Create containment_approval_decisions table with advisory-only CHECK constraints."""
    cursor = conn.cursor()
    try:
        conn.execute("BEGIN IMMEDIATE")
        cursor.execute("SELECT MAX(version) FROM schema_version")
        row = cursor.fetchone()
        if row and row[0] is not None and int(row[0]) >= 3:
            conn.rollback()
            return

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS containment_approval_decisions (
                decision_id TEXT PRIMARY KEY,
                scenario_id TEXT NOT NULL,
                plan_id TEXT,
                action_summary TEXT NOT NULL,
                approval_status TEXT NOT NULL CHECK (approval_status IN ('PENDING', 'APPROVED', 'REJECTED')),
                decided_by TEXT NOT NULL,
                decided_at TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (requires_approval = 1),
                is_executed INTEGER NOT NULL DEFAULT 0 CHECK (is_executed = 0)
            );
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_decisions_scenario ON containment_approval_decisions(scenario_id);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_decisions_plan ON containment_approval_decisions(plan_id);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_decisions_status ON containment_approval_decisions(approval_status);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_decisions_decided_at ON containment_approval_decisions(decided_at);"
        )

        cursor.execute("PRAGMA integrity_check;")
        ic_row = cursor.fetchone()
        if not ic_row or ic_row[0] != "ok":
            raise ValueError(f"SQLite integrity_check failed after V3 migration: {ic_row}.")

        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT OR IGNORE INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
            (3, now_iso, "Add containment_approval_decisions table with advisory-only CHECK constraints"),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Apply any pending schema migrations idempotently.

    Returns:
        The current schema version after migrations have been applied.
    """
    current_ver = get_current_schema_version(conn)

    if current_ver < 1:
        cursor = conn.cursor()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if get_current_schema_version(conn) < 1:
                for statement in SCHEMA_V1_STATEMENTS:
                    cursor.execute(statement)

                now_iso = datetime.now(timezone.utc).isoformat()
                cursor.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
                    (1, now_iso, "Initial CyberSentinel schema (Phases 1-13)"),
                )
                cursor.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
                    (2, now_iso, "Enforce SQLite CHECK constraints on containment_plans (H08)"),
                )
                cursor.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
                    (3, now_iso, "Add containment_approval_decisions table with advisory-only CHECK constraints"),
                )
                conn.commit()
            else:
                conn.rollback()
            current_ver = get_current_schema_version(conn)
        except Exception:
            conn.rollback()
            raise
        finally:
            cursor.close()

    if current_ver < 2:
        _migrate_v1_to_v2(conn)
        current_ver = get_current_schema_version(conn)

    if current_ver < 3:
        _migrate_v2_to_v3(conn)
        current_ver = get_current_schema_version(conn)

    return current_ver

