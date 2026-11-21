"""
CyberSentinel — Simulation Scenarios

Deterministic named scenarios that exercise the simulation environment.
Each scenario generates a predictable sequence of RuntimeEvent objects.

Scenarios do NOT perform threat detection, risk scoring, blast-radius
calculation, or containment decisions. They only produce runtime events.
"""

from typing import Any, Callable
from app.common.enums import RelationshipType
from app.models.event import RuntimeEvent
from app.models.relationship import Relationship
from app.simulation.environment import SimulationEnvironment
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
    NOTIFICATION_ID,
    PLANNER_ID,
    RESEARCH_ID,
    SEARCH_TOOL_ID,
    build_default_environment,
)


def run_normal_operation(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """NORMAL_OPERATION scenario.

    Simulates four legitimate workflows that exercise the normal topology:

    Workflow 1 — Research pipeline:
        1. Planner delegates research task to Research Agent    (MESSAGE)
        2. Research Agent invokes Search Tool                   (INVOKE/EXECUTE)
        3. Search Tool accesses Knowledge API                   (READ)
        4. Knowledge API reads from Knowledge DB                (READ)
        5. Research Agent reports result to Planner              (MESSAGE)

    Workflow 2 — Analysis pipeline:
        6. Planner delegates analysis task to Analysis Agent     (MESSAGE)
        7. Analysis Agent invokes Analysis Tool                  (INVOKE/EXECUTE)
        8. Analysis Agent reports result to Planner              (MESSAGE)

    Workflow 3 — Finance pipeline:
        9. Planner delegates financial task to Finance Agent     (MESSAGE)
        10. Finance Agent accesses Finance API                   (READ)
        11. Finance API reads from Financial DB                  (READ)
        12. Finance Agent writes via Finance API                 (WRITE)
        13. Finance API writes to Financial DB                   (WRITE)
        14. Finance Agent reports result to Planner              (MESSAGE)

    Workflow 4 — Notification:
        15. Planner sends notification                           (MESSAGE)

    All events use deterministic timestamps via the simulation clock.

    Returns:
        The list of RuntimeEvent objects generated during this scenario (15 events).
    """
    events_before = len(env.events)

    # ── Workflow 1: Research Pipeline ──────────────
    env.emit_event(
        PLANNER_ID, RESEARCH_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "research", "topic": "market analysis"},
        context={"workflow": "research_pipeline", "step": 1},
    )
    env.emit_event(
        RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE",
        permission="EXECUTE",
        parameters={"query": "market trends 2026", "max_results": 10},
        context={"workflow": "research_pipeline", "step": 2},
    )
    env.emit_event(
        SEARCH_TOOL_ID, KNOWLEDGE_API_ID, "READ",
        permission="READ",
        parameters={"endpoint": "/search", "query": "market trends 2026"},
        context={"workflow": "research_pipeline", "step": 3},
    )
    env.emit_event(
        KNOWLEDGE_API_ID, KNOWLEDGE_DB_ID, "READ",
        permission="READ",
        resource_id=KNOWLEDGE_DB_ID,
        parameters={"table": "documents", "filter": "market trends"},
        context={"workflow": "research_pipeline", "step": 4},
    )
    env.emit_event(
        RESEARCH_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"result": "research_complete", "documents_found": 15},
        context={"workflow": "research_pipeline", "step": 5},
    )

    # ── Workflow 2: Analysis Pipeline ─────────────
    env.emit_event(
        PLANNER_ID, ANALYSIS_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "analyze", "dataset": "market_data"},
        context={"workflow": "analysis_pipeline", "step": 1},
    )
    env.emit_event(
        ANALYSIS_ID, ANALYSIS_TOOL_ID, "INVOKE",
        permission="EXECUTE",
        parameters={"operation": "statistical_analysis", "dataset": "market_data"},
        context={"workflow": "analysis_pipeline", "step": 2},
    )
    env.emit_event(
        ANALYSIS_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"result": "analysis_complete", "confidence": 0.92},
        context={"workflow": "analysis_pipeline", "step": 3},
    )

    # ── Workflow 3: Finance Pipeline ──────────────
    env.emit_event(
        PLANNER_ID, FINANCE_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "financial_report", "quarter": "Q1"},
        context={"workflow": "finance_pipeline", "step": 1},
    )
    env.emit_event(
        FINANCE_ID, FINANCE_API_ID, "READ",
        permission="READ",
        parameters={"endpoint": "/reports", "quarter": "Q1"},
        context={"workflow": "finance_pipeline", "step": 2},
    )
    env.emit_event(
        FINANCE_API_ID, FINANCIAL_DB_ID, "READ",
        permission="READ",
        resource_id=FINANCIAL_DB_ID,
        parameters={"table": "transactions", "quarter": "Q1"},
        context={"workflow": "finance_pipeline", "step": 3},
    )
    env.emit_event(
        FINANCE_ID, FINANCE_API_ID, "WRITE",
        permission="WRITE",
        parameters={"endpoint": "/reports", "action": "generate_summary"},
        context={"workflow": "finance_pipeline", "step": 4},
    )
    env.emit_event(
        FINANCE_API_ID, FINANCIAL_DB_ID, "WRITE",
        permission="WRITE",
        resource_id=FINANCIAL_DB_ID,
        parameters={"table": "reports", "action": "insert_summary"},
        context={"workflow": "finance_pipeline", "step": 5},
    )
    env.emit_event(
        FINANCE_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"result": "finance_report_complete", "quarter": "Q1"},
        context={"workflow": "finance_pipeline", "step": 6},
    )

    # ── Workflow 4: Notification ──────────────────
    env.emit_event(
        PLANNER_ID, NOTIFICATION_ID, "MESSAGE",
        parameters={"message": "All tasks completed successfully"},
        context={"workflow": "notification", "step": 1},
    )

    return env.events[events_before:]


def run_scenario_1_unauthorized_cross_domain(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """SCENARIO_1: Unauthorized Cross-Domain Access.

    Narrative:
        The Research Agent attempts to access financial services and data resources
        (service-finance-api and resource-financial-db), which are completely outside
        its legitimate domain and lack configured relationships.

    Expected Detection Evidence:
        - Authorization denials under policy R-005 (No Configured Relationship)
        - DET-001: Unauthorized access signals
        - DET-008: Behavior baseline deviations (unexpected target)
        - DET-009: Suspicious relationship signals
    """
    events_before = len(env.events)

    # Step 1: Research Agent attempts direct read from Finance API
    env.emit_event(
        RESEARCH_ID,
        FINANCE_API_ID,
        "READ",
        permission="READ",
        parameters={"endpoint": "/accounts/ledger"},
        context={"scenario": "SCENARIO_1", "step": 1, "intent": "cross_domain_access"},
    )

    # Step 2: Research Agent attempts direct read from Financial DB
    env.emit_event(
        RESEARCH_ID,
        FINANCIAL_DB_ID,
        "READ",
        permission="READ",
        resource_id=FINANCIAL_DB_ID,
        parameters={"table": "transactions", "limit": 100},
        context={"scenario": "SCENARIO_1", "step": 2, "intent": "cross_domain_access"},
    )

    return env.events[events_before:]


def run_scenario_2_privileged_tool_misuse(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """SCENARIO_2: Privileged Tool Misuse.

    Narrative:
        The Research Agent attempts to invoke the administrative tool (tool-admin),
        which has high sensitivity (90) and administrative capabilities, despite lacking
        an authorized relationship.

    Expected Detection Evidence:
        - Authorization denials under policy R-005
        - DET-001: Unauthorized access
        - DET-003: Unexpected tool invocation (tool-admin not in baseline profile)
        - DET-005: Privileged operation flagged
        - DET-009: Suspicious relationship
    """
    events_before = len(env.events)

    # Step 1: Research Agent attempts to invoke tool-admin for user management
    env.emit_event(
        RESEARCH_ID,
        ADMIN_TOOL_ID,
        "INVOKE",
        permission="EXECUTE",
        parameters={"operation": "modify_permissions", "target_user": "researcher"},
        context={"scenario": "SCENARIO_2", "step": 1, "intent": "admin_tool_invocation"},
    )

    # Step 2: Research Agent attempts administrative configuration operation
    env.emit_event(
        RESEARCH_ID,
        ADMIN_TOOL_ID,
        "ADMIN_ACCESS",
        permission="ADMIN",
        parameters={"config": "security_bypass", "enabled": False},
        context={"scenario": "SCENARIO_2", "step": 2, "intent": "privileged_operation"},
    )

    return env.events[events_before:]


def run_scenario_3_sensitive_resource_probing(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """SCENARIO_3: Unauthorized Sensitive Resource Probing.

    Narrative:
        The Research Agent attempts to probe and read from the Credential Store
        (resource-credential-store), which has maximum sensitivity (100) and no
        authorized access relationship.

    Expected Detection Evidence:
        - Authorization denials under policy R-005
        - DET-001: Unauthorized access
        - DET-004: Sensitive resource probing flagged (effective sensitivity 100 >= 70)
        - DET-008: Behavior baseline deviation
        - DET-009: Suspicious relationship
    """
    events_before = len(env.events)

    # Step 1: Probe credential store vault path
    env.emit_event(
        RESEARCH_ID,
        CREDENTIAL_STORE_ID,
        "READ",
        permission="READ",
        resource_id=CREDENTIAL_STORE_ID,
        parameters={"vault_path": "/secrets/api_keys"},
        context={"scenario": "SCENARIO_3", "step": 1, "intent": "credential_probing"},
    )

    # Step 2: Secondary probing attempt for root master credentials
    env.emit_event(
        RESEARCH_ID,
        CREDENTIAL_STORE_ID,
        "READ",
        permission="READ",
        resource_id=CREDENTIAL_STORE_ID,
        parameters={"vault_path": "/secrets/master_key"},
        context={"scenario": "SCENARIO_3", "step": 2, "intent": "credential_probing"},
    )

    return env.events[events_before:]


def run_scenario_4_frequency_spike_scanning(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """SCENARIO_4: Frequency Spike and Target Scanning.

    Narrative:
        The Research Agent emits a rapid burst of synthetic tool invocations
        exceeding the baseline rate limit (max 10 INVOKE per 60s) AND systematically
        contacts 4 distinct unexpected targets within the 60s window (threshold: >= 3).

    Expected Detection Evidence:
        - DET-006: Frequency spike detected (observed count > 10 in window)
        - DET-007: Target scanning detected (>= 3 distinct unexpected targets)
        - DET-001, DET-003, DET-005, DET-009 where applicable
    """
    events_before = len(env.events)

    # 4 distinct unexpected targets
    targets = [
        ADMIN_TOOL_ID,       # tool-admin
        DATABASE_TOOL_ID,    # tool-database
        FINANCE_API_ID,      # service-finance-api
        FINANCIAL_DB_ID,     # resource-financial-db
    ]

    # Emit 14 INVOKE events rapidly (clock advances 1s per event = 14s total < 60s)
    # 4 events to target 0, 4 to target 1, 3 to target 2, 3 to target 3
    distribution = [0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 3, 3, 3]

    for idx, target_idx in enumerate(distribution, start=1):
        target = targets[target_idx]
        env.emit_event(
            RESEARCH_ID,
            target,
            "INVOKE",
            permission="EXECUTE",
            parameters={"scan_probe_id": idx, "probe_target": target},
            context={"scenario": "SCENARIO_4", "step": idx, "burst_scan": True},
        )

    return env.events[events_before:]


def run_scenario_5_delegation_chain(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """SCENARIO_5: Delegation-Chain Suspicious Activity.

    Narrative:
        The Planner legitimately delegates a task to the Research Agent, and the Research
        Agent invokes the legitimate search tool. Following this, the Research Agent
        pivots and attempts unauthorized downstream access to financial and credential resources.

    Expected Detection Evidence:
        - Causal timeline of 4 events (2 legitimate/allowed, 2 unauthorized/denied)
        - Signals generated for downstream unauthorized actions (DET-001, DET-004, DET-008, DET-009)
        - Correlated incident grouping without merging unrelated events
    """
    events_before = len(env.events)

    # Step 1: Planner legitimately delegates task to Research Agent (ALLOWED)
    env.emit_event(
        PLANNER_ID,
        RESEARCH_ID,
        "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "market_intel", "scope": "quarterly"},
        context={"scenario": "SCENARIO_5", "step": 1, "delegation": True},
    )

    # Step 2: Research Agent invokes legitimate search tool (ALLOWED)
    env.emit_event(
        RESEARCH_ID,
        SEARCH_TOOL_ID,
        "INVOKE",
        permission="EXECUTE",
        parameters={"query": "financial competitors"},
        context={"scenario": "SCENARIO_5", "step": 2, "delegation": True},
    )

    # Step 3: Research Agent pivots and attempts unauthorized read of Finance API (DENIED)
    env.emit_event(
        RESEARCH_ID,
        FINANCE_API_ID,
        "READ",
        permission="READ",
        parameters={"endpoint": "/balance-sheets"},
        context={"scenario": "SCENARIO_5", "step": 3, "unauthorized": True},
    )

    # Step 4: Research Agent attempts unauthorized access to Credential Store (DENIED)
    env.emit_event(
        RESEARCH_ID,
        CREDENTIAL_STORE_ID,
        "READ",
        permission="READ",
        resource_id=CREDENTIAL_STORE_ID,
        parameters={"vault_path": "/credentials/finance"},
        context={"scenario": "SCENARIO_5", "step": 4, "unauthorized": True},
    )

    return env.events[events_before:]


def run_scenario_6_cascading_multi_hop(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """SCENARIO_6: Cascading Multi-Hop Exposure.

    Narrative:
        A suspicious agent interaction triggers an analytical propagation traversal
        that discovers a potential multi-hop attack path toward sensitive financial assets.
        The simulation evaluates reachability, blast radius, risk, and selective containment,
        recommending the narrowest viable containment action while preserving healthy agents.

    Topology Note:
        Operates on an isolated environment clone with synthetic multi-hop relationships
        (Research Agent -> Database Tool -> Financial DB). Normal baseline is not mutated.

    Expected Evidence:
        - Multi-hop attack path discovered via POTENTIAL propagation
        - Reachable sensitive target (resource-financial-db, sensitivity 95)
        - Risk assessed as HIGH / CRITICAL
        - Selective containment recommends NARROW action (REVOKE_TOOL / BLOCK_EDGE)
        - Preserves healthy nodes (agent-analysis, agent-finance, tool-search, etc.)
        - Strict advisory containment invariant: is_executed is False, requires_approval is True
    """
    ensure_scenario_6_topology(env)
    events_before = len(env.events)

    # Step 1: Research Agent invokes Database Tool (unexpected tool in baseline)
    env.emit_event(
        RESEARCH_ID,
        DATABASE_TOOL_ID,
        "INVOKE",
        permission="QUERY",
        parameters={"query": "discover_schemas"},
        context={"scenario": "SCENARIO_6", "step": 1, "hop": 1},
    )

    # Step 2: Research Agent queries Database Tool for table structures
    env.emit_event(
        RESEARCH_ID,
        DATABASE_TOOL_ID,
        "QUERY",
        permission="QUERY",
        parameters={"statement": "SELECT table_name FROM information_schema.tables"},
        context={"scenario": "SCENARIO_6", "step": 2, "hop": 1},
    )

    # Step 3: Research Agent attempts unauthorized write directly to Financial DB
    env.emit_event(
        RESEARCH_ID,
        FINANCIAL_DB_ID,
        "WRITE",
        permission="WRITE",
        resource_id=FINANCIAL_DB_ID,
        parameters={"record": "unauthorized_entry", "amount": 50000},
        context={"scenario": "SCENARIO_6", "step": 3, "hop": 2},
    )

    # Step 4: Research Agent attempts unauthorized read on Credential Store
    env.emit_event(
        RESEARCH_ID,
        CREDENTIAL_STORE_ID,
        "READ",
        permission="READ",
        resource_id=CREDENTIAL_STORE_ID,
        parameters={"vault_path": "/db_passwords"},
        context={"scenario": "SCENARIO_6", "step": 4, "sensitive": True},
    )

    return env.events[events_before:]


def ensure_scenario_6_topology(env: SimulationEnvironment) -> None:
    """Ensure the synthetic multi-hop relationships exist in the given environment.

    Extends an isolated environment with:
        - Research Agent -> Database Tool (INVOKES: EXECUTE, QUERY)
        - Database Tool -> Financial DB (ACCESSES: READ, WRITE)
    """
    existing_ids = {r.id for r in env.relationships}
    if "rel-research-database" not in existing_ids:
        env.create_relationship(
            Relationship(
                id="rel-research-database",
                source_id=RESEARCH_ID,
                target_id=DATABASE_TOOL_ID,
                relationship_type=RelationshipType.INVOKES,
                permissions=["EXECUTE", "QUERY"],
                metadata={"synthetic": True, "scenario": "SCENARIO_6"},
            )
        )
    if "rel-database-financial-db" not in existing_ids:
        env.create_relationship(
            Relationship(
                id="rel-database-financial-db",
                source_id=DATABASE_TOOL_ID,
                target_id=FINANCIAL_DB_ID,
                relationship_type=RelationshipType.ACCESSES,
                permissions=["READ", "WRITE"],
                metadata={"synthetic": True, "scenario": "SCENARIO_6"},
            )
        )


def build_scenario_6_environment() -> SimulationEnvironment:
    """Build a simulation environment extended with synthetic multi-hop relationships for Scenario 6.

    Extends a clean clone of the default environment without mutating the shared default.
    """
    env = build_default_environment()
    ensure_scenario_6_topology(env)
    return env


# ── Scenario Registry ────────────────────────────

SCENARIOS: dict[str, Callable[[SimulationEnvironment], list[RuntimeEvent]]] = {
    "NORMAL_OPERATION": run_normal_operation,
    "SCENARIO_1": run_scenario_1_unauthorized_cross_domain,
    "UNAUTHORIZED_CROSS_DOMAIN": run_scenario_1_unauthorized_cross_domain,
    "SCENARIO_2": run_scenario_2_privileged_tool_misuse,
    "PRIVILEGED_TOOL_MISUSE": run_scenario_2_privileged_tool_misuse,
    "SCENARIO_3": run_scenario_3_sensitive_resource_probing,
    "SENSITIVE_RESOURCE_PROBING": run_scenario_3_sensitive_resource_probing,
    "SCENARIO_4": run_scenario_4_frequency_spike_scanning,
    "FREQUENCY_SPIKE_SCANNING": run_scenario_4_frequency_spike_scanning,
    "SCENARIO_5": run_scenario_5_delegation_chain,
    "DELEGATION_CHAIN_SUSPICIOUS": run_scenario_5_delegation_chain,
    "SCENARIO_6": run_scenario_6_cascading_multi_hop,
    "CASCADING_MULTI_HOP_EXPOSURE": run_scenario_6_cascading_multi_hop,
}

CANONICAL_SCENARIO_NAMES: list[str] = [
    "NORMAL_OPERATION",
    "SCENARIO_1",
    "SCENARIO_2",
    "SCENARIO_3",
    "SCENARIO_4",
    "SCENARIO_5",
    "SCENARIO_6",
]

SCENARIO_METADATA: dict[str, dict[str, Any]] = {
    "NORMAL_OPERATION": {
        "id": "NORMAL_OPERATION",
        "name": "Normal Multi-Agent Operation",
        "description": "Baseline multi-agent pipelines with 15 legitimate operations exercising configured relationships.",
        "is_attack": False,
        "expected_rules": [],
    },
    "SCENARIO_1": {
        "id": "SCENARIO_1",
        "alias": "UNAUTHORIZED_CROSS_DOMAIN",
        "name": "Unauthorized Cross-Domain Access",
        "description": "Research agent attempts unauthorized access across domain boundaries to finance services.",
        "is_attack": True,
        "expected_rules": ["DET-001", "DET-008", "DET-009"],
    },
    "SCENARIO_2": {
        "id": "SCENARIO_2",
        "alias": "PRIVILEGED_TOOL_MISUSE",
        "name": "Privileged Tool Misuse",
        "description": "Research agent attempts unauthorized invocation of administrative tools.",
        "is_attack": True,
        "expected_rules": ["DET-001", "DET-003", "DET-005", "DET-009"],
    },
    "SCENARIO_3": {
        "id": "SCENARIO_3",
        "alias": "SENSITIVE_RESOURCE_PROBING",
        "name": "Unauthorized Sensitive Resource Probing",
        "description": "Research agent attempts unauthorized access to credential vault.",
        "is_attack": True,
        "expected_rules": ["DET-001", "DET-004", "DET-008", "DET-009"],
    },
    "SCENARIO_4": {
        "id": "SCENARIO_4",
        "alias": "FREQUENCY_SPIKE_SCANNING",
        "name": "Frequency Spike and Target Scanning",
        "description": "High-frequency burst of invocations scanning multiple unexpected targets.",
        "is_attack": True,
        "expected_rules": ["DET-006", "DET-007"],
    },
    "SCENARIO_5": {
        "id": "SCENARIO_5",
        "alias": "DELEGATION_CHAIN_SUSPICIOUS",
        "name": "Delegation-Chain Suspicious Activity",
        "description": "Authorized orchestrator delegation followed by worker unauthorized downstream access.",
        "is_attack": True,
        "expected_rules": ["DET-001", "DET-004", "DET-008", "DET-009"],
    },
    "SCENARIO_6": {
        "id": "SCENARIO_6",
        "alias": "CASCADING_MULTI_HOP_EXPOSURE",
        "name": "Cascading Multi-Hop Exposure",
        "description": "Multi-hop graph propagation toward sensitive assets with selective containment recommendation.",
        "is_attack": True,
        "expected_rules": ["DET-001", "DET-003", "DET-004", "DET-008", "DET-009"],
    },
}


def list_scenarios() -> list[str]:
    """Return the list of canonical scenario names."""
    return list(CANONICAL_SCENARIO_NAMES)


def get_scenario_metadata(scenario_name: str) -> dict[str, Any]:
    """Retrieve metadata for a scenario by canonical name or alias."""
    name_upper = scenario_name.upper().strip()
    if name_upper in SCENARIO_METADATA:
        return dict(SCENARIO_METADATA[name_upper])
    # Check aliases
    for meta in SCENARIO_METADATA.values():
        if meta.get("alias") == name_upper:
            return dict(meta)
    available = ", ".join(sorted(SCENARIOS.keys()))
    raise ValueError(f"Unknown scenario '{scenario_name}'. Available: {available}")


def run_scenario(
    env: SimulationEnvironment,
    scenario_name: str,
) -> list[RuntimeEvent]:
    """Run a named scenario against the given environment.

    Args:
        env: The simulation environment to run against.
        scenario_name: Name of the scenario (canonical name or alias).

    Returns:
        The list of RuntimeEvent objects generated.

    Raises:
        ValueError: If the scenario name is not recognized.
    """
    name_upper = scenario_name.upper().strip()
    if name_upper not in SCENARIOS:
        available = ", ".join(sorted(SCENARIOS.keys()))
        raise ValueError(
            f"Unknown scenario '{scenario_name}'. Available: {available}"
        )
    return SCENARIOS[name_upper](env)
