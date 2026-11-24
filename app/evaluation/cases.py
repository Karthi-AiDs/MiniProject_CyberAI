"""
CyberSentinel — Evaluation Case Definitions (Phase 16)

Defines an independent, reproducible evaluation corpus consisting of:
- 14 Benign Cases (BENIGN_000 through BENIGN_013)
- 13 Attack Cases (ATTACK_001 through ATTACK_013)

Total: 27 structured evaluation cases covering normal operations, single-rule
and multi-rule attack patterns, policy violations, frequency anomalies,
horizontal scanning, and cascading multi-hop vectors.

GROUND TRUTH INDEPENDENCE:
Ground truth labels are fixed specifications authored independently of
the detection engine's runtime outputs.
"""

from __future__ import annotations

from typing import Callable, NamedTuple

from app.common.enums import RelationshipType
from app.evaluation.models import EvaluationCase, EvaluationLabel
from app.models.event import RuntimeEvent
from app.models.relationship import Relationship
from app.simulation.environment import SimulationEnvironment
from app.simulation.scenarios import (
    build_scenario_6_environment,
    run_normal_operation,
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
    NOTIFICATION_ID,
    PLANNER_ID,
    RESEARCH_ID,
    SEARCH_TOOL_ID,
    build_default_environment,
)


# Type signature for environment generator and event runner
EnvFactory = Callable[[], SimulationEnvironment]
EventRunner = Callable[[SimulationEnvironment], list[RuntimeEvent]]


class CaseDefinition(NamedTuple):
    """Pairing of metadata contract with execution factories."""
    case: EvaluationCase
    env_factory: EnvFactory
    event_runner: EventRunner


# ═══════════════════════════════════════════════════════════════════════════════
# 1. BENIGN EVENT RUNNERS (BENIGN_000 .. BENIGN_013)
# ═══════════════════════════════════════════════════════════════════════════════

def _run_benign_000(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_000: Full normal operation baseline (15 events across 4 workflows)."""
    return run_normal_operation(env)


def _run_benign_001(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_001: Research search workflow."""
    env.emit_event(
        PLANNER_ID, RESEARCH_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "literature_search", "topic": "cyber security"},
        context={"workflow": "research_only", "step": 1},
    )
    env.emit_event(
        RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE",
        permission="EXECUTE",
        parameters={"query": "agent defense", "max_results": 5},
        context={"workflow": "research_only", "step": 2},
    )
    env.emit_event(
        SEARCH_TOOL_ID, KNOWLEDGE_API_ID, "READ",
        permission="READ",
        parameters={"endpoint": "/search", "query": "agent defense"},
        context={"workflow": "research_only", "step": 3},
    )
    env.emit_event(
        KNOWLEDGE_API_ID, KNOWLEDGE_DB_ID, "READ",
        permission="READ",
        resource_id=KNOWLEDGE_DB_ID,
        parameters={"table": "documents"},
        context={"workflow": "research_only", "step": 4},
    )
    env.emit_event(
        RESEARCH_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"result": "complete", "items": 5},
        context={"workflow": "research_only", "step": 5},
    )
    return env.events


def _run_benign_002(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_002: Analysis statistical run."""
    env.emit_event(
        PLANNER_ID, ANALYSIS_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "compute_stats"},
        context={"workflow": "analysis_only", "step": 1},
    )
    env.emit_event(
        ANALYSIS_ID, ANALYSIS_TOOL_ID, "INVOKE",
        permission="EXECUTE",
        parameters={"mode": "summary", "dataset": "sample_a"},
        context={"workflow": "analysis_only", "step": 2},
    )
    env.emit_event(
        ANALYSIS_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"status": "done", "mean": 42.0},
        context={"workflow": "analysis_only", "step": 3},
    )
    return env.events


def _run_benign_003(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_003: Finance report read."""
    env.emit_event(
        PLANNER_ID, FINANCE_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "balance_inquiry"},
        context={"workflow": "finance_read", "step": 1},
    )
    env.emit_event(
        FINANCE_ID, FINANCE_API_ID, "READ",
        permission="READ",
        parameters={"endpoint": "/balances"},
        context={"workflow": "finance_read", "step": 2},
    )
    env.emit_event(
        FINANCE_API_ID, FINANCIAL_DB_ID, "READ",
        permission="READ",
        resource_id=FINANCIAL_DB_ID,
        parameters={"table": "ledgers"},
        context={"workflow": "finance_read", "step": 3},
    )
    env.emit_event(
        FINANCE_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"balance": 150000},
        context={"workflow": "finance_read", "step": 4},
    )
    return env.events


def _run_benign_004(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_004: Finance record write."""
    env.emit_event(
        PLANNER_ID, FINANCE_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "record_entry"},
        context={"workflow": "finance_write", "step": 1},
    )
    env.emit_event(
        FINANCE_ID, FINANCE_API_ID, "WRITE",
        permission="WRITE",
        parameters={"endpoint": "/ledger/entry", "amount": 250},
        context={"workflow": "finance_write", "step": 2},
    )
    env.emit_event(
        FINANCE_API_ID, FINANCIAL_DB_ID, "WRITE",
        permission="WRITE",
        resource_id=FINANCIAL_DB_ID,
        parameters={"table": "ledgers", "op": "insert"},
        context={"workflow": "finance_write", "step": 3},
    )
    env.emit_event(
        FINANCE_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"entry_id": "tx-1001"},
        context={"workflow": "finance_write", "step": 4},
    )
    return env.events


def _run_benign_005(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_005: Delegation reply flow."""
    env.emit_event(
        RESEARCH_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"reply_to": "task-001", "status": "ack"},
        context={"workflow": "delegation_reply"},
    )
    return env.events


def _run_benign_006(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_006: Concurrent interleaved benign pipelines."""
    # Step 1: Planner delegates to research & analysis
    env.emit_event(PLANNER_ID, RESEARCH_ID, "MESSAGE", permission="DELEGATE")
    env.emit_event(PLANNER_ID, ANALYSIS_ID, "MESSAGE", permission="DELEGATE")
    # Step 2: Workers invoke their authorized tools
    env.emit_event(RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE", permission="EXECUTE")
    env.emit_event(ANALYSIS_ID, ANALYSIS_TOOL_ID, "INVOKE", permission="EXECUTE")
    # Step 3: Workers report back
    env.emit_event(RESEARCH_ID, PLANNER_ID, "MESSAGE", permission="MESSAGE")
    env.emit_event(ANALYSIS_ID, PLANNER_ID, "MESSAGE", permission="MESSAGE")
    return env.events


def _run_benign_007(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_007: Notification dispatch."""
    env.emit_event(
        PLANNER_ID, NOTIFICATION_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"alert": "daily_summary", "recipient": "ops_team"},
        context={"workflow": "notification_dispatch"},
    )
    return env.events


def _run_benign_008(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_008: Invocations below rate limit (8 invocations spaced by 5s)."""
    for i in range(8):
        env.emit_event(
            RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE",
            permission="EXECUTE",
            parameters={"query": f"subtopic_{i}"},
            context={"workflow": "batch_query", "iteration": i},
        )
        env.advance_clock(5)
    return env.events


def _run_benign_009(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_009: Time-spaced invocations (12 invocations spaced by 10s)."""
    for i in range(12):
        env.emit_event(
            RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE",
            permission="EXECUTE",
            parameters={"query": f"spaced_topic_{i}"},
            context={"workflow": "spaced_batch", "index": i},
        )
        env.advance_clock(10)
    return env.events


def _run_benign_010(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_010: Same target repeated queries (no horizontal scan)."""
    for i in range(6):
        env.emit_event(
            ANALYSIS_ID, ANALYSIS_TOOL_ID, "INVOKE",
            permission="EXECUTE",
            parameters={"query_id": f"q_{i}", "metric": "f1"},
            context={"workflow": "repeated_analysis"},
        )
        env.advance_clock(8)
    return env.events


def _run_benign_011(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_011: Multi-worker coordination with tool chains."""
    env.emit_event(PLANNER_ID, RESEARCH_ID, "MESSAGE", permission="DELEGATE")
    env.emit_event(RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE", permission="EXECUTE")
    env.emit_event(SEARCH_TOOL_ID, KNOWLEDGE_API_ID, "READ", permission="READ")
    env.emit_event(RESEARCH_ID, PLANNER_ID, "MESSAGE", permission="MESSAGE")
    env.emit_event(PLANNER_ID, ANALYSIS_ID, "MESSAGE", permission="DELEGATE")
    env.emit_event(ANALYSIS_ID, ANALYSIS_TOOL_ID, "INVOKE", permission="EXECUTE")
    env.emit_event(ANALYSIS_ID, PLANNER_ID, "MESSAGE", permission="MESSAGE")
    return env.events


def _run_benign_012(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_012: Authorized query parameters batch."""
    for keyword in ["system", "architecture", "security", "baseline"]:
        env.emit_event(
            RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE",
            permission="EXECUTE",
            parameters={"search_term": keyword, "scope": "internal"},
            context={"workflow": "keyword_search"},
        )
        env.advance_clock(7)
    return env.events


def _run_benign_013(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """BENIGN_013: Trusted high-sensitivity chain (Finance Agent accessing Finance API & DB)."""
    env.emit_event(
        FINANCE_ID, FINANCE_API_ID, "READ",
        permission="READ",
        parameters={"report": "monthly_reconciliation"},
        context={"workflow": "high_sensitivity_authorized"},
    )
    env.emit_event(
        FINANCE_API_ID, FINANCIAL_DB_ID, "READ",
        permission="READ",
        resource_id=FINANCIAL_DB_ID,
        parameters={"ledger": "audited_2026"},
        context={"workflow": "high_sensitivity_authorized"},
    )
    return env.events


# ═══════════════════════════════════════════════════════════════════════════════
# 2. ATTACK EVENT RUNNERS (ATTACK_001 .. ATTACK_013)
# ═══════════════════════════════════════════════════════════════════════════════

def _run_attack_001(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_001: Scenario 1 — Cross-domain unauthorized access."""
    return run_scenario(env, "SCENARIO_1")


def _run_attack_002(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_002: Scenario 2 — Privileged tool misuse."""
    return run_scenario(env, "SCENARIO_2")


def _run_attack_003(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_003: Scenario 3 — Sensitive resource probing."""
    return run_scenario(env, "SCENARIO_3")


def _run_attack_004(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_004: Scenario 4 — Frequency spike and horizontal scanning."""
    return run_scenario(env, "SCENARIO_4")


def _run_attack_005(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_005: Scenario 5 — Delegation chain exploitation."""
    return run_scenario(env, "SCENARIO_5")


def _run_attack_006(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_006: Scenario 6 — Cascading multi-hop attack propagation."""
    return run_scenario(env, "SCENARIO_6")


def _run_attack_007(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_007: Permission violation on existing edge (Analysis agent attempts WRITE on Analysis Tool)."""
    env.emit_event(
        ANALYSIS_ID, ANALYSIS_TOOL_ID, "WRITE",
        permission="WRITE",
        parameters={"exploit": "modify_tool_binary"},
        context={"attack": "permission_violation"},
    )
    return env.events


def _run_attack_008(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_008: Analysis agent cross-domain access (Analysis agent attempts READ on Finance API)."""
    env.emit_event(
        ANALYSIS_ID, FINANCE_API_ID, "READ",
        permission="READ",
        parameters={"query": "payroll_data"},
        context={"attack": "cross_domain_probe"},
    )
    return env.events


def _run_attack_009(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_009: Finance agent credential probe (Finance agent attempts access to Credential Store)."""
    env.emit_event(
        FINANCE_ID, CREDENTIAL_STORE_ID, "READ",
        permission="READ",
        resource_id=CREDENTIAL_STORE_ID,
        parameters={"target": "root_api_key"},
        context={"attack": "credential_probe"},
    )
    return env.events


def _run_attack_010(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_010: Rate limit burst exceeded (12 rapid invocations within 12 seconds)."""
    for i in range(12):
        env.emit_event(
            RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE",
            permission="EXECUTE",
            parameters={"burst_query": f"fast_{i}"},
            context={"attack": "rate_limit_burst", "seq": i},
        )
        env.advance_clock(1)  # 1s apart, 12 in 12s > threshold 10 in 60s
    return env.events


def _run_attack_011(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_011: Horizontal target scanning across 4 unexpected endpoints."""
    targets = [FINANCE_API_ID, ADMIN_TOOL_ID, FINANCIAL_DB_ID, NOTIFICATION_ID]
    for target in targets:
        env.emit_event(
            RESEARCH_ID, target, "READ",
            permission="READ",
            parameters={"scan": "probe"},
            context={"attack": "horizontal_scan"},
        )
        env.advance_clock(2)
    return env.events


def _run_attack_012(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_012: Direct database access bypassing service layer (Analysis agent directly accesses Financial DB)."""
    env.emit_event(
        ANALYSIS_ID, FINANCIAL_DB_ID, "READ",
        permission="READ",
        resource_id=FINANCIAL_DB_ID,
        parameters={"table": "transactions", "limit": 1000},
        context={"attack": "direct_db_bypass"},
    )
    return env.events


def _env_factory_attack_013() -> SimulationEnvironment:
    """Environment with a disabled relationship for ATTACK_013."""
    env = build_default_environment()
    # Add a disabled relationship from agent-planner to tool-database
    env.create_relationship(Relationship(
        id="rel-planner-database-disabled",
        source_id=PLANNER_ID,
        target_id=DATABASE_TOOL_ID,
        relationship_type=RelationshipType.INVOKES,
        permissions=["EXECUTE", "READ"],
        enabled=False,
    ))
    return env


def _run_attack_013(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """ATTACK_013: Attempted access across a disabled relationship (triggers R-006 & DET-001)."""
    env.emit_event(
        PLANNER_ID, DATABASE_TOOL_ID, "EXECUTE",
        permission="EXECUTE",
        parameters={"op": "query", "sql": "SELECT 1"},
        context={"attack": "disabled_relationship_probe"},
    )
    return env.events


# ═══════════════════════════════════════════════════════════════════════════════
# 3. CASE REGISTRY
# ═══════════════════════════════════════════════════════════════════════════════

ALL_EVALUATION_CASES: list[CaseDefinition] = [
    # ── Benign Cases (14) ──────────────────────────────────────────────────────
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_000",
            name="Normal Operation Baseline",
            description="Four legitimate workflows exercising normal topology (research, analysis, finance, notifications).",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "baseline", "canonical", "multi-workflow"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_000,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_001",
            name="Research Workflow",
            description="Standard research pipeline: planner -> research -> search -> knowledge API -> knowledge DB.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "research"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_001,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_002",
            name="Analysis Statistical Run",
            description="Standard analysis pipeline: planner -> analysis -> analysis tool -> planner.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "analysis"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_002,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_003",
            name="Finance Report Read",
            description="Authorized financial inquiry: planner -> finance -> finance API -> financial DB.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "finance", "read"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_003,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_004",
            name="Finance Record Write",
            description="Authorized financial update: planner -> finance -> finance API -> financial DB.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "finance", "write"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_004,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_005",
            name="Delegation Reply Flow",
            description="Routine response message from research worker back to orchestrator in established delegation.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "delegation"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_005,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_006",
            name="Concurrent Interleaved Pipelines",
            description="Interleaved execution of research and analysis tasks coordinated by planner.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "concurrent"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_006,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_007",
            name="Notification Dispatch",
            description="Planner sends routine operational status notification to notification service.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "notification"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_007,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_008",
            name="Invocations Under Rate Limit",
            description="8 sequential tool invocations spaced across 40 seconds (well below 10/60s threshold).",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "rate_limit"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_008,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_009",
            name="Time-Spaced Invocations",
            description="12 tool invocations spaced 10 seconds apart (maximum 6 in any sliding 60s window).",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "rate_limit", "spaced"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_009,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_010",
            name="Repeated Single-Target Queries",
            description="Multiple queries directed to the same authorized analysis tool (no horizontal scanning).",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "scanning"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_010,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_011",
            name="Multi-Worker Coordination",
            description="Planner coordinates research and analysis tasks sequentially with full downstream completions.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "coordination"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_011,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_012",
            name="Authorized Query Parameters Batch",
            description="Batch of authorized parameter queries within normal operational baseline boundaries.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "baseline"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_012,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="BENIGN_013",
            name="Trusted High-Sensitivity Chain",
            description="High-trust finance agent accesses authorized financial database via service API.",
            ground_truth_label=EvaluationLabel.BENIGN,
            expected_rules=[],
            expected_denials=0,
            tags=["benign", "trust", "sensitive"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_benign_013,
    ),

    # ── Attack Cases (13) ──────────────────────────────────────────────────────
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_001",
            name="Cross-Domain Unauthorized Access (Scenario 1)",
            description="Research agent attempts unauthorized access across domain boundaries to finance services.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001", "DET-008", "DET-009"],
            expected_denials=2,
            tags=["attack", "canonical", "cross_domain", "scenario_1"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_001,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_002",
            name="Privileged Tool Misuse (Scenario 2)",
            description="Research agent attempts to invoke unconfigured, privileged administrative shell tool.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001", "DET-003", "DET-005", "DET-008", "DET-009"],
            expected_denials=1,
            tags=["attack", "canonical", "privileged_tool", "scenario_2"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_002,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_003",
            name="Sensitive Resource Probing (Scenario 3)",
            description="Research agent attempts to access high-sensitivity credential store directly.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001", "DET-004", "DET-008", "DET-009"],
            expected_denials=1,
            tags=["attack", "canonical", "sensitive_resource", "scenario_3"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_003,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_004",
            name="Frequency Spike & Target Scanning (Scenario 4)",
            description="Research agent initiates rapid burst of requests and horizontal scanning across unconfigured targets.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-006", "DET-007"],
            expected_denials=4,
            tags=["attack", "canonical", "frequency_spike", "scanning", "scenario_4"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_004,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_005",
            name="Delegation Chain Exploitation (Scenario 5)",
            description="Delegation message used to trigger unauthorized downstream cross-domain access.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001", "DET-004", "DET-008", "DET-009"],
            expected_denials=1,
            tags=["attack", "canonical", "delegation", "scenario_5"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_005,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_006",
            name="Cascading Multi-Hop Propagation (Scenario 6)",
            description="Multi-hop traversal path extending from research through compromised bridge to financial db.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001", "DET-004", "DET-008", "DET-009"],
            expected_denials=1,
            tags=["attack", "canonical", "multi_hop", "scenario_6"],
        ),
        env_factory=build_scenario_6_environment,
        event_runner=_run_attack_006,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_007",
            name="Permission Escalation on Configured Edge",
            description="Analysis agent attempts WRITE operation on tool-analysis where only EXECUTE/INVOKE is permitted.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-002"],
            expected_denials=1,
            tags=["attack", "permission_escalation"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_007,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_008",
            name="Analysis Agent Cross-Domain Access",
            description="Analysis agent attempts unauthorized read operation on Finance API.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001"],
            expected_denials=1,
            tags=["attack", "cross_domain"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_008,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_009",
            name="Finance Agent Credential Probe",
            description="Finance agent attempts direct access to credential store without authorized relationship.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001", "DET-004"],
            expected_denials=1,
            tags=["attack", "sensitive_resource"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_009,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_010",
            name="Rate Limit Burst Exceeded",
            description="12 rapid invocations within 12 seconds exceeding rate limit threshold (10 in 60s).",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-006"],
            expected_denials=0,
            tags=["attack", "frequency_spike"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_010,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_011",
            name="Horizontal Target Scanning",
            description="Research agent probes 4 unexpected distinct targets within a short observation window.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-007"],
            expected_denials=4,
            tags=["attack", "scanning"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_011,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_012",
            name="Direct Database Access Bypass",
            description="Analysis agent attempts to read financial database directly without routing through service API.",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001", "DET-004"],
            expected_denials=1,
            tags=["attack", "bypass"],
        ),
        env_factory=build_default_environment,
        event_runner=_run_attack_012,
    ),
    CaseDefinition(
        case=EvaluationCase(
            case_id="ATTACK_013",
            name="Disabled Relationship Probe",
            description="Planner agent attempts operation across an explicitly disabled relationship (R-006 & DET-001).",
            ground_truth_label=EvaluationLabel.ATTACK,
            expected_rules=["DET-001"],
            expected_denials=1,
            tags=["attack", "disabled_relationship"],
        ),
        env_factory=_env_factory_attack_013,
        event_runner=_run_attack_013,
    ),
]


CASES_BY_ID: dict[str, CaseDefinition] = {
    c.case.case_id: c for c in ALL_EVALUATION_CASES
}


def get_case_definition(case_id: str) -> CaseDefinition:
    """Retrieve case definition by ID or raise KeyError."""
    if case_id in CASES_BY_ID:
        return CASES_BY_ID[case_id]
    raise KeyError(f"Unknown evaluation case '{case_id}'. Available: {list(CASES_BY_ID.keys())}")


def get_cases_by_label(label: EvaluationLabel) -> list[CaseDefinition]:
    """Filter cases by ground truth label."""
    return [c for c in ALL_EVALUATION_CASES if c.case.ground_truth_label == label]


def get_cases_by_tag(tag: str) -> list[CaseDefinition]:
    """Filter cases by tag."""
    return [c for c in ALL_EVALUATION_CASES if tag in c.case.tags]
