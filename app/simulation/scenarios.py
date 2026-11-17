"""
CyberSentinel — Simulation Scenarios

Deterministic named scenarios that exercise the simulation environment.
Each scenario generates a predictable sequence of RuntimeEvent objects.

Scenarios do NOT perform threat detection, risk scoring, blast-radius
calculation, or containment decisions. They only produce runtime events.
"""

from typing import Callable
from app.simulation.environment import SimulationEnvironment
from app.simulation.setup import (
    PLANNER_ID, RESEARCH_ID, ANALYSIS_ID, FINANCE_ID,
    SEARCH_TOOL_ID, ANALYSIS_TOOL_ID,
    KNOWLEDGE_API_ID, FINANCE_API_ID, NOTIFICATION_ID,
    KNOWLEDGE_DB_ID, FINANCIAL_DB_ID,
)
from app.models.event import RuntimeEvent


def run_normal_operation(env: SimulationEnvironment) -> list[RuntimeEvent]:
    """NORMAL_OPERATION scenario.

    Simulates three legitimate workflows that exercise the normal topology:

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
        The list of RuntimeEvent objects generated during this scenario.
    """
    events_before = len(env.events)

    # ── Workflow 1: Research Pipeline ──────────────

    # Step 1: Planner delegates research task
    env.emit_event(
        PLANNER_ID, RESEARCH_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "research", "topic": "market analysis"},
        context={"workflow": "research_pipeline", "step": 1},
    )

    # Step 2: Research Agent invokes Search Tool
    env.emit_event(
        RESEARCH_ID, SEARCH_TOOL_ID, "INVOKE",
        permission="EXECUTE",
        parameters={"query": "market trends 2026", "max_results": 10},
        context={"workflow": "research_pipeline", "step": 2},
    )

    # Step 3: Search Tool accesses Knowledge API
    env.emit_event(
        SEARCH_TOOL_ID, KNOWLEDGE_API_ID, "READ",
        permission="READ",
        parameters={"endpoint": "/search", "query": "market trends 2026"},
        context={"workflow": "research_pipeline", "step": 3},
    )

    # Step 4: Knowledge API reads from Knowledge DB
    env.emit_event(
        KNOWLEDGE_API_ID, KNOWLEDGE_DB_ID, "READ",
        permission="READ",
        resource_id=KNOWLEDGE_DB_ID,
        parameters={"table": "documents", "filter": "market trends"},
        context={"workflow": "research_pipeline", "step": 4},
    )

    # Step 5: Research Agent reports result to Planner
    env.emit_event(
        RESEARCH_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"result": "research_complete", "documents_found": 15},
        context={"workflow": "research_pipeline", "step": 5},
    )

    # ── Workflow 2: Analysis Pipeline ─────────────

    # Step 6: Planner delegates analysis task
    env.emit_event(
        PLANNER_ID, ANALYSIS_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "analyze", "dataset": "market_data"},
        context={"workflow": "analysis_pipeline", "step": 1},
    )

    # Step 7: Analysis Agent invokes Analysis Tool
    env.emit_event(
        ANALYSIS_ID, ANALYSIS_TOOL_ID, "INVOKE",
        permission="EXECUTE",
        parameters={"operation": "statistical_analysis", "dataset": "market_data"},
        context={"workflow": "analysis_pipeline", "step": 2},
    )

    # Step 8: Analysis Agent reports result to Planner
    env.emit_event(
        ANALYSIS_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"result": "analysis_complete", "confidence": 0.92},
        context={"workflow": "analysis_pipeline", "step": 3},
    )

    # ── Workflow 3: Finance Pipeline ──────────────

    # Step 9: Planner delegates financial task
    env.emit_event(
        PLANNER_ID, FINANCE_ID, "MESSAGE",
        permission="DELEGATE",
        parameters={"task": "financial_report", "quarter": "Q1"},
        context={"workflow": "finance_pipeline", "step": 1},
    )

    # Step 10: Finance Agent reads via Finance API
    env.emit_event(
        FINANCE_ID, FINANCE_API_ID, "READ",
        permission="READ",
        parameters={"endpoint": "/reports", "quarter": "Q1"},
        context={"workflow": "finance_pipeline", "step": 2},
    )

    # Step 11: Finance API reads from Financial DB
    env.emit_event(
        FINANCE_API_ID, FINANCIAL_DB_ID, "READ",
        permission="READ",
        resource_id=FINANCIAL_DB_ID,
        parameters={"table": "transactions", "quarter": "Q1"},
        context={"workflow": "finance_pipeline", "step": 3},
    )

    # Step 12: Finance Agent writes via Finance API
    env.emit_event(
        FINANCE_ID, FINANCE_API_ID, "WRITE",
        permission="WRITE",
        parameters={"endpoint": "/reports", "action": "generate_summary"},
        context={"workflow": "finance_pipeline", "step": 4},
    )

    # Step 13: Finance API writes to Financial DB
    env.emit_event(
        FINANCE_API_ID, FINANCIAL_DB_ID, "WRITE",
        permission="WRITE",
        resource_id=FINANCIAL_DB_ID,
        parameters={"table": "reports", "action": "insert_summary"},
        context={"workflow": "finance_pipeline", "step": 5},
    )

    # Step 14: Finance Agent reports result to Planner
    env.emit_event(
        FINANCE_ID, PLANNER_ID, "MESSAGE",
        permission="MESSAGE",
        parameters={"result": "finance_report_complete", "quarter": "Q1"},
        context={"workflow": "finance_pipeline", "step": 6},
    )

    # ── Workflow 4: Notification ──────────────────

    # Step 15: Planner sends a notification
    env.emit_event(
        PLANNER_ID, NOTIFICATION_ID, "MESSAGE",
        parameters={"message": "All tasks completed successfully"},
        context={"workflow": "notification", "step": 1},
    )

    return env.events[events_before:]


# ── Scenario Registry ────────────────────────────

SCENARIOS: dict[str, Callable[[SimulationEnvironment], list[RuntimeEvent]]] = {
    "NORMAL_OPERATION": run_normal_operation,
}


def run_scenario(
    env: SimulationEnvironment,
    scenario_name: str,
) -> list[RuntimeEvent]:
    """Run a named scenario against the given environment.

    Args:
        env: The simulation environment to run against.
        scenario_name: Name of the scenario (e.g., "NORMAL_OPERATION").

    Returns:
        The list of RuntimeEvent objects generated.

    Raises:
        ValueError: If the scenario name is not recognized.
    """
    if scenario_name not in SCENARIOS:
        available = ", ".join(sorted(SCENARIOS.keys()))
        raise ValueError(
            f"Unknown scenario '{scenario_name}'. Available: {available}"
        )
    return SCENARIOS[scenario_name](env)
