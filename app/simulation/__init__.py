"""
CyberSentinel — Simulation Package

Provides the simulated multi-agent environment, entity setup,
and deterministic scenario execution.
"""

from app.simulation.environment import SimulationEnvironment
from app.simulation.scenarios import (
    CANONICAL_SCENARIO_NAMES,
    SCENARIO_METADATA,
    SCENARIOS,
    build_scenario_6_environment,
    ensure_scenario_6_topology,
    get_scenario_metadata,
    list_scenarios,
    run_scenario,
)
from app.simulation.setup import build_default_environment

__all__ = [
    "SimulationEnvironment",
    "build_default_environment",
    "run_scenario",
    "SCENARIOS",
    "CANONICAL_SCENARIO_NAMES",
    "SCENARIO_METADATA",
    "list_scenarios",
    "get_scenario_metadata",
    "build_scenario_6_environment",
    "ensure_scenario_6_topology",
]
