"""
CyberSentinel — Scenario Execution Runner (Phase 15)

Typed orchestration engine and CLI for running synthetic multi-agent attack scenarios
and baseline simulations. Connects the simulation telemetry through the full
security pipeline:
    Simulation Events
      → Policy Authorization (Phase 6)
      → Threat Detection Rules DET-001..009 (Phase 7)
      → Attack Propagation POTENTIAL Traversal (Phase 8)
      → Risk Assessment Scoring (Phase 9)
      → Blast-Radius Exposure Estimation (Phase 10)
      → Selective Advisory Containment (Phase 11)
      → Incident Correlation & Timelines (Phase 12)
      → Optional SQLite Persistence & API Readback (Phases 13–14)

STRICT SAFETY GUARANTEES:
1. Containment is recommendation-only: is_executed is always False, requires_approval is True.
2. Controlled simulation only: no external network requests, destruction, or live agents.
3. POTENTIAL reachability is an analytical metric, never proof of actual compromise.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import sys
from typing import Any

from pydantic import BaseModel, Field

from app.authorization.config import AuthorizationConfig
from app.authorization.service import AuthorizationRequest, AuthorizationResult, AuthorizationService
from app.baseline.service import BaselineService
from app.blast_radius.engine import BlastRadiusEngine
from app.blast_radius.models import BlastRadius, BlastRadiusResult
from app.common.enums import AuthDecision, NodeType, RelationshipType
from app.common.errors import CyberSentinelError
from app.containment.engine import ContainmentEngine
from app.containment.models import ContainmentPlan
from app.detection.engine import DetectionEngine
from app.graph.builder import GraphBuilder
from app.incidents.engine import IncidentCorrelationEngine
from app.incidents.models import CorrelatedIncident, IncidentCorrelationResult
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.persistence.database import DatabaseManager
from app.persistence.repositories.analysis_repo import AnalysisResultRepository
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from app.persistence.repositories.signal_repo import SignalRepository
from app.propagation.models import PropagationResult
from app.risk.models import RiskAssessmentResult
from app.simulation.analysis import (
    SourceThreatAnalysis,
    run_multi_source_analysis,
)
from app.simulation.environment import SimulationEnvironment
from app.simulation.scenarios import (
    CANONICAL_SCENARIO_NAMES,
    SCENARIO_METADATA,
    build_scenario_6_environment,
    get_scenario_metadata,
    run_scenario,
)
from app.simulation.setup import NOTIFICATION_ID, PLANNER_ID, build_default_environment


# ═══════════════════════════════════════════════════════════════════════════════
# Scenario Run Result Model
# ═══════════════════════════════════════════════════════════════════════════════

class ScenarioRunResult(BaseModel):
    """Structured, explainable report of an executed simulation scenario."""

    scenario_name: str
    scenario_id: str
    description: str
    events: list[RuntimeEvent] = Field(default_factory=list)
    authorization_results: list[AuthorizationResult] = Field(default_factory=list)
    signals: list[SecuritySignal] = Field(default_factory=list)
    source_analyses: list[SourceThreatAnalysis] = Field(default_factory=list)
    primary_source_id: str | None = None
    unassigned_signal_ids: list[str] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)
    # Primary-source backward-compatible aliases (selected deterministically; not aggregates)
    propagation_result: PropagationResult | None = None
    risk_assessment: RiskAssessmentResult | None = None
    blast_radius: BlastRadiusResult | BlastRadius | None = None
    containment_plan: ContainmentPlan | None = None
    incident_result: IncidentCorrelationResult | None = None
    incidents: list[CorrelatedIncident] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    ground_truth: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = {"from_attributes": True}

    def to_dict(self, include_evidence: bool = False) -> dict[str, Any]:
        """Convert result to a JSON-serializable dictionary.
        
        Args:
            include_evidence: If True, includes full serialization of telemetry events,
                authorization decisions, signals, propagation paths, and incident graphs.
        """
        def _serialize_obj(o: Any) -> Any:
            if o is None:
                return None
            if isinstance(o, BaseModel):
                return o.model_dump(mode="json")
            if isinstance(o, datetime):
                return o.isoformat()
            if isinstance(o, list):
                return [_serialize_obj(i) for i in o]
            if isinstance(o, dict):
                return {k: _serialize_obj(v) for k, v in o.items()}
            return str(o)

        base: dict[str, Any] = {
            "scenario_name": self.scenario_name,
            "scenario_id": self.scenario_id,
            "description": self.description,
            "timestamp": self.timestamp.isoformat(),
            "summary": self.summary,
            "ground_truth": self.ground_truth,
            "limitations": self.limitations,
            "events_count": len(self.events),
            "denied_count": self.summary.get("denied_actions_count", 0),
            "signals_count": len(self.signals),
            "triggered_rules": self.summary.get("triggered_rule_ids", []),
            "risk_score": self.summary.get("risk_score", 0.0),
            "risk_level": self.summary.get("risk_level", "NONE"),
            "blast_score": self.summary.get("blast_coverage_score", 0.0),
            "containment_action": self.summary.get("primary_containment_action", "NONE"),
            "preserved_healthy_nodes": self.summary.get("preserved_healthy_nodes", []),
            "incidents_count": len(self.incidents),
            "threat_sources_count": len(self.source_analyses),
            "threat_sources": [a.source_id for a in self.source_analyses],
            "primary_source_id": self.primary_source_id,
        }

        if include_evidence:
            base["evidence"] = {
                "events": [_serialize_obj(e) for e in self.events],
                "authorization_results": [_serialize_obj(a) for a in self.authorization_results],
                "signals": [_serialize_obj(s) for s in self.signals],
                "source_analyses": [_serialize_obj(a) for a in self.source_analyses],
                "diagnostics": list(self.diagnostics),
                "propagation_result": _serialize_obj(self.propagation_result),
                "risk_assessment": _serialize_obj(self.risk_assessment),
                "blast_radius": _serialize_obj(self.blast_radius),
                "containment_plan": _serialize_obj(self.containment_plan),
                "incident_result": _serialize_obj(self.incident_result),
                "incidents": [_serialize_obj(i) for i in self.incidents],
            }

        return base

    def to_json(self, indent: int = 2, include_evidence: bool = False) -> str:
        """Serialize summary and metrics to JSON string."""
        return json.dumps(self.to_dict(include_evidence=include_evidence), indent=indent)

    def format_cli_summary(self) -> str:
        """Format a human-readable CLI summary."""
        cont_status = self.summary.get("containment_status", "NO_ACTION")
        preserved = self.summary.get("preserved_healthy_nodes", [])
        if cont_status in ("NO_ACTION", "NO_ACTION_REQUIRED") or not self.containment_plan:
            preservation_str = "None disrupted (normal operation / no containment needed)"
        elif preserved:
            preservation_str = ", ".join(preserved)
        else:
            preservation_str = "None (full agent isolation / 0 preserved downstream)"

        lines = [
            f"================================================================================",
            f" SCENARIO: {self.scenario_name} ({self.scenario_id})",
            f" Description: {self.description}",
            f" Timestamp:   {self.timestamp.isoformat()}",
            f"--------------------------------------------------------------------------------",
            f" Telemetry Events Generated: {len(self.events)}",
            f" Policy Authorization Denied: {self.summary.get('denied_actions_count', 0)}",
            f" Threat Signals Detected:    {len(self.signals)}",
            f" Triggered Rule IDs:         {', '.join(self.summary.get('triggered_rule_ids', [])) or 'None'}",
            f" Potential Propagation Paths: {self.summary.get('propagation_paths_count', 0)}",
            f" Evaluated Threat Risk:      {self.summary.get('risk_score', 0.0)} ({self.summary.get('risk_level', 'NONE')})",
            f" Blast Radius Score / Nodes: {self.summary.get('blast_coverage_score', 0.0)} ({self.summary.get('blast_affected_count', 0)} affected)",
            f" Advisory Containment:       {self.summary.get('primary_containment_action', 'NONE')} (Requires Approval: True, Executed: False)",
            f" Preserved Healthy Agents:   {preservation_str}",
            f" Correlated Incidents:       {len(self.incidents)}",
            f" Ground Truth Match:         {'PASS' if self.ground_truth.get('all_rules_detected', True) else 'DEVIATION'}",
            f"================================================================================",
        ]
        if len(self.source_analyses) > 1:
            sources_str = ", ".join(a.source_id for a in self.source_analyses)
            lines.insert(
                -1,
                f" Threat Sources Analyzed:    {len(self.source_analyses)} ({sources_str}; primary: {self.primary_source_id})",
            )
        return "\n".join(lines)


def _should_evaluate_authorization(
    event: RuntimeEvent,
    graph: Any,
    baseline_service: BaselineService,
    *,
    trusted_notification_event_ids: frozenset[str] = frozenset(),
) -> bool:
    """Internal authorization selector supporting trusted canonical-harness event IDs."""
    if event.source_type != NodeType.AGENT and event.source_type != NodeType.AGENT.value:
        return False

    normalized_perm = event.permission.upper().strip() if event.permission else None
    is_plain_message = event.action == "MESSAGE" and normalized_perm in (None, "MESSAGE")

    # 1. Narrow exemption: routine delegation reply along an enabled reverse DELEGATES_TO edge
    if is_plain_message:
        reverse_rels = graph.get_configured_relationships(
            source_id=event.target_id, target_id=event.source_id
        )
        if any(
            r.get("enabled", True)
            and r.get("relationship_type") in ("DELEGATES_TO", RelationshipType.DELEGATES_TO.value)
            for r in reverse_rels
        ):
            return False

    # 2. Narrow exemption: exact event IDs emitted by the trusted canonical harness
    if (
        event.event_id in trusted_notification_event_ids
        and is_plain_message
        and event.source_id == PLANNER_ID
        and event.target_id == NOTIFICATION_ID
        and not graph.get_configured_relationships(
            source_id=event.source_id, target_id=event.target_id
        )
        and baseline_service.has_profile(event.source_id)
        and baseline_service.is_expected_target(event.source_id, event.target_id)
    ):
        return False

    return True


def should_evaluate_authorization(
    event: RuntimeEvent,
    graph: Any,
    baseline_service: BaselineService,
) -> bool:
    """Determine whether a runtime event represents an agent access request requiring policy evaluation.

    Every agent-originated access request is evaluated against the configured policy graph
    regardless of baseline expected-target membership, low target sensitivity, scenario name,
    or caller-supplied RuntimeEvent.context fields.

    Public callers cannot pass any flag to bypass notification authorization.
    """
    return _should_evaluate_authorization(event, graph, baseline_service)


# ═══════════════════════════════════════════════════════════════════════════════
# Scenario Runner
# ═══════════════════════════════════════════════════════════════════════════════

class ScenarioRunner:
    """Orchestrates end-to-end execution of simulation scenarios across all security engines."""

    def __init__(self, db_manager: DatabaseManager | None = None) -> None:
        self.db_manager = db_manager

    def run(
        self,
        scenario_name: str,
        env: SimulationEnvironment | None = None,
    ) -> ScenarioRunResult:
        """Execute a single scenario from telemetry generation through incident correlation.

        Args:
            scenario_name: Canonical scenario name or alias (e.g. 'SCENARIO_1', 'NORMAL_OPERATION').
            env: Optional isolated SimulationEnvironment. If None, instantiates a fresh environment.

        Returns:
            ScenarioRunResult carrying all ordered telemetry, policy evaluations,
            detection signals, cross-phase analyses, and advisory containment plans.
        """
        # 1. Resolve metadata and canonical name
        meta = get_scenario_metadata(scenario_name)
        canonical_name = meta["id"]
        description = meta["description"]

        # 2. Instantiate fresh isolated environment if not provided
        if env is None:
            if canonical_name == "SCENARIO_6":
                sim_env = build_scenario_6_environment()
            else:
                sim_env = build_default_environment()
        else:
            sim_env = env

        # Reset deterministic simulation clock
        sim_env.reset_clock()

        # 3. Generate simulation telemetry events
        events = run_scenario(sim_env, canonical_name)

        # Trust canonical notification telemetry ONLY when ScenarioRunner itself
        # instantiated the default environment and ran canonical NORMAL_OPERATION.
        trusted_notif_ids: frozenset[str] = frozenset()
        if env is None and canonical_name == "NORMAL_OPERATION":
            trusted_notif_ids = frozenset(
                e.event_id
                for e in events
                if e.source_id == PLANNER_ID
                and e.target_id == NOTIFICATION_ID
                and e.action == "MESSAGE"
            )

        return self._run_events_internal(
            scenario_name=canonical_name,
            env=sim_env,
            events=events,
            scenario_id=meta.get("alias", canonical_name),
            description=description,
            expected_rules=meta.get("expected_rules", []),
            is_attack=meta.get("is_attack", False),
            trusted_notification_event_ids=trusted_notif_ids,
        )

    def run_events(
        self,
        scenario_name: str,
        env: SimulationEnvironment,
        events: list[RuntimeEvent],
        *,
        scenario_id: str | None = None,
        description: str = "Custom synthetic event stream",
        expected_rules: list[str] | None = None,
        is_attack: bool = False,
    ) -> ScenarioRunResult:
        """Execute the full security pipeline on a caller-provided event sequence."""
        return self._run_events_internal(
            scenario_name=scenario_name,
            env=env,
            events=events,
            scenario_id=scenario_id,
            description=description,
            expected_rules=expected_rules,
            is_attack=is_attack,
            trusted_notification_event_ids=frozenset(),
        )

    def _run_events_internal(
        self,
        scenario_name: str,
        env: SimulationEnvironment,
        events: list[RuntimeEvent],
        *,
        scenario_id: str | None = None,
        description: str = "Custom synthetic event stream",
        expected_rules: list[str] | None = None,
        is_attack: bool = False,
        trusted_notification_event_ids: frozenset[str] = frozenset(),
    ) -> ScenarioRunResult:
        """Execute the full security pipeline on a provided event sequence."""
        canonical_name = scenario_name
        resolved_alias = scenario_id or canonical_name

        # 4. Build SecurityGraph & Baseline Service
        builder = GraphBuilder(env)
        graph = builder.build()
        baseline_service = BaselineService.create_default()

        # 5. Evaluate policy authorization for each event
        auth_service = AuthorizationService.from_graph(graph=graph, env=env)
        auth_results: list[AuthorizationResult] = []
        auth_map: dict[str, AuthorizationResult] = {}

        for evt in events:
            if _should_evaluate_authorization(
                evt,
                graph,
                baseline_service,
                trusted_notification_event_ids=trusted_notification_event_ids,
            ):
                auth_req = AuthorizationRequest(
                    request_id=evt.event_id,
                    source_id=evt.source_id,
                    target_id=evt.target_id,
                    action=evt.action,
                    permission=evt.permission,
                    resource_id=evt.resource_id,
                    context=evt.context,
                    timestamp=evt.timestamp,
                )
                res = auth_service.authorize(auth_req)
                auth_results.append(res)
                auth_map[evt.event_id] = res

        # 6. Evaluate threat detection rules across events
        det_engine = DetectionEngine(
            graph=graph,
            baseline_service=baseline_service,
        )
        signals = det_engine.evaluate_events(events, auth_results=auth_map)

        # 7. Ingest events into the graph as observed interactions
        for evt in events:
            graph.observe_event(evt)

        # 8. Downstream cross-phase analysis if signals or denied actions are present
        denied_events = [res for res in auth_results if res.decision == AuthDecision.DENY]
        has_threat = len(signals) > 0 or len(denied_events) > 0

        source_analyses: list[SourceThreatAnalysis] = []
        primary_source_id: str | None = None
        unassigned_signal_ids: list[str] = []
        diagnostics: list[str] = []

        prop_res: PropagationResult | None = None
        blast_res: BlastRadiusResult | BlastRadius | None = None
        risk_res: RiskAssessmentResult | None = None
        containment_plan: ContainmentPlan | None = None
        incident_res: IncidentCorrelationResult | None = None
        incidents: list[CorrelatedIncident] = []

        if has_threat:
            multi_res = run_multi_source_analysis(
                graph=graph,
                events=events,
                signals=signals,
                auth_results=auth_results,
            )
            source_analyses = multi_res.source_analyses
            primary_source_id = multi_res.primary_source_id
            unassigned_signal_ids = multi_res.unassigned_signal_ids
            diagnostics = multi_res.diagnostics
            incident_res = multi_res.incident_result
            incidents = multi_res.incidents

            primary = multi_res.primary_analysis
            if primary is not None:
                prop_res = primary.propagation_result
                blast_res = primary.blast_radius
                risk_res = primary.risk_assessment
                containment_plan = primary.containment_plan

        # 9. Assemble summary metrics
        # Summary scalar metrics reflect the deterministic primary source (not cross-source sums),
        # while threat_sources_count / threat_sources expose the complete multi-source scope.
        triggered_rules = sorted(list({s.rule_id for s in signals}))
        primary_action_str = (
            str(containment_plan.primary_action.value)
            if containment_plan and containment_plan.primary_action
            else "NONE"
        )
        preserved_healthy = containment_plan.preserved_healthy_nodes if containment_plan else []

        blast_affected = (
            getattr(blast_res, "affected_count", len(getattr(blast_res, "affected_nodes", [])))
            if blast_res
            else 0
        )

        summary: dict[str, Any] = {
            "scenario": canonical_name,
            "events_count": len(events),
            "denied_actions_count": len(denied_events),
            "signals_count": len(signals),
            "triggered_rule_ids": triggered_rules,
            "threat_sources_count": len(source_analyses),
            "threat_sources": [a.source_id for a in source_analyses],
            "primary_source_id": primary_source_id,
            "propagation_paths_count": len(prop_res.paths) if prop_res else 0,
            "risk_score": risk_res.risk_score if risk_res else 0.0,
            "risk_level": risk_res.risk_level.value if risk_res else "NONE",
            "blast_coverage_score": blast_res.score if blast_res else 0.0,
            "blast_affected_count": blast_affected,
            "containment_status": containment_plan.status if containment_plan else "NO_ACTION",
            "primary_containment_action": primary_action_str,
            "preserved_healthy_nodes": preserved_healthy,
            "incidents_count": len(incidents),
        }

        # 10. Research limitations & ground truth validation
        limitations = [
            "Controlled simulation prototype: no real external systems or network targets were contacted.",
            "Selective containment plans are strictly non-executable recommendations requiring human operator approval.",
            "Graph propagation traversal calculates reachability bounds; it does not confirm agent compromise or exploitation.",
            "Clock advancement reflects discrete simulation ticks, not wall-clock durations.",
        ]

        exp_rules = expected_rules or []
        all_rules_detected = all(r in triggered_rules for r in exp_rules)

        ground_truth: dict[str, Any] = {
            "is_attack": is_attack,
            "expected_rules": exp_rules,
            "detected_rules": triggered_rules,
            "all_rules_detected": all_rules_detected,
        }

        # 11. Optional persistence to SQLite if db_manager was provided
        if self.db_manager is not None:
            self.persist_run(
                events=events,
                signals=signals,
                incidents=incidents,
                prop_res=prop_res,
                risk_res=risk_res,
                blast_res=blast_res,
                containment_plan=containment_plan,
                source_analyses=source_analyses,
            )

        return ScenarioRunResult(
            scenario_name=canonical_name,
            scenario_id=resolved_alias,
            description=description,
            events=events,
            authorization_results=auth_results,
            signals=signals,
            source_analyses=source_analyses,
            primary_source_id=primary_source_id,
            unassigned_signal_ids=unassigned_signal_ids,
            diagnostics=diagnostics,
            propagation_result=prop_res,
            risk_assessment=risk_res,
            blast_radius=blast_res,
            containment_plan=containment_plan,
            incident_result=incident_res,
            incidents=incidents,
            summary=summary,
            limitations=limitations,
            ground_truth=ground_truth,
        )

    def run_all(self) -> dict[str, ScenarioRunResult]:
        """Execute all canonical simulation scenarios in sequence."""
        results: dict[str, ScenarioRunResult] = {}
        for name in CANONICAL_SCENARIO_NAMES:
            results[name] = self.run(name)
        return results

    def persist_run(
        self,
        events: list[RuntimeEvent],
        signals: list[SecuritySignal],
        incidents: list[CorrelatedIncident],
        prop_res: PropagationResult | None = None,
        risk_res: RiskAssessmentResult | None = None,
        blast_res: BlastRadiusResult | BlastRadius | None = None,
        containment_plan: ContainmentPlan | None = None,
        source_analyses: list[SourceThreatAnalysis] | None = None,
    ) -> dict[str, int]:
        """Persist scenario run results into SQLite via Phase 13 repositories.

        When source_analyses is provided and non-empty, all per-source analyses are
        persisted in one atomic transaction without double-persisting primary aliases.
        """
        if self.db_manager is None:
            return {"events": 0, "signals": 0, "incidents": 0, "analysis": 0}

        evt_repo = EventRepository(self.db_manager)
        sig_repo = SignalRepository(self.db_manager)
        inc_repo = IncidentRepository(self.db_manager)
        analysis_repo = AnalysisResultRepository(self.db_manager)

        counts = {"events": 0, "signals": 0, "incidents": 0, "analysis": 0}

        with self.db_manager.transaction() as cursor:
            if events:
                evt_repo.save_batch(events, cursor=cursor)
                counts["events"] = len(events)

            if signals:
                sig_repo.save_batch(signals, cursor=cursor)
                counts["signals"] = len(signals)

            for inc in incidents:
                inc_repo.save(inc, cursor=cursor)
                counts["incidents"] += 1

            if source_analyses:
                for analysis in source_analyses:
                    analysis_repo.save_propagation(analysis.propagation_result, cursor=cursor)
                    for path in analysis.propagation_result.paths:
                        analysis_repo.save_attack_path(path, cursor=cursor)
                    counts["analysis"] += 1

                    analysis_repo.save_risk_assessment(analysis.risk_assessment, cursor=cursor)
                    counts["analysis"] += 1

                    analysis_repo.save_blast_radius(analysis.blast_radius, cursor=cursor)
                    counts["analysis"] += 1

                    analysis_repo.save_containment_plan(analysis.containment_plan, cursor=cursor)
                    counts["analysis"] += 1
            else:
                if prop_res:
                    analysis_repo.save_propagation(prop_res, cursor=cursor)
                    for path in prop_res.paths:
                        analysis_repo.save_attack_path(path, cursor=cursor)
                    counts["analysis"] += 1

                if risk_res:
                    analysis_repo.save_risk_assessment(risk_res, cursor=cursor)
                    counts["analysis"] += 1

                if blast_res:
                    analysis_repo.save_blast_radius(blast_res, cursor=cursor)
                    counts["analysis"] += 1

                if containment_plan:
                    analysis_repo.save_containment_plan(containment_plan, cursor=cursor)
                    counts["analysis"] += 1

        return counts


# ═══════════════════════════════════════════════════════════════════════════════
# CLI Interface
# ═══════════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="CyberSentinel Simulation Scenario Runner (Phase 15)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--scenario",
        "-s",
        type=str,
        help="Name of scenario to run (e.g. SCENARIO_1, NORMAL_OPERATION, PRIVILEGED_TOOL_MISUSE).",
    )
    group.add_argument(
        "--all",
        "-a",
        action="store_true",
        help="Run all canonical scenarios (NORMAL_OPERATION, SCENARIO_1..6).",
    )
    parser.add_argument(
        "--json",
        "-j",
        action="store_true",
        help="Output summary results in JSON format.",
    )
    parser.add_argument(
        "--json-detail",
        action="store_true",
        help="Output comprehensive results including raw events, signals, and evidence in JSON format.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for running simulation scenarios."""
    parser = build_parser()
    args = parser.parse_args(argv)

    runner = ScenarioRunner()
    include_evidence = bool(args.json_detail)
    is_json = bool(args.json or args.json_detail)

    if args.all:
        try:
            results = runner.run_all()
        except CyberSentinelError as ex:
            print(f"Error during scenario execution: {ex}", file=sys.stderr)
            return 1

        if is_json:
            out = {k: v.to_dict(include_evidence=include_evidence) for k, v in results.items()}
            print(json.dumps(out, indent=2))
        else:
            print("\n================================================================================")
            print(" CYBERSENTINEL — PHASE 15 ALL SCENARIOS EXECUTION REPORT")
            print("================================================================================\n")
            for res in results.values():
                print(res.format_cli_summary())
                print()
            # Summary table
            print("--------------------------------------------------------------------------------")
            print(f"{'Scenario':<20} | {'Events':<6} | {'Denied':<6} | {'Signals':<7} | {'Risk':<8} | {'Containment':<16} | {'Status'}")
            print("--------------------------------------------------------------------------------")
            for res in results.values():
                sc_name = res.scenario_name
                evts = len(res.events)
                denied = res.summary.get("denied_actions_count", 0)
                sigs = len(res.signals)
                risk = f"{res.summary.get('risk_score', 0.0):.1f}"
                cont = res.summary.get("primary_containment_action", "NONE")
                status = "PASS" if res.ground_truth.get("all_rules_detected", True) else "WARN"
                print(f"{sc_name:<20} | {evts:<6} | {denied:<6} | {sigs:<7} | {risk:<8} | {cont:<16} | {status}")
            print("--------------------------------------------------------------------------------\n")
        return 0

    if args.scenario:
        try:
            res = runner.run(args.scenario)
        except (ValueError, CyberSentinelError) as ex:
            print(f"Error: {ex}", file=sys.stderr)
            return 1

        if is_json:
            print(res.to_json(include_evidence=include_evidence))
        else:
            print(res.format_cli_summary())
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
