"""
CyberSentinel — Local Demonstration Simulation Adapter Routes (Phase D01)

Exposes approved, synthetic-only CyberSentinel scenarios to a future local
Streamlit frontend via protected FastAPI endpoints.

STRICT SAFETY GUARANTEES:
1. Executes only the 7 explicitly approved canonical scenarios via ScenarioRunner.run().
2. Never persists demo runs to SQLite (db_manager=None, never calls persist_run).
3. Never accepts caller-supplied code, event streams, URLs, or graph mutations.
4. Containment recommendations are strictly advisory-only (requires_approval=True, is_executed=False).
5. Uses a non-blocking process-local concurrency guard (HTTP 409 on overlap).
"""

from __future__ import annotations

import logging
import threading
from typing import TypeVar

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.dependencies import get_db
from app.api.schemas.demo import (
    DemoAnomalySummary,
    DemoBlastRadiusSummary,
    DemoContainmentDecisionListResponse,
    DemoContainmentDecisionRecord,
    DemoContainmentDecisionRequest,
    DemoContainmentRecommendationSummary,
    DemoContainmentSummary,
    DemoEvidenceItem,
    DemoGraphEdge,
    DemoGraphNode,
    DemoGraphSummary,
    DemoIncidentSummary,
    DemoPropagationPathSummary,
    DemoScenarioListResponse,
    DemoScenarioRunResponse,
    DemoScenarioSummary,
    DemoSourceAnalysisSummary,
)
from app.api.security import AuthenticatedPrincipal, require_operator, require_reader
from app.common.enums import ApprovalStatus, AuthDecision
from app.detection.anomaly import BehavioralAnomalyDetector
from app.persistence.database import DatabaseManager
from app.persistence.repositories.containment_approval_repo import (
    ContainmentApprovalRepository,
)
from app.simulation.runner import ScenarioRunResult, ScenarioRunner
from app.simulation.scenarios import (
    CANONICAL_SCENARIO_NAMES,
    SCENARIO_METADATA,
    build_scenario_6_environment,
)
from app.simulation.setup import build_default_environment

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/demo", tags=["Demo"])

APPROVED_SCENARIO_IDS: tuple[str, ...] = tuple(CANONICAL_SCENARIO_NAMES)
_APPROVED_SCENARIO_SET: frozenset[str] = frozenset(APPROVED_SCENARIO_IDS)

_FALLBACK_DEMO_LOCK = threading.Lock()

_MAX_PATHS = 10
_MAX_EVIDENCE = 15
_MAX_INCIDENTS = 10
_MAX_RECOMMENDATIONS = 10
_MAX_NODES = 20
_MAX_SOURCES = 10
_MAX_GRAPH_NODES = 50
_MAX_GRAPH_EDGES = 100

_T = TypeVar("_T")


def _bound_list(
    items: list[_T],
    limit: int,
    label: str,
    truncation_notes: list[str],
) -> list[_T]:
    """Slice list to limit and record explicit truncation note if shortened."""
    if len(items) <= limit:
        return list(items)
    truncation_notes.append(f"{label} truncated from {len(items)} to {limit} items.")
    return list(items[:limit])


def _build_demo_graph(
    scenario_id: str,
    result: ScenarioRunResult,
    truncation_notes: list[str],
) -> DemoGraphSummary:
    """Build a bounded, typed topology and potential-reachability graph for Streamlit."""
    sim_env = (
        build_scenario_6_environment()
        if scenario_id == "SCENARIO_6"
        else build_default_environment()
    )

    all_nodes: list[DemoGraphNode] = []
    for agent in sim_env.agents:
        all_nodes.append(
            DemoGraphNode(
                node_id=agent.id,
                name=agent.name,
                node_type="AGENT",
                status=str(agent.status.value if hasattr(agent.status, "value") else agent.status),
                sensitivity=getattr(agent, "sensitivity", None),
                is_primary_source=(agent.id == result.primary_source_id),
            )
        )
    for tool in sim_env.tools:
        all_nodes.append(
            DemoGraphNode(
                node_id=tool.id,
                name=tool.name,
                node_type="TOOL",
                status=str(tool.status.value if hasattr(tool.status, "value") else tool.status),
                sensitivity=getattr(tool, "sensitivity", None),
                is_primary_source=False,
            )
        )
    for service in sim_env.services:
        all_nodes.append(
            DemoGraphNode(
                node_id=service.id,
                name=service.name,
                node_type="SERVICE",
                status=str(service.status.value if hasattr(service.status, "value") else service.status),
                sensitivity=getattr(service, "sensitivity", None),
                is_primary_source=False,
            )
        )
    for resource in sim_env.resources:
        all_nodes.append(
            DemoGraphNode(
                node_id=resource.id,
                name=resource.name,
                node_type="RESOURCE",
                status=str(resource.status.value if hasattr(resource.status, "value") else resource.status),
                sensitivity=getattr(resource, "sensitivity", None),
                is_primary_source=False,
            )
        )

    configured_edges: list[DemoGraphEdge] = []
    for rel in sim_env.relationships:
        rel_type_str = str(
            rel.relationship_type.value
            if hasattr(rel.relationship_type, "value")
            else rel.relationship_type
        )
        configured_edges.append(
            DemoGraphEdge(
                edge_id=rel.id,
                source_id=rel.source_id,
                target_id=rel.target_id,
                edge_kind="CONFIGURED_RELATIONSHIP",
                relationship_type=rel_type_str,
                label=f"CONFIGURED: {rel_type_str}",
                enabled=bool(rel.enabled),
                is_potential_only=False,
            )
        )

    potential_edges: list[DemoGraphEdge] = []
    seen_potential_pairs: set[tuple[str, str]] = set()
    if result.propagation_result is not None:
        for path in result.propagation_result.paths:
            for idx in range(len(path.nodes) - 1):
                pair = (path.nodes[idx], path.nodes[idx + 1])
                if pair in seen_potential_pairs:
                    continue
                seen_potential_pairs.add(pair)
                potential_edges.append(
                    DemoGraphEdge(
                        edge_id=f"potential:{pair[0]}->{pair[1]}",
                        source_id=pair[0],
                        target_id=pair[1],
                        edge_kind="POTENTIAL_ATTACK_PATH_EDGE",
                        relationship_type=None,
                        label="POTENTIAL_ATTACK_PATH (reachability only; not proven compromise)",
                        enabled=True,
                        is_potential_only=True,
                    )
                )

    all_edges = configured_edges + potential_edges
    before_notes = len(truncation_notes)
    bounded_nodes = _bound_list(
        all_nodes, _MAX_GRAPH_NODES, "graph.nodes", truncation_notes
    )
    bounded_edges = _bound_list(
        all_edges, _MAX_GRAPH_EDGES, "graph.edges", truncation_notes
    )
    graph_truncated = len(truncation_notes) > before_notes

    return DemoGraphSummary(
        nodes_count=len(all_nodes),
        edges_count=len(all_edges),
        configured_edges_count=len(configured_edges),
        potential_path_edges_count=len(potential_edges),
        nodes=bounded_nodes,
        edges=bounded_edges,
        truncated=graph_truncated,
    )


def _build_demo_response(
    scenario_id: str,
    result: ScenarioRunResult,
) -> DemoScenarioRunResponse:
    """Convert an in-memory ScenarioRunResult into a bounded, frontend-friendly schema."""
    meta = SCENARIO_METADATA[scenario_id]
    title = str(meta.get("name", scenario_id))
    truncation_notes: list[str] = []

    denied_auths = [
        auth for auth in result.authorization_results if auth.decision == AuthDecision.DENY
    ]
    events_count = len(result.events)
    denied_actions_count = len(denied_auths)
    signals_count = len(result.signals)
    suspicious_behavior_detected = signals_count > 0 or denied_actions_count > 0

    signal_by_id = {sig.signal_id: sig for sig in result.signals}

    # Risk assessment (None when no threat / normal operation)
    risk_level: str | None = None
    risk_score: float | None = None
    if result.risk_assessment is not None:
        raw_level = result.risk_assessment.risk_level
        risk_level = str(raw_level.value if hasattr(raw_level, "value") else raw_level)
        risk_score = float(result.risk_assessment.risk_score)

    # Potential propagation paths (bounded)
    propagation_paths_count = 0
    propagation_paths: list[DemoPropagationPathSummary] = []
    if result.propagation_result is not None:
        all_paths = result.propagation_result.paths
        propagation_paths_count = len(all_paths)
        if result.propagation_result.is_truncated:
            truncation_notes.append(
                "propagation_paths were truncated during graph traversal."
            )
        bounded_paths = _bound_list(
            all_paths, _MAX_PATHS, "propagation_paths", truncation_notes
        )
        for p in bounded_paths:
            propagation_paths.append(
                DemoPropagationPathSummary(
                    path_id=p.path_id,
                    source_id=p.source_id,
                    target_id=p.target_id,
                    hops=p.depth if p.depth else (len(p.edges) if p.edges else max(0, len(p.nodes) - 1)),
                    nodes=list(p.nodes),
                    risk_score=float(p.risk),
                )
            )

    # Blast-radius summary (None when absent)
    blast_summary: DemoBlastRadiusSummary | None = None
    if result.blast_radius is not None:
        br = result.blast_radius
        affected_services = _bound_list(
            list(getattr(br, "affected_services", [])),
            _MAX_NODES,
            "blast_radius.affected_services",
            truncation_notes,
        )
        sensitive_targets = _bound_list(
            list(getattr(br, "sensitive_targets", [])),
            _MAX_NODES,
            "blast_radius.sensitive_targets",
            truncation_notes,
        )
        br_truncated = bool(getattr(br, "is_truncated", False))
        if br_truncated:
            truncation_notes.append("blast_radius enumeration was truncated by engine bounds.")
        blast_summary = DemoBlastRadiusSummary(
            source_id=str(getattr(br, "source_id", result.primary_source_id or "")),
            score=float(br.score),
            affected_count=int(
                getattr(br, "affected_count", len(getattr(br, "affected_nodes", [])))
            ),
            affected_services=affected_services,
            sensitive_targets=sensitive_targets,
            sensitive_target_count=int(
                getattr(br, "sensitive_target_count", len(sensitive_targets))
            ),
            graph_coverage_pct=float(getattr(br, "graph_coverage_pct", 0.0)),
            is_truncated=br_truncated,
        )

    # Selective containment recommendation (None when absent; strictly advisory)
    containment_summary: DemoContainmentSummary | None = None
    preserved_healthy_nodes: list[str] = []
    if result.containment_plan is not None:
        plan = result.containment_plan
        if plan.is_executed is not False or plan.requires_approval is not True:
            raise ValueError("Containment plan violated advisory-only invariants.")

        preserved_healthy_nodes = _bound_list(
            list(plan.preserved_healthy_nodes),
            _MAX_NODES,
            "preserved_healthy_nodes",
            truncation_notes,
        )
        bounded_recs = _bound_list(
            list(plan.recommendations),
            _MAX_RECOMMENDATIONS,
            "containment.recommendations",
            truncation_notes,
        )
        rec_items = [
            DemoContainmentRecommendationSummary(
                action_type=str(
                    rec.action.value
                    if hasattr(rec.action, "value")
                    else rec.action
                ),
                target_id=rec.target_id,
                target_type=rec.target_type,
                target_name=rec.target_name,
                scope_level=rec.scope_level,
                priority=rec.priority,
                reason=rec.reason,
                collateral_impact=rec.collateral_impact,
                requires_approval=True,
                is_executed=False,
            )
            for rec in bounded_recs
        ]
        primary_action = (
            str(
                plan.primary_action.value
                if hasattr(plan.primary_action, "value")
                else plan.primary_action
            )
            if plan.primary_action is not None
            else None
        )
        containment_summary = DemoContainmentSummary(
            plan_id=plan.plan_id,
            source_id=plan.source_id,
            status=plan.status,
            primary_action=primary_action,
            summary=plan.summary,
            projected_risk_reduction=float(plan.projected_risk_reduction),
            projected_exposure_reduction_pct=float(plan.projected_exposure_reduction_pct),
            preserved_healthy_nodes=preserved_healthy_nodes,
            recommendations=rec_items,
            requires_approval=True,
            is_executed=False,
        )

    # Per-source threat attribution (never merge unrelated sources)
    threat_sources_count = len(result.source_analyses)
    bounded_sources = _bound_list(
        list(result.source_analyses),
        _MAX_SOURCES,
        "threat_sources",
        truncation_notes,
    )
    threat_sources: list[DemoSourceAnalysisSummary] = []
    for sa in bounded_sources:
        sa_rules = sorted(
            {
                signal_by_id[sid].rule_id
                for sid in sa.signal_ids
                if sid in signal_by_id
            }
        )
        sa_risk_level = sa.risk_assessment.risk_level
        sa_risk_level_str = str(
            sa_risk_level.value if hasattr(sa_risk_level, "value") else sa_risk_level
        )
        sa_primary_action = sa.containment_plan.primary_action
        sa_action_str = (
            str(
                sa_primary_action.value
                if hasattr(sa_primary_action, "value")
                else sa_primary_action
            )
            if sa_primary_action is not None
            else None
        )
        sa_blast_count = int(
            getattr(
                sa.blast_radius,
                "affected_count",
                len(getattr(sa.blast_radius, "affected_nodes", [])),
            )
        )
        threat_sources.append(
            DemoSourceAnalysisSummary(
                source_id=sa.source_id,
                signal_ids=list(sa.signal_ids),
                denied_references=list(sa.denied_references),
                triggered_rule_ids=sa_rules,
                risk_level=sa_risk_level_str,
                risk_score=float(sa.risk_assessment.risk_score),
                propagation_paths_count=len(sa.propagation_result.paths),
                blast_affected_count=sa_blast_count,
                containment_action=sa_action_str,
                requires_approval=True,
                is_executed=False,
            )
        )

    # Incidents (bounded)
    incidents_count = len(result.incidents)
    bounded_incidents = _bound_list(
        list(result.incidents), _MAX_INCIDENTS, "incidents", truncation_notes
    )
    incidents = [
        DemoIncidentSummary(
            incident_id=inc.incident_id,
            title=inc.detection_reason or inc.incident_id,
            severity=str(
                inc.severity.value if hasattr(inc.severity, "value") else inc.severity
            ),
            status=str(inc.status.value if hasattr(inc.status, "value") else inc.status),
            source_id=inc.source_id,
            risk_score=float(inc.risk_score),
            signal_count=len(inc.signal_ids),
            summary=inc.detection_reason,
        )
        for inc in bounded_incidents
    ]

    # Key evidence (signals + policy denials, bounded)
    all_evidence: list[DemoEvidenceItem] = []
    for sig in result.signals:
        ev_dict = sig.evidence if isinstance(sig.evidence, dict) else {}
        raw_src = ev_dict.get("source_id")
        raw_tgt = ev_dict.get("target_id")
        all_evidence.append(
            DemoEvidenceItem(
                kind="SIGNAL",
                source_id=str(raw_src) if raw_src is not None else None,
                target_id=str(raw_tgt) if raw_tgt is not None else None,
                rule_id=sig.rule_id,
                severity=str(
                    sig.severity.value if hasattr(sig.severity, "value") else sig.severity
                ),
                title=f"{sig.rule_id} ({sig.category.value if hasattr(sig.category, 'value') else sig.category})",
                description=sig.description,
            )
        )
    for auth in denied_auths:
        all_evidence.append(
            DemoEvidenceItem(
                kind="DENIED_ACTION",
                source_id=auth.source_id,
                target_id=auth.target_id,
                rule_id=auth.rule_id,
                severity=str(
                    auth.severity.value if hasattr(auth.severity, "value") else auth.severity
                ),
                title=f"Policy denied {auth.requested_permission or 'action'}",
                description=auth.reason,
            )
        )
    key_evidence = _bound_list(
        all_evidence, _MAX_EVIDENCE, "key_evidence", truncation_notes
    )

    triggered_rule_ids = sorted({sig.rule_id for sig in result.signals})
    graph_summary = _build_demo_graph(scenario_id, result, truncation_notes)

    anomaly_env = (
        build_scenario_6_environment()
        if scenario_id == "SCENARIO_6"
        else build_default_environment()
    )
    anomaly_result = BehavioralAnomalyDetector().analyze_events(
        result.events, env=anomaly_env
    )
    anomaly_signals = [
        DemoEvidenceItem(
            kind="SIGNAL",
            source_id=str(sig.evidence.get("source_id"))
            if isinstance(sig.evidence, dict) and sig.evidence.get("source_id") is not None
            else None,
            target_id=str(sig.evidence.get("target_id"))
            if isinstance(sig.evidence, dict) and sig.evidence.get("target_id") is not None
            else None,
            rule_id=sig.rule_id,
            severity=str(sig.severity.value if hasattr(sig.severity, "value") else sig.severity),
            title=f"{sig.rule_id} ({sig.category.value if hasattr(sig.category, 'value') else sig.category})",
            description=sig.description,
        )
        for sig in _bound_list(
            list(anomaly_result.signals),
            _MAX_EVIDENCE,
            "anomaly_signals",
            truncation_notes,
        )
    ]
    anomaly_summary = DemoAnomalySummary(
        detector=anomaly_result.detector,
        flagged=anomaly_result.flagged,
        anomaly_score=anomaly_result.anomaly_score,
        flagged_events_count=anomaly_result.flagged_events_count,
        feature_deviations=list(anomaly_result.feature_deviations),
        signals=anomaly_signals,
    )

    return DemoScenarioRunResponse(
        scenario_id=scenario_id,
        title=title,
        description=result.description,
        synthetic_only=True,
        persisted_to_db=False,
        events_count=events_count,
        denied_actions_count=denied_actions_count,
        signals_count=signals_count,
        suspicious_behavior_detected=suspicious_behavior_detected,
        primary_source_id=result.primary_source_id,
        threat_sources_count=threat_sources_count,
        threat_sources=threat_sources,
        risk_level=risk_level,
        risk_score=risk_score,
        propagation_paths_count=propagation_paths_count,
        propagation_paths=propagation_paths,
        blast_radius=blast_summary,
        incidents_count=incidents_count,
        incidents=incidents,
        containment=containment_summary,
        preserved_healthy_nodes=preserved_healthy_nodes,
        triggered_rule_ids=triggered_rule_ids,
        key_evidence=key_evidence,
        anomaly=anomaly_summary,
        graph=graph_summary,
        limitations=list(result.limitations),
        truncated=len(truncation_notes) > 0,
        truncation_notes=truncation_notes,
    )


@router.get("/scenarios", response_model=DemoScenarioListResponse)
def list_demo_scenarios(
    _principal: AuthenticatedPrincipal = Depends(require_reader),
) -> DemoScenarioListResponse:
    """List the 7 approved synthetic demonstration scenarios (reader permission required)."""
    scenarios: list[DemoScenarioSummary] = []
    for scenario_id in APPROVED_SCENARIO_IDS:
        meta = SCENARIO_METADATA[scenario_id]
        scenarios.append(
            DemoScenarioSummary(
                scenario_id=scenario_id,
                title=str(meta["name"]),
                description=str(meta["description"]),
                is_attack=bool(meta.get("is_attack", False)),
                synthetic_only=True,
            )
        )
    return DemoScenarioListResponse(
        total=len(scenarios),
        synthetic_only=True,
        scenarios=scenarios,
    )


@router.post("/scenarios/{scenario_id}/run", response_model=DemoScenarioRunResponse)
def run_demo_scenario(
    scenario_id: str,
    request: Request,
    _principal: AuthenticatedPrincipal = Depends(require_operator),
) -> DemoScenarioRunResponse:
    """Execute one approved synthetic scenario in an isolated in-memory environment.

    Operator permission required. Never persists results to SQLite.
    """
    if scenario_id not in _APPROVED_SCENARIO_SET:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown demo scenario '{scenario_id}'.",
        )

    lock = getattr(request.app.state, "demo_run_lock", None)
    if not isinstance(lock, type(_FALLBACK_DEMO_LOCK)):
        lock = _FALLBACK_DEMO_LOCK

    if not lock.acquire(blocking=False):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A demo scenario run is already in progress. Please retry shortly.",
        )

    try:
        runner = ScenarioRunner(db_manager=None)
        result = runner.run(scenario_id)
        return _build_demo_response(scenario_id, result)
    except Exception:
        logger.exception("Demo scenario execution failed for scenario_id=%s", scenario_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Scenario execution failed due to an internal error.",
        )
    finally:
        lock.release()


@router.post(
    "/containment/decision",
    response_model=DemoContainmentDecisionRecord,
    status_code=status.HTTP_201_CREATED,
)
def record_containment_decision(
    payload: DemoContainmentDecisionRequest,
    principal: AuthenticatedPrincipal = Depends(require_operator),
    db: DatabaseManager = Depends(get_db),
) -> DemoContainmentDecisionRecord:
    """Persist an operator APPROVED/REJECTED containment decision atomically with audit."""
    if payload.scenario_id not in _APPROVED_SCENARIO_SET:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown demo scenario '{payload.scenario_id}'.",
        )

    saved = ContainmentApprovalRepository(db).record_decision(
        scenario_id=payload.scenario_id,
        plan_id=payload.plan_id,
        action_summary=payload.action_summary.strip(),
        approval_status=ApprovalStatus(payload.decision),
        decided_by=principal.actor_origin,
        note=payload.note.strip(),
    )
    return DemoContainmentDecisionRecord.model_validate(saved.model_dump())


@router.get(
    "/containment/decisions",
    response_model=DemoContainmentDecisionListResponse,
)
def list_containment_decisions(
    scenario_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _principal: AuthenticatedPrincipal = Depends(require_operator),
    db: DatabaseManager = Depends(get_db),
) -> DemoContainmentDecisionListResponse:
    """List persisted containment approval decisions from SQLite (operator-only)."""
    records = ContainmentApprovalRepository(db).list_decisions(
        scenario_id=scenario_id,
        limit=limit,
    )
    items = [DemoContainmentDecisionRecord.model_validate(r.model_dump()) for r in records]
    return DemoContainmentDecisionListResponse(total=len(items), decisions=items)
