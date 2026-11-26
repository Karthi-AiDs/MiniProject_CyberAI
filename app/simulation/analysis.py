"""
CyberSentinel — Multi-Source Threat Attribution & Analysis (H03)

Provides deterministic source discovery, per-source evidence isolation,
and per-source downstream analysis (Propagation, Blast Radius, Risk,
and Advisory Containment) shared by ScenarioRunner and EvaluationEngine.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field

from app.authorization.service import AuthorizationResult
from app.blast_radius.engine import BlastRadiusEngine
from app.blast_radius.models import BlastRadius, BlastRadiusResult
from app.common.enums import AuthDecision, NodeType
from app.containment.engine import ContainmentEngine
from app.containment.models import ContainmentPlan
from app.graph.engine import SecurityGraph
from app.incidents.engine import IncidentCorrelationEngine
from app.incidents.models import CorrelatedIncident, IncidentCorrelationResult
from app.models.attack_path import AttackPath
from app.models.event import RuntimeEvent
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.engine import PropagationEngine, PropagationMode, PropagationRequest
from app.propagation.models import PropagationResult
from app.risk.engine import RiskEngine
from app.risk.models import RiskAssessmentRequest, RiskAssessmentResult


class SourceThreatAnalysis(BaseModel):
    """Per-source downstream threat analysis with isolated source evidence."""

    source_id: str
    signal_ids: list[str] = Field(default_factory=list)
    denied_references: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    propagation_result: PropagationResult
    risk_assessment: RiskAssessmentResult
    blast_radius: BlastRadiusResult | BlastRadius
    containment_plan: ContainmentPlan
    diagnostics: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class SourceEvidenceBundle(BaseModel):
    """Isolated evidence attributed to a single validated agent source."""

    source_id: str
    signals: list[SecuritySignal] = Field(default_factory=list)
    denials: list[AuthorizationResult] = Field(default_factory=list)
    events: list[RuntimeEvent] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class SourceAttributionResult(BaseModel):
    """Deterministic result of attributing signals and denials to valid agent sources."""

    source_ids: list[str] = Field(default_factory=list)
    bundles: dict[str, SourceEvidenceBundle] = Field(default_factory=dict)
    unassigned_signal_ids: list[str] = Field(default_factory=list)
    unassigned_denial_ids: list[str] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class MultiSourceAnalysisResult(BaseModel):
    """Complete multi-source downstream analysis and incident correlation output."""

    source_analyses: list[SourceThreatAnalysis] = Field(default_factory=list)
    primary_source_id: str | None = None
    unassigned_signal_ids: list[str] = Field(default_factory=list)
    unassigned_denial_ids: list[str] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)
    incident_result: IncidentCorrelationResult | None = None
    incidents: list[CorrelatedIncident] = Field(default_factory=list)

    model_config = {"from_attributes": True}

    @property
    def primary_analysis(self) -> SourceThreatAnalysis | None:
        if not self.source_analyses:
            return None
        if self.primary_source_id:
            for item in self.source_analyses:
                if item.source_id == self.primary_source_id:
                    return item
        return self.source_analyses[0]


def _is_valid_agent_node(graph: SecurityGraph, entity_id: Any) -> bool:
    """Return True iff entity_id is a non-empty string naming a graph AGENT node."""
    if not isinstance(entity_id, str) or not entity_id:
        return False
    if not graph.has_node(entity_id):
        return False
    node_data = graph.get_node(entity_id)
    node_type = node_data.get("node_type")
    return node_type in (NodeType.AGENT, NodeType.AGENT.value)


def attribute_threat_evidence(
    graph: SecurityGraph,
    events: list[RuntimeEvent],
    signals: list[SecuritySignal],
    auth_results: list[AuthorizationResult],
) -> SourceAttributionResult:
    """Discover valid suspicious agent sources and isolate evidence per source.

    - Never defaults unattributable evidence to a hardcoded agent.
    - Never treats non-agent nodes (tools, services, resources) or unknown IDs as agent sources.
    - Uses event_id metadata fallback only when signal.evidence['source_id'] is absent/empty
      and the linked event's source_id is a valid graph AGENT node.
    - When both source_id and a linked event_id are present, verifies they refer to the
      same agent; mismatched signals are quarantined to unassigned_signal_ids with a
      diagnostic and never leak another agent's event into a source's bundle.
    - Genuine eventless signals with a valid agent source_id are still attributed normally.
    """
    event_by_id: dict[str, RuntimeEvent] = {e.event_id: e for e in events}
    signals_by_source: dict[str, list[SecuritySignal]] = {}
    denials_by_source: dict[str, list[AuthorizationResult]] = {}
    unassigned_signals: list[str] = []
    unassigned_denials: list[str] = []
    diagnostics: list[str] = []

    for sig in signals:
        evidence = sig.evidence if isinstance(sig.evidence, dict) else {}
        raw_src = evidence.get("source_id")
        ev_id = evidence.get("event_id")
        linked_ev = event_by_id.get(ev_id) if isinstance(ev_id, str) and ev_id else None
        attributed_src: str | None = None

        if raw_src is not None and raw_src != "":
            if not _is_valid_agent_node(graph, raw_src):
                unassigned_signals.append(sig.signal_id)
                diagnostics.append(
                    f"Signal '{sig.signal_id}' has unattributable or non-agent source_id '{raw_src}'; excluded from per-source analysis."
                )
                continue
            if linked_ev is not None and linked_ev.source_id != str(raw_src):
                unassigned_signals.append(sig.signal_id)
                diagnostics.append(
                    f"Signal '{sig.signal_id}' has mismatched source_id '{raw_src}' vs linked event '{linked_ev.event_id}' source_id '{linked_ev.source_id}'; quarantined as unattributable."
                )
                continue
            attributed_src = str(raw_src)
        else:
            if linked_ev is not None and _is_valid_agent_node(graph, linked_ev.source_id):
                attributed_src = linked_ev.source_id
            else:
                unassigned_signals.append(sig.signal_id)
                diagnostics.append(
                    f"Signal '{sig.signal_id}' is missing a valid agent source_id; excluded from per-source analysis."
                )
                continue

        signals_by_source.setdefault(attributed_src, []).append(sig)

    for auth_res in auth_results:
        if auth_res.decision != AuthDecision.DENY:
            continue
        if _is_valid_agent_node(graph, auth_res.source_id):
            denials_by_source.setdefault(auth_res.source_id, []).append(auth_res)
        else:
            ref = f"{auth_res.rule_id}:{auth_res.target_id}"
            unassigned_denials.append(ref)
            diagnostics.append(
                f"Denied authorization '{ref}' has unattributable or non-agent source_id '{auth_res.source_id}'; excluded from per-source analysis."
            )

    discovered_sources = sorted(set(signals_by_source.keys()) | set(denials_by_source.keys()))
    bundles: dict[str, SourceEvidenceBundle] = {}

    for src in discovered_sources:
        src_sigs = sorted(
            signals_by_source.get(src, []),
            key=lambda s: (s.timestamp, s.signal_id),
        )
        src_denials = sorted(
            denials_by_source.get(src, []),
            key=lambda d: (d.decision_timestamp, d.source_id, d.target_id, d.rule_id),
        )
        src_events = sorted(
            [ev for ev in events if ev.source_id == src],
            key=lambda e: (e.timestamp, e.event_id),
        )
        bundles[src] = SourceEvidenceBundle(
            source_id=src,
            signals=src_sigs,
            denials=src_denials,
            events=src_events,
        )

    return SourceAttributionResult(
        source_ids=discovered_sources,
        bundles=bundles,
        unassigned_signal_ids=sorted(unassigned_signals),
        unassigned_denial_ids=sorted(unassigned_denials),
        diagnostics=diagnostics,
    )


def select_primary_source(analyses: list[SourceThreatAnalysis]) -> str | None:
    """Deterministically select the primary source (highest risk, highest blast, lowest ID)."""
    if not analyses:
        return None
    primary = min(
        analyses,
        key=lambda a: (
            -a.risk_assessment.risk_score,
            -a.blast_radius.score,
            a.source_id,
        ),
    )
    return primary.source_id


def run_multi_source_analysis(
    graph: SecurityGraph,
    events: list[RuntimeEvent],
    signals: list[SecuritySignal],
    auth_results: list[AuthorizationResult],
) -> MultiSourceAnalysisResult:
    """Run deterministic per-source analysis and cross-source incident correlation."""
    attribution = attribute_threat_evidence(
        graph=graph,
        events=events,
        signals=signals,
        auth_results=auth_results,
    )

    prop_engine = PropagationEngine(graph)
    blast_engine = BlastRadiusEngine(graph)
    risk_engine = RiskEngine()
    cont_engine = ContainmentEngine(graph)

    source_analyses: list[SourceThreatAnalysis] = []

    for src in attribution.source_ids:
        bundle = attribution.bundles[src]
        src_signals = bundle.signals
        src_denials = bundle.denials

        prop_res = prop_engine.analyze(
            PropagationRequest(source_id=src, mode=PropagationMode.POTENTIAL)
        )
        blast_res = blast_engine.analyze(
            source_id=src, mode=PropagationMode.POTENTIAL
        )
        auth_for_risk = src_denials[0] if (not src_signals and src_denials) else None
        risk_res = risk_engine.assess(
            RiskAssessmentRequest(
                source_id=src,
                signals=src_signals,
                propagation=prop_res,
                authorization_result=auth_for_risk,
            )
        )
        cont_plan = cont_engine.recommend(
            source_id=src,
            signals=src_signals,
            propagation=prop_res,
            blast_radius=blast_res,
            risk_assessment=risk_res,
            authorization_result=(src_denials[0] if src_denials else None),
            prefer_relationship_restrictions=True,
        )

        # Explicit non-assert H02 advisory invariant enforcement
        if cont_plan.is_executed is not False or cont_plan.requires_approval is not True:
            raise ValueError(
                f"ContainmentPlan for source '{src}' violated advisory-only invariants."
            )

        source_analyses.append(
            SourceThreatAnalysis(
                source_id=src,
                signal_ids=[s.signal_id for s in src_signals],
                denied_references=[f"{d.rule_id}:{d.target_id}" for d in src_denials],
                event_ids=[e.event_id for e in bundle.events],
                propagation_result=prop_res,
                risk_assessment=risk_res,
                blast_radius=blast_res,
                containment_plan=cont_plan,
                diagnostics=[],
            )
        )

    primary_source_id = select_primary_source(source_analyses)

    incident_res: IncidentCorrelationResult | None = None
    incidents: list[CorrelatedIncident] = []
    if source_analyses or signals:
        all_props: list[PropagationResult] = [a.propagation_result for a in source_analyses]
        all_paths: list[AttackPath] = [
            p for a in source_analyses for p in a.propagation_result.paths
        ]
        all_risks: list[RiskAssessment] = [a.risk_assessment for a in source_analyses]
        all_blasts: list[BlastRadius] = [a.blast_radius for a in source_analyses]
        all_plans: list[ContainmentPlan] = [a.containment_plan for a in source_analyses]

        inc_engine = IncidentCorrelationEngine()
        incident_res = inc_engine.correlate(
            signals=signals,
            events=events,
            propagation_results=all_props,
            attack_paths=all_paths,
            risk_assessments=all_risks,
            blast_radius_results=all_blasts,
            containment_plans=all_plans,
        )
        incidents = incident_res.incidents

    return MultiSourceAnalysisResult(
        source_analyses=source_analyses,
        primary_source_id=primary_source_id,
        unassigned_signal_ids=attribution.unassigned_signal_ids,
        unassigned_denial_ids=attribution.unassigned_denial_ids,
        diagnostics=attribution.diagnostics,
        incident_result=incident_res,
        incidents=incidents,
    )
