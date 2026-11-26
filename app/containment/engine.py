"""
CyberSentinel — Selective Containment Recommendation Engine

Evaluates security signals, authorization decisions, attack propagation paths,
risk assessments, and blast radius scope to produce explainable, prioritized
containment recommendations that minimize collateral impact on healthy components.

STRICT SAFETY GUARANTEE:
This engine is recommendation-only. It NEVER executes containment actions,
modifies the graph, or alters simulation state.
"""

from datetime import datetime, timezone
from uuid import uuid4

from app.common.enums import ContainmentAction, EdgeKind, NodeType
from app.common.errors import EntityNotFoundError
from app.containment.config import ContainmentConfig
from app.containment.models import (
    ContainmentPlan,
    ContainmentRequest,
    ProposedContainmentAction,
)
from app.graph.engine import SecurityGraph
from app.models.authorization import AuthorizationResult
from app.models.blast_radius import BlastRadius
from app.models.event import RuntimeEvent
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.config import PropagationMode
from app.propagation.engine import PropagationEngine
from app.propagation.models import PropagationRequest, PropagationResult
from app.risk.engine import RiskEngine
from app.blast_radius.engine import BlastRadiusEngine


class ContainmentEngine:
    """Selective Containment Recommendation Engine.

    Synthesizes multi-phase evidence to generate selective containment plans
    that isolate suspicious paths while preserving healthy agent workflows.
    """

    def __init__(
        self,
        graph: SecurityGraph,
        propagation_engine: PropagationEngine | None = None,
        risk_engine: RiskEngine | None = None,
        blast_engine: BlastRadiusEngine | None = None,
        config: ContainmentConfig | None = None,
    ):
        self._graph = graph
        self._propagation_engine = propagation_engine or PropagationEngine(graph=graph)
        self._risk_engine = risk_engine or RiskEngine()
        self._blast_engine = blast_engine or BlastRadiusEngine(
            graph=graph,
            propagation_engine=self._propagation_engine,
            risk_engine=self._risk_engine,
        )
        self._config = config or ContainmentConfig()

    @property
    def config(self) -> ContainmentConfig:
        return self._config

    # ══════════════════════════════════════════════
    # PRIMARY RECOMMENDATION API
    # ══════════════════════════════════════════════

    def recommend(
        self,
        request: ContainmentRequest | None = None,
        *,
        source_id: str | None = None,
        signals: list[SecuritySignal] | None = None,
        propagation: PropagationResult | None = None,
        risk_assessment: RiskAssessment | None = None,
        blast_radius: BlastRadius | None = None,
        authorization_result: AuthorizationResult | None = None,
        prefer_relationship_restrictions: bool | None = None,
        max_recommendations: int | None = None,
    ) -> ContainmentPlan:
        """Generate a selective containment plan from structured evidence.

        Args:
            request: Optional pre-constructed ContainmentRequest.
            source_id: Optional source entity ID override.
            signals: Optional security signals.
            propagation: Optional propagation analysis result.
            risk_assessment: Optional threat risk assessment.
            blast_radius: Optional blast radius impact analysis.
            authorization_result: Optional policy decision evidence.
            prefer_relationship_restrictions: Override for preference towards edge-level restrictions.
            max_recommendations: Override for maximum recommendations returned.

        Returns:
            ContainmentPlan containing prioritized proposed actions and impact analysis.
        """
        # Resolve request object
        req = request or ContainmentRequest(
            source_id=source_id,
            signals=signals or [],
            propagation=propagation,
            risk_assessment=risk_assessment,
            blast_radius=blast_radius,
            authorization_result=authorization_result,
            prefer_relationship_restrictions=prefer_relationship_restrictions,
            max_recommendations=max_recommendations,
        )

        # 1. Resolve source identifier
        resolved_source = self._resolve_source_id(req)
        if not resolved_source:
            return ContainmentPlan(
                source_id="",
                status="INSUFFICIENT_EVIDENCE",
                primary_action=ContainmentAction.MONITOR,
                summary="Insufficient evidence to recommend active containment: no valid source entity could be identified.",
                limitations=["No source entity identified from provided request or telemetry evidence."],
                requires_approval=True,
                is_executed=False,
            )

        # 2. Validate source in graph
        if not self._graph.has_node(resolved_source):
            raise EntityNotFoundError("GraphNode", resolved_source)

        # 3. Check for isolated node (0 outgoing edges)
        out_edges = self._graph.get_configured_relationships(source_id=resolved_source)
        if not out_edges:
            return self._build_isolated_plan(resolved_source)

        # 4. Synthesize multi-phase evidence (read-only)
        prop_res = req.propagation or self._propagation_engine.analyze(
            PropagationRequest(source_id=resolved_source, mode=PropagationMode.POTENTIAL)
        )
        blast_res = req.blast_radius or self._blast_engine.analyze(
            source_id=resolved_source, mode=PropagationMode.POTENTIAL
        )

        # Contextual risk: reachability alone without signals or auth denials is NOT a threat
        if req.risk_assessment:
            risk_score = req.risk_assessment.risk_score
        elif req.signals or req.authorization_result:
            risk_res = self._evaluate_contextual_risk(
                resolved_source, req.signals, prop_res, req.authorization_result
            )
            risk_score = risk_res.risk_score if risk_res else 0.0
        else:
            risk_score = 0.0

        blast_coverage = blast_res.score if blast_res else 0.0

        # 5. Evaluate threat severity & normal operation
        if risk_score < self._config.min_risk_for_action and not self._has_critical_signals(req.signals):
            return self._build_low_risk_plan(resolved_source, risk_score, blast_coverage, prop_res)

        prefer_rels = (
            req.prefer_relationship_restrictions
            if req.prefer_relationship_restrictions is not None
            else self._config.prefer_relationship_restrictions
        )

        # 6. Generate candidate containment recommendations
        candidates = self._generate_candidate_actions(
            source_id=resolved_source,
            out_edges=out_edges,
            propagation=prop_res,
            blast_radius=blast_res,
            risk_score=risk_score,
            signals=req.signals,
            auth_result=req.authorization_result,
            prefer_relationships=prefer_rels,
        )

        # 7. Prioritize and cap recommendations
        max_rec = req.max_recommendations or self._config.max_recommendations

        # Count how many outbound edges are actively implicated
        implicated_count = sum(
            1 for c in candidates
            if c.scope_level == "NARROW" and (c.protected_sensitive_targets or c.blocked_paths)
        )
        total_out = max(1, len(out_edges))

        # Selective rule: narrow candidates are preferred unless widespread compromise
        # implicates all outbound relationships or fail-safe isolation is explicitly required.
        widespread_compromise = (risk_score >= self._config.isolate_agent_risk_threshold) and (implicated_count >= total_out)
        prefer_narrow = prefer_rels and not widespread_compromise

        prioritized = sorted(
            candidates,
            key=lambda c: (
                0 if (c.scope_level == "NARROW" and prefer_narrow) else 1,
                -c.priority_score,
                c.target_id,
            ),
        )[:max_rec]

        # Assign 1-based ranks
        for idx, rec in enumerate(prioritized, start=1):
            rec.priority = idx

        # 8. Assemble structured containment plan
        return self._assemble_plan(
            source_id=resolved_source,
            recommendations=prioritized,
            risk_score=risk_score,
            blast_coverage=blast_coverage,
            propagation=prop_res,
        )

    def generate_plan(self, request: ContainmentRequest | None = None, **kwargs) -> ContainmentPlan:
        """Alias for recommend(...) conforming to engine conventions."""
        return self.recommend(request, **kwargs)

    def recommend_for_signal(self, signal: SecuritySignal, **kwargs) -> ContainmentPlan:
        """Convenience method to recommend containment for a single SecuritySignal."""
        source = signal.evidence.get("source_id") if isinstance(signal.evidence, dict) else None
        return self.recommend(source_id=source, signals=[signal], **kwargs)

    def recommend_for_event(self, event: RuntimeEvent, **kwargs) -> ContainmentPlan:
        """Convenience method to recommend containment for a RuntimeEvent."""
        return self.recommend(source_id=event.source_id, **kwargs)

    def recommend_for_risk(self, risk: RiskAssessment, **kwargs) -> ContainmentPlan:
        """Convenience method to recommend containment for a RiskAssessment."""
        source = getattr(risk, "source_id", None)
        if not source and risk.signals:
            for s in risk.signals:
                if isinstance(s.evidence, dict) and "source_id" in s.evidence:
                    source = s.evidence["source_id"]
                    break
        return self.recommend(source_id=source, risk_assessment=risk, **kwargs)

    # ══════════════════════════════════════════════
    # CANDIDATE GENERATION & SELECTIVE LOGIC
    # ══════════════════════════════════════════════

    def _generate_candidate_actions(
        self,
        source_id: str,
        out_edges: list[dict],
        propagation: PropagationResult,
        blast_radius: BlastRadius,
        risk_score: float,
        signals: list[SecuritySignal],
        auth_result: AuthorizationResult | None,
        prefer_relationships: bool,
    ) -> list[ProposedContainmentAction]:
        """Generate candidate containment measures from narrow edge blocks to broad agent isolation."""
        candidates: list[ProposedContainmentAction] = []
        all_paths = propagation.paths
        all_reachable = set(propagation.reachable_nodes)
        sensitive_targets = set(propagation.sensitive_targets)

        # ── Candidate Option A & B: Relationship-Level Restrictions (BLOCK_EDGE / RESTRICT_EDGE / REVOKE_TOOL) ──
        for edge in out_edges:
            rel_id = edge.get("relationship_id") or edge.get("key", "")
            target_id = edge.get("target_id", "")
            target_node = self._graph.get_node(target_id)
            target_type = target_node.get("node_type", "")

            # Analytically find paths traversed via this outbound edge
            edge_paths = [
                p for p in all_paths
                if (len(p.nodes) > 1 and p.nodes[1] == target_id)
                or (rel_id and (rel_id in p.edges or f"relationship:{rel_id}" in p.edges))
            ]

            # Analytically determine downstream nodes reached exclusively or partially through this edge
            sub_reach = self._calculate_reach_without_edge(source_id, rel_id)
            severed_nodes = all_reachable - sub_reach
            preserved_nodes = sorted(list(sub_reach))
            protected_sensitive = sorted(list(sensitive_targets.intersection(severed_nodes)))

            # An edge is implicated if it reaches sensitive targets or is flagged in signals / auth denials
            is_edge_implicated = bool(
                protected_sensitive
                or any(
                    (
                        s.evidence.get("relationship_id") in (rel_id, f"relationship:{rel_id}")
                        or s.evidence.get("target_id") in (target_id, *severed_nodes)
                    )
                    for s in signals
                    if isinstance(s.evidence, dict)
                )
                or (
                    auth_result
                    and (
                        auth_result.matched_relationship_id in (rel_id, f"relationship:{rel_id}")
                        or auth_result.target_id in (target_id, *severed_nodes)
                    )
                )
            )

            if not is_edge_implicated:
                continue

            # Calculate risk and exposure reduction for this edge
            path_risk_sum = sum(p.risk for p in edge_paths) if edge_paths else (risk_score * 0.6)
            total_path_risk = sum(p.risk for p in all_paths) if all_paths else risk_score
            risk_reduction_ratio = (path_risk_sum / total_path_risk) if total_path_risk > 0 else 0.5
            projected_risk_red = round(min(100.0, risk_score * max(0.5, risk_reduction_ratio)), 1)

            exposure_red = round(
                (len(severed_nodes) / max(1, len(all_reachable))) * 100.0, 1
            ) if all_reachable else 50.0

            # Preserve ratio
            pres_ratio = (len(preserved_nodes) / max(1, len(all_reachable))) * 100.0

            # Decide Action type: REVOKE_TOOL if target is TOOL, else BLOCK_EDGE
            if target_type == NodeType.TOOL:
                action_type = ContainmentAction.REVOKE_TOOL
                reason = (
                    f"Revoke tool access '{target_id}' from agent '{source_id}' to block anomalous tool "
                    f"invocation while preserving agent delegation to healthy peers."
                )
            else:
                action_type = ContainmentAction.BLOCK_EDGE
                reason = (
                    f"Block directed relationship '{rel_id}' ({source_id} -> {target_id}) to prevent "
                    f"propagation into downstream pipeline while preserving {len(preserved_nodes)} healthy node(s)."
                )

            # Prioritization scoring
            narrow_bonus = 15.0 if prefer_relationships else 0.0
            sens_bonus = 10.0 if protected_sensitive else 0.0
            p_score = round(
                min(
                    100.0,
                    (self._config.risk_reduction_weight * projected_risk_red)
                    + (self._config.exposure_reduction_weight * exposure_red)
                    + (self._config.collateral_preservation_weight * pres_ratio)
                    + narrow_bonus
                    + sens_bonus,
                ),
                1,
            )

            collateral = (
                f"Preserves {len(preserved_nodes)} healthy node(s) across other workflows; "
                f"severs access to {len(severed_nodes)} node(s) downstream of {target_id}."
            )

            candidates.append(
                ProposedContainmentAction(
                    action=action_type,
                    target_id=rel_id if action_type != ContainmentAction.REVOKE_TOOL else target_id,
                    target_type="TOOL" if action_type == ContainmentAction.REVOKE_TOOL else "RELATIONSHIP",
                    target_name=rel_id,
                    scope_level="NARROW",
                    reason=reason,
                    risk_reduction=projected_risk_red,
                    exposure_reduction_pct=exposure_red,
                    priority_score=p_score,
                    preserved_nodes=preserved_nodes,
                    blocked_paths=[p.path_id for p in edge_paths],
                    protected_entities=sorted(list(severed_nodes)),
                    protected_sensitive_targets=protected_sensitive,
                    disrupted_relationships=[rel_id],
                    disrupted_nodes=sorted(list(severed_nodes)),
                    supporting_signals=[s.signal_id for s in signals],
                    supporting_paths=[p.path_id for p in edge_paths],
                    collateral_impact=collateral,
                    limitations=[
                        "Simulated recommendation; does not automatically disable configured relationships in runtime."
                    ],
                )
            )

        # ── Candidate Option C: Agent Isolation (ISOLATE_AGENT - Broadest Scope) ──
        # Isolate agent severs all outbound edges: 100% risk reduction, 100% exposure reduction, 0 preserved nodes from source
        agent_p_score = round(
            min(
                100.0,
                (self._config.risk_reduction_weight * risk_score)
                + (self._config.exposure_reduction_weight * 100.0)
                # 0 preserved ratio
                + (0.0 if prefer_relationships else 10.0),
            ),
            1,
        )

        all_rel_ids = [e.get("relationship_id") or e.get("key", "") for e in out_edges]
        candidates.append(
            ProposedContainmentAction(
                action=ContainmentAction.ISOLATE_AGENT,
                target_id=source_id,
                target_type="AGENT",
                target_name=source_id,
                scope_level="BROAD",
                reason=(
                    f"Isolate agent '{source_id}' by blocking all {len(out_edges)} outbound relationship(s). "
                    f"Recommended as fail-safe containment when threat risk is severe or narrow containment is insufficient."
                ),
                risk_reduction=round(risk_score, 1),
                exposure_reduction_pct=100.0,
                priority_score=agent_p_score,
                preserved_nodes=[],
                blocked_paths=[p.path_id for p in all_paths],
                protected_entities=sorted(list(all_reachable)),
                protected_sensitive_targets=sorted(list(sensitive_targets)),
                disrupted_relationships=all_rel_ids,
                disrupted_nodes=sorted(list(all_reachable)),
                supporting_signals=[s.signal_id for s in signals],
                supporting_paths=[p.path_id for p in all_paths],
                collateral_impact=(
                    f"High collateral disruption: completely isolates agent '{source_id}' and disrupts all "
                    f"{len(all_reachable)} downstream component(s)."
                ),
                limitations=[
                    "Broad containment boundary disrupts all legitimate operations of this agent.",
                    "Simulated recommendation; requires operational authorization."
                ],
            )
        )

        return candidates

    # ══════════════════════════════════════════════
    # ANALYTICAL REACHABILITY (READ-ONLY)
    # ══════════════════════════════════════════════

    def _calculate_reach_without_edge(
        self,
        source_id: str,
        disabled_rel_id: str,
    ) -> set[str]:
        """Analytically computes downstream reachable nodes from source if disabled_rel_id were severed.

        Does NOT mutate self._graph. Uses an isolated NetworkX view / filter.
        """
        nx_graph = self._graph.nx_graph
        # Fast BFS from source considering only enabled CONFIGURED_RELATIONSHIP edges except disabled_rel_id
        visited: set[str] = set()
        queue = [source_id]

        while queue:
            curr = queue.pop(0)
            for edge_tuple in nx_graph.out_edges(curr, data=True):
                v = str(edge_tuple[1])
                data = edge_tuple[2] if len(edge_tuple) > 2 and isinstance(edge_tuple[2], dict) else {}
                if data.get("edge_kind") != EdgeKind.CONFIGURED_RELATIONSHIP:
                    continue
                if not data.get("enabled", True):
                    continue
                if data.get("relationship_id") == disabled_rel_id:
                    continue
                if v not in visited and v != source_id:
                    visited.add(v)
                    queue.append(v)

        return visited

    # ══════════════════════════════════════════════
    # PLAN ASSEMBLY & LOW-RISK HANDLING
    # ══════════════════════════════════════════════

    def _assemble_plan(
        self,
        source_id: str,
        recommendations: list[ProposedContainmentAction],
        risk_score: float,
        blast_coverage: float,
        propagation: PropagationResult,
    ) -> ContainmentPlan:
        """Assemble a finalized, explainable ContainmentPlan."""
        primary = recommendations[0] if recommendations else None
        primary_action = primary.action if primary else ContainmentAction.MONITOR

        # Determine overall preserved and disrupted sets
        preserved = primary.preserved_nodes if primary else sorted(list(propagation.reachable_nodes))
        disrupted = primary.disrupted_nodes if primary else []
        disrupted_rels = primary.disrupted_relationships if primary else []
        proj_risk_red = primary.risk_reduction if primary else 0.0
        proj_exp_red = primary.exposure_reduction_pct if primary else 0.0

        summary = (
            f"Selective Containment Plan for '{source_id}' (Risk: {risk_score:.1f}, Scope: {blast_coverage:.1f}%). "
            f"Primary Recommendation: {primary_action.value} on '{primary.target_id if primary else 'none'}'. "
            f"Estimated risk reduction: {proj_risk_red:.1f}%, preserving {len(preserved)} healthy component(s) "
            f"while blocking {len(disrupted)} downstream exposure(s)."
        )

        return ContainmentPlan(
            source_id=source_id,
            status="RECOMMENDED",
            recommendations=recommendations,
            total_recommendations=len(recommendations),
            primary_action=primary_action,
            projected_risk_reduction=proj_risk_red,
            projected_exposure_reduction_pct=proj_exp_red,
            preserved_healthy_nodes=preserved,
            disrupted_nodes=disrupted,
            disrupted_relationships=disrupted_rels,
            summary=summary,
            limitations=[
                "Containment recommendations are simulated and advisory only; no actions were executed.",
                "Projected risk and exposure reductions are estimates under the simulated environment topology.",
                "Requires human authorization prior to simulated execution."
            ],
            requires_approval=True,
            is_executed=False,
        )

    def _build_low_risk_plan(
        self,
        source_id: str,
        risk_score: float,
        blast_coverage: float,
        propagation: PropagationResult,
    ) -> ContainmentPlan:
        """Builds a non-disruptive MONITOR plan for low-risk or normal-operation scenarios."""
        reachable = sorted(list(propagation.reachable_nodes))
        action = ProposedContainmentAction(
            action=ContainmentAction.MONITOR,
            target_id=source_id,
            target_type="AGENT",
            target_name=source_id,
            scope_level="NARROW",
            reason=(
                f"Assessed risk score ({risk_score:.1f}) is below active containment threshold "
                f"({self._config.min_risk_for_action:.1f}). Normal operation verified; continuous monitoring recommended."
            ),
            risk_reduction=0.0,
            exposure_reduction_pct=0.0,
            priority_score=10.0,
            preserved_nodes=reachable,
            blocked_paths=[],
            protected_entities=[],
            protected_sensitive_targets=[],
            disrupted_relationships=[],
            disrupted_nodes=[],
            collateral_impact="Zero collateral disruption: all components and relationships remain fully active.",
            limitations=["Advisory recommendation; continue monitoring runtime telemetry."],
        )

        return ContainmentPlan(
            source_id=source_id,
            status="NO_ACTION_REQUIRED",
            recommendations=[action],
            total_recommendations=1,
            primary_action=ContainmentAction.MONITOR,
            projected_risk_reduction=0.0,
            projected_exposure_reduction_pct=0.0,
            preserved_healthy_nodes=reachable,
            disrupted_nodes=[],
            disrupted_relationships=[],
            summary=(
                f"No active containment required for '{source_id}' (Risk: {risk_score:.1f}/100.0). "
                f"Activity is consistent with normal baseline; continuous MONITOR recommended."
            ),
            limitations=[
                "Assessed risk does not exceed threshold for disruptive containment.",
                "Advisory recommendation only; no actions executed."
            ],
            requires_approval=True,
            is_executed=False,
        )

    def _build_isolated_plan(self, source_id: str) -> ContainmentPlan:
        """Builds a NO_ACTION_REQUIRED plan for isolated nodes with 0 outgoing edges."""
        action = ProposedContainmentAction(
            action=ContainmentAction.MONITOR,
            target_id=source_id,
            target_type="RESOURCE",
            target_name=source_id,
            scope_level="NARROW",
            reason=f"Source entity '{source_id}' is isolated with no outgoing edges; zero propagation potential.",
            risk_reduction=0.0,
            exposure_reduction_pct=0.0,
            priority_score=0.0,
            preserved_nodes=[],
            blocked_paths=[],
            protected_entities=[],
            protected_sensitive_targets=[],
            disrupted_relationships=[],
            disrupted_nodes=[],
            collateral_impact="Zero disruption: source is isolated.",
            limitations=["Source has no outgoing edges."],
        )

        return ContainmentPlan(
            source_id=source_id,
            status="NO_ACTION_REQUIRED",
            recommendations=[action],
            total_recommendations=1,
            primary_action=ContainmentAction.MONITOR,
            projected_risk_reduction=0.0,
            projected_exposure_reduction_pct=0.0,
            preserved_healthy_nodes=[],
            disrupted_nodes=[],
            disrupted_relationships=[],
            summary=f"Source entity '{source_id}' is topologically isolated with zero outbound edges. No containment action needed.",
            limitations=["Source entity has no outgoing paths to contain."],
            requires_approval=True,
            is_executed=False,
        )

    # ══════════════════════════════════════════════
    # HELPER RESOLUTION METHODS
    # ══════════════════════════════════════════════

    def _resolve_source_id(self, req: ContainmentRequest) -> str | None:
        """Determines the originating source entity from available request fields."""
        if req.source_id:
            return req.source_id
        if req.risk_assessment:
            source = getattr(req.risk_assessment, "source_id", None)
            if source:
                return str(source)
        if req.propagation and req.propagation.source_id:
            return str(req.propagation.source_id)
        if req.blast_radius:
            b_source = getattr(req.blast_radius, "source_id", None)
            if b_source:
                return str(b_source)
            b_sources = getattr(req.blast_radius, "source_ids", None)
            if b_sources:
                return str(b_sources[0])
        if req.authorization_result:
            auth_src = getattr(req.authorization_result, "source_id", None)
            if auth_src:
                return str(auth_src)
        if req.signals:
            for s in req.signals:
                if isinstance(s.evidence, dict) and "source_id" in s.evidence:
                    return str(s.evidence["source_id"])
        return None

    def _evaluate_contextual_risk(
        self,
        source_id: str,
        signals: list[SecuritySignal],
        propagation: PropagationResult,
        auth_result: AuthorizationResult | None,
    ) -> RiskAssessment:
        """Computes contextual risk assessment if not explicitly provided."""
        return self._risk_engine.assess(
            source_id=source_id,
            signals=signals,
            propagation=propagation,
            authorization_result=auth_result,
        )

    def _has_critical_signals(self, signals: list[SecuritySignal]) -> bool:
        """Checks if signals contain critical severity indicators."""
        return any(s.severity.value == "CRITICAL" or s.score >= 80.0 for s in signals)
