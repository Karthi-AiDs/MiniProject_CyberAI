"""
CyberSentinel — Blast Radius Analysis Engine

Quantifies the potential scope of impact and system exposure across the security graph.
Reuses Phase 8 propagation engine to ensure zero duplicate traversals, and maintains
complete separation from Phase 9 threat risk scoring.
"""

from typing import Any
from uuid import uuid4

from app.common.errors import EntityNotFoundError, ValidationError
from app.models.attack_path import AttackPath
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.graph.engine import SecurityGraph
from app.propagation.config import PropagationConfig, PropagationMode
from app.propagation.engine import PropagationEngine
from app.risk.engine import RiskEngine
from app.blast_radius.config import BlastRadiusConfig
from app.blast_radius.models import (
    BlastRadiusRequest,
    BlastRadiusResult,
    SensitiveTargetExposure,
)


class BlastRadiusEngine:
    """Engine for evaluating the blast radius and graph exposure of suspicious entities.

    Guarantees:
    - Deterministic, explainable blast-radius metrics.
    - Deduplicated entity counting (counts unique entities, not paths).
    - Source isolation (source entities are depth 0 and excluded from downstream counts).
    - Mode isolation (POTENTIAL vs OBSERVED).
    - Completely separate from Phase 9 threat risk severity.
    - Strictly read-only / zero side-effects on all subsystems.
    """

    def __init__(
        self,
        graph: SecurityGraph,
        propagation_engine: PropagationEngine | None = None,
        risk_engine: RiskEngine | None = None,
        config: BlastRadiusConfig | None = None,
    ) -> None:
        self._graph = graph
        self._config = config or BlastRadiusConfig()
        self._risk_engine = risk_engine

        if propagation_engine is not None:
            self._propagation = propagation_engine
        else:
            prop_config = PropagationConfig(
                max_depth=self._config.max_depth,
                sensitive_threshold=self._config.sensitive_threshold,
                default_mode=self._config.default_mode,
            )
            self._propagation = PropagationEngine(graph=graph, config=prop_config)

    @property
    def config(self) -> BlastRadiusConfig:
        """Access blast radius configuration."""
        return self._config

    # ── Public API ───────────────────────────────────────────────────────────

    def analyze(
        self,
        request: BlastRadiusRequest | None = None,
        *,
        source_id: str | None = None,
        source_ids: list[str] | None = None,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> BlastRadiusResult:
        """Evaluate the blast radius and exposure scope for given source(s).

        Args:
            request: Optional structured request container.
            source_id: Optional single source entity ID.
            source_ids: Optional list of source entity IDs for multi-source analysis.
            mode: Optional traversal mode (POTENTIAL or OBSERVED).
            max_depth: Optional maximum propagation depth override.

        Returns:
            BlastRadiusResult containing deduplicated entity counts, type breakdowns,
            sensitive target exposures, depth distributions, and graph coverage.

        Raises:
            EntityNotFoundError: If any source ID does not exist in the security graph.
            ValidationError: If no source ID could be determined.
        """
        # Resolve source IDs
        resolved_sources: list[str] = []
        if request and request.source_ids:
            resolved_sources = list(request.source_ids)
        elif request and request.source_id:
            resolved_sources = [request.source_id]
        elif source_ids:
            resolved_sources = list(source_ids)
        elif source_id:
            resolved_sources = [source_id]
        elif request and request.signal:
            sig_source = request.signal.evidence.get("source_id")
            if sig_source:
                resolved_sources = [sig_source]
        elif request and request.event:
            resolved_sources = [request.event.source_id]

        if not resolved_sources:
            raise ValidationError("Blast radius analysis requires at least one source entity ID.")

        # Validate existence of all source nodes
        for sid in resolved_sources:
            if not self._graph.has_node(sid):
                raise EntityNotFoundError("GraphNode", sid)

        # Resolve mode and depth
        effective_mode = mode or (request.mode if request else None) or self._config.default_mode
        effective_depth = max_depth or (request.max_depth if request else None) or self._config.max_depth

        return self._execute_analysis(
            sources=resolved_sources,
            mode=effective_mode,
            max_depth=effective_depth,
        )

    def analyze_signal(
        self,
        signal: SecuritySignal,
        *,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> BlastRadiusResult:
        """Convenience method to analyze blast radius for a security signal.

        Resolves the source entity ID from the signal's evidence dictionary.
        """
        source_id = signal.evidence.get("source_id")
        if not source_id:
            raise ValidationError(
                f"SecuritySignal '{signal.signal_id}' missing 'source_id' in evidence dictionary."
            )
        return self.analyze(source_id=source_id, mode=mode, max_depth=max_depth)

    def analyze_event(
        self,
        event: RuntimeEvent,
        *,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> BlastRadiusResult:
        """Convenience method to analyze blast radius originating from a runtime event."""
        return self.analyze(source_id=event.source_id, mode=mode, max_depth=max_depth)

    def analyze_sources(
        self,
        source_ids: list[str],
        *,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> BlastRadiusResult:
        """Multi-source blast radius analysis with deduplicated union of affected entities."""
        return self.analyze(source_ids=source_ids, mode=mode, max_depth=max_depth)

    # ── Core Analysis Implementation ─────────────────────────────────────────

    def _execute_analysis(
        self,
        sources: list[str],
        mode: PropagationMode,
        max_depth: int,
    ) -> BlastRadiusResult:
        source_set = set(sources)
        primary_source = sources[0] if len(sources) == 1 else ",".join(sorted(sources))

        multi_source_breakdown: dict[str, list[str]] = {}
        all_reachable_nodes: set[str] = set()
        all_paths: list[AttackPath] = []
        is_any_truncated = False

        # 1. Query reachability and paths for each source via Phase 8 PropagationEngine
        for sid in sources:
            reachable = self._propagation.find_reachable_nodes(
                source_id=sid,
                mode=mode,
                max_depth=max_depth,
                include_source=False,
            )
            multi_source_breakdown[sid] = reachable
            all_reachable_nodes.update(reachable)

            paths, is_trunc = self._propagation.find_attack_paths(
                source_id=sid,
                mode=mode,
                max_depth=max_depth,
            )
            all_paths.extend(paths)
            if is_trunc:
                is_any_truncated = True

        # 2. Exclude source entities from downstream affected list
        downstream_affected = all_reachable_nodes - source_set
        affected_nodes = sorted(list(downstream_affected))
        affected_count = len(affected_nodes)

        # 3. Classify affected entities by NodeType & identify services/resources
        affected_by_type: dict[str, int] = {}
        affected_services: list[str] = []
        affected_resources: list[str] = []

        for nid in affected_nodes:
            attrs = self._graph.get_node(nid)
            raw_nt = attrs.get("node_type")
            nt_str = str(getattr(raw_nt, "value", raw_nt)).upper() if raw_nt else "UNKNOWN"
            affected_by_type[nt_str] = affected_by_type.get(nt_str, 0) + 1

            if nt_str == "SERVICE":
                affected_services.append(nid)
            elif nt_str == "RESOURCE":
                affected_resources.append(nid)

        affected_services.sort()
        affected_resources.sort()

        # 4. Calculate minimum depth per affected node and depth distribution
        node_min_depths: dict[str, int] = {}
        for nid in affected_nodes:
            # Find shortest path length from any source to nid
            matching_depths = [
                p.depth for p in all_paths if p.target_id == nid or nid in p.nodes
            ]
            node_min_depths[nid] = min(matching_depths) if matching_depths else 1

        depth_distribution: dict[int, int] = {}
        for d in node_min_depths.values():
            depth_distribution[d] = depth_distribution.get(d, 0) + 1

        max_path_depth = max(depth_distribution.keys(), default=0)

        # 5. Sensitive target exposures
        sensitive_targets_list: list[str] = []
        sensitive_target_details: list[SensitiveTargetExposure] = []

        for nid in affected_nodes:
            attrs = self._graph.get_node(nid)
            sens = attrs.get("sensitivity", 0)
            if isinstance(sens, (int, float)) and sens >= self._config.sensitive_threshold:
                sensitive_targets_list.append(nid)
                raw_nt = attrs.get("node_type")
                nt_str = str(getattr(raw_nt, "value", raw_nt)).upper() if raw_nt else "UNKNOWN"
                sensitive_target_details.append(
                    SensitiveTargetExposure(
                        node_id=nid,
                        name=attrs.get("name", nid),
                        node_type=nt_str,
                        sensitivity=int(sens),
                        min_depth=node_min_depths.get(nid, 1),
                    )
                )

        sensitive_targets_list.sort()
        sensitive_target_details.sort(
            key=lambda x: (-x.sensitivity, x.min_depth, x.node_id)
        )

        # 6. Risky path evaluation
        risky_path_count = 0
        scored_paths: list[AttackPath] = []
        for p in all_paths:
            if p.risk >= self._config.risky_path_threshold:
                risky_path_count += 1
                scored_paths.append(p)
            elif p.risk == 0.0 and self._risk_engine is not None:
                # Optionally score unscored path using Phase 9 RiskEngine copy method
                scored = self._risk_engine.assess_attack_path(p)
                if scored.risk >= self._config.risky_path_threshold:
                    risky_path_count += 1
                scored_paths.append(scored)
            else:
                scored_paths.append(p)

        # 7. Graph Coverage Calculation
        # Denominator is strictly defined as total graph nodes minus the analyzed sources
        total_graph_nodes = self._graph.nx_graph.number_of_nodes()
        coverage_denominator = max(0, total_graph_nodes - len(source_set))
        if coverage_denominator > 0:
            graph_coverage_pct = round((affected_count / coverage_denominator) * 100.0, 2)
        else:
            graph_coverage_pct = 0.0

        # 8. Blast Radius Score Calculation
        score = self._calculate_blast_radius_score(
            affected_count=affected_count,
            coverage_pct=graph_coverage_pct,
            sensitive_targets=sensitive_target_details,
            max_depth=max_path_depth,
            risky_path_count=risky_path_count,
            total_paths=len(all_paths),
        )

        # 9. Formulate Explanation and Analytical Limitations
        explanation = self._build_explanation(
            score=score,
            affected_count=affected_count,
            coverage_pct=graph_coverage_pct,
            sensitive_count=len(sensitive_targets_list),
            resource_count=len(affected_resources),
            max_depth=max_path_depth,
            mode=mode,
        )

        limitations: list[str] = []
        if is_any_truncated:
            limitations.append(
                "Path enumeration was truncated at configured limit; true potential scope may extend further."
            )
        if mode == PropagationMode.OBSERVED:
            limitations.append(
                "Observed mode evaluates runtime telemetry only; unexercised configured relationships are excluded."
            )
        elif mode == PropagationMode.POTENTIAL:
            limitations.append(
                "Potential mode evaluates structural relationship reachability; it indicates architectural exposure, not confirmed compromise."
            )

        return BlastRadiusResult(
            analysis_id=f"blast-{uuid4().hex[:12]}",
            source_id=primary_source,
            source_ids=sources,
            mode=mode,
            score=score,
            affected_nodes=affected_nodes,
            affected_count=affected_count,
            affected_by_type=affected_by_type,
            affected_services=affected_services,
            affected_resources=affected_resources,
            sensitive_targets=sensitive_targets_list,
            sensitive_target_count=len(sensitive_targets_list),
            sensitive_target_details=sensitive_target_details,
            depth_distribution=depth_distribution,
            max_path_depth=max_path_depth,
            risky_path_count=risky_path_count,
            paths=scored_paths,
            graph_total_nodes=total_graph_nodes,
            graph_coverage_denominator=coverage_denominator,
            graph_coverage_pct=graph_coverage_pct,
            multi_source_breakdown=multi_source_breakdown,
            is_truncated=is_any_truncated,
            limitations=limitations,
            explanation=explanation,
        )

    # ── Internal Helpers ─────────────────────────────────────────────────────

    def _calculate_blast_radius_score(
        self,
        affected_count: int,
        coverage_pct: float,
        sensitive_targets: list[SensitiveTargetExposure],
        max_depth: int,
        risky_path_count: int,
        total_paths: int,
    ) -> float:
        """Compute the composite blast radius score [0.0, 100.0] measuring scope of impact."""
        if affected_count == 0:
            return 0.0

        cfg = self._config

        # 1. Coverage component (0 to 100)
        c_coverage = min(100.0, coverage_pct)

        # 2. Sensitivity component (0 to 100)
        if sensitive_targets:
            max_sens = max(st.sensitivity for st in sensitive_targets)
            # Base of highest sensitive target + increment for multiple exposed targets
            c_sensitivity = min(100.0, float(max_sens) + (len(sensitive_targets) - 1) * 5.0)
        else:
            c_sensitivity = 0.0

        # 3. Depth reach component (0 to 100)
        c_depth = min(100.0, (max_depth / cfg.max_depth) * 100.0)

        # 4. Risky paths component (0 to 100)
        if total_paths > 0:
            c_risky_paths = min(100.0, (risky_path_count / total_paths) * 100.0)
        else:
            c_risky_paths = 0.0

        raw_score = (
            (c_coverage * cfg.node_coverage_weight)
            + (c_sensitivity * cfg.sensitive_target_weight)
            + (c_depth * cfg.depth_weight)
            + (c_risky_paths * cfg.risky_path_weight)
        )

        return round(max(0.0, min(100.0, raw_score)), 2)

    def _build_explanation(
        self,
        score: float,
        affected_count: int,
        coverage_pct: float,
        sensitive_count: int,
        resource_count: int,
        max_depth: int,
        mode: PropagationMode,
    ) -> str:
        """Construct human-readable summary of blast radius assessment."""
        if affected_count == 0:
            return (
                f"Blast Radius Score: 0.0/100.0 ({mode.value} mode). "
                f"Source entity is isolated or has no reachable downstream entities."
            )

        return (
            f"Blast Radius Score: {score:.1f}/100.0 ({mode.value} mode). "
            f"Exposes {affected_count} unique downstream entities ({coverage_pct:.1f}% graph coverage), "
            f"including {sensitive_count} sensitive target(s) and {resource_count} resource(s) "
            f"across maximum propagation depth of {max_depth} hops."
        )
