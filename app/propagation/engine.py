"""
CyberSentinel — Attack Propagation Analysis Engine

Evaluates how security threats and suspicious activity can propagate across
the multi-agent dynamic security graph.

Key Principles:
- Deterministic, explainable graph traversal.
- Strict separation of potential propagation (CONFIGURED_RELATIONSHIP) from
  observed interaction routes (OBSERVED_INTERACTION).
- Respects relationship direction and enabled/disabled lifecycle states.
- Bounded traversal avoiding infinite loops in cyclic graphs.
- Strictly read-only: zero mutation of graph topology, baselines, or events.
- Distinct from risk scoring: does not compute or calibrate risk scores.
"""

from typing import Any
from uuid import uuid4

from app.common.enums import EdgeKind
from app.common.errors import EntityNotFoundError, ValidationError
from app.graph.engine import SecurityGraph
from app.models.attack_path import AttackPath
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.propagation.config import PropagationConfig, PropagationMode
from app.propagation.models import PropagationRequest, PropagationResult


class PropagationEngine:
    """Central service for attack propagation path discovery and reachability analysis."""

    def __init__(
        self,
        graph: SecurityGraph,
        config: PropagationConfig | None = None,
    ):
        self._graph = graph
        self._config = config or PropagationConfig()

    @property
    def config(self) -> PropagationConfig:
        return self._config

    @property
    def graph(self) -> SecurityGraph:
        return self._graph

    # ── Core Traversal Operations ────────────────────────────────────────────

    def find_reachable_nodes(
        self,
        source_id: str,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
        include_source: bool = False,
    ) -> list[str]:
        """Discover all nodes reachable from source_id within traversal limits.

        Args:
            source_id: Starting node identifier.
            mode: POTENTIAL (default) or OBSERVED traversal mode.
            max_depth: Maximum edge hops to explore (defaults to config.max_depth).
            include_source: If True, include source_id in the returned list.

        Returns:
            Deterministically sorted list of reachable node IDs.

        Raises:
            EntityNotFoundError: If source_id does not exist in the graph.
            ValidationError: If max_depth is non-positive.
        """
        self._validate_node_exists(source_id)
        effective_mode = mode or self._config.default_mode
        depth_limit = self._resolve_max_depth(max_depth)

        # BFS tracking shortest hop distances
        distances: dict[str, int] = {source_id: 0}
        queue: list[tuple[str, int]] = [(source_id, 0)]

        while queue:
            curr, d = queue.pop(0)
            if d >= depth_limit:
                continue

            for nxt in sorted(self._graph.nx_graph.successors(curr)):
                edges = self._get_traversable_edges(curr, nxt, effective_mode)
                if edges and nxt not in distances:
                    distances[nxt] = d + 1
                    queue.append((nxt, d + 1))

        reachable = [nid for nid in distances.keys() if include_source or nid != source_id]
        return sorted(reachable)

    def find_sensitive_targets(
        self,
        source_id: str,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> list[dict[str, Any]]:
        """Identify sensitive nodes reachable from source_id.

        Args:
            source_id: Starting node identifier.
            mode: POTENTIAL or OBSERVED.
            max_depth: Traversal depth limit.

        Returns:
            List of sensitive target metadata dicts sorted by sensitivity (descending)
            and shortest_depth (ascending).
        """
        self._validate_node_exists(source_id)
        effective_mode = mode or self._config.default_mode
        depth_limit = self._resolve_max_depth(max_depth)

        # BFS to record shortest distances to all reachable nodes
        distances: dict[str, int] = {source_id: 0}
        queue: list[tuple[str, int]] = [(source_id, 0)]

        while queue:
            curr, d = queue.pop(0)
            if d >= depth_limit:
                continue
            for nxt in sorted(self._graph.nx_graph.successors(curr)):
                edges = self._get_traversable_edges(curr, nxt, effective_mode)
                if edges and nxt not in distances:
                    distances[nxt] = d + 1
                    queue.append((nxt, d + 1))

        threshold = self._config.sensitive_threshold
        sensitive_targets: list[dict[str, Any]] = []

        for nid, dist in distances.items():
            if nid == source_id:
                continue
            attrs = self._graph.get_node(nid)
            sensitivity = attrs.get("sensitivity", 0)
            if sensitivity >= threshold:
                node_type = attrs.get("node_type")
                type_val = str(getattr(node_type, "value", node_type)) if node_type is not None else "UNKNOWN"
                sensitive_targets.append({
                    "node_id": nid,
                    "node_type": type_val,
                    "name": attrs.get("name", nid),
                    "sensitivity": sensitivity,
                    "shortest_depth": dist,
                })

        # Deterministic sort: sensitivity desc, depth asc, node_id asc
        return sorted(
            sensitive_targets,
            key=lambda x: (-x["sensitivity"], x["shortest_depth"], x["node_id"]),
        )

    def calculate_propagation_depth(
        self,
        source_id: str,
        target_id: str | None = None,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> int:
        """Calculate propagation depth using edge count convention.

        Convention:
        - Direct edge: depth 1
        - Two edges in sequence: depth 2
        - If target_id provided: shortest hop distance to target (0 if unreachable).
        - If target_id None: maximum depth among all reachable nodes (0 if none reachable).

        Args:
            source_id: Originating node.
            target_id: Optional destination node.
            mode: Traversal mode.
            max_depth: Traversal depth limit.

        Returns:
            Integer depth value.
        """
        self._validate_node_exists(source_id)
        if target_id is not None:
            self._validate_node_exists(target_id)
            if source_id == target_id:
                return 0

        effective_mode = mode or self._config.default_mode
        depth_limit = self._resolve_max_depth(max_depth)

        # BFS shortest hop search
        distances: dict[str, int] = {source_id: 0}
        queue: list[tuple[str, int]] = [(source_id, 0)]

        while queue:
            curr, d = queue.pop(0)
            if d >= depth_limit:
                continue
            for nxt in sorted(self._graph.nx_graph.successors(curr)):
                edges = self._get_traversable_edges(curr, nxt, effective_mode)
                if edges and nxt not in distances:
                    distances[nxt] = d + 1
                    if target_id is not None and nxt == target_id:
                        return d + 1
                    queue.append((nxt, d + 1))

        if target_id is not None:
            return distances.get(target_id, 0)

        # If target_id is None, return max depth among reachable nodes
        reachable_depths = [depth for nid, depth in distances.items() if nid != source_id]
        return max(reachable_depths) if reachable_depths else 0

    def find_attack_paths(
        self,
        source_id: str,
        target_id: str | None = None,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
        max_paths: int | None = None,
    ) -> tuple[list[AttackPath], bool]:
        """Discover directed simple paths from source_id to target_id or all reachable nodes.

        Handles multi-hop paths, cycle prevention, bounded enumeration,
        and multiple parallel edges between graph node pairs.

        Args:
            source_id: Originating node.
            target_id: Specific target node, or None to discover all reachable paths.
            mode: POTENTIAL or OBSERVED.
            max_depth: Maximum path depth in edge hops.
            max_paths: Maximum paths to return before truncation.

        Returns:
            Tuple of (list[AttackPath], is_truncated: bool).
        """
        self._validate_node_exists(source_id)
        if target_id is not None:
            self._validate_node_exists(target_id)
            if source_id == target_id:
                return [], False

        effective_mode = mode or self._config.default_mode
        depth_limit = self._resolve_max_depth(max_depth)
        path_limit = self._resolve_max_paths(max_paths)

        discovered_paths: list[AttackPath] = []
        is_truncated = False

        # DFS stack: (current_node, [node_sequence], [edge_key_sequence], visited_nodes_set)
        # We start with [source_id] and []
        stack: list[tuple[str, list[str], list[str], set[str]]] = [
            (source_id, [source_id], [], {source_id})
        ]

        while stack and not is_truncated:
            curr, node_path, edge_keys, visited = stack.pop()

            if len(edge_keys) >= depth_limit:
                continue

            for nxt in sorted(self._graph.nx_graph.successors(curr)):
                if nxt in visited:
                    continue  # prevent cycles within simple path

                traversable_edges = self._get_traversable_edges(curr, nxt, effective_mode)
                # Sort edges deterministically by key
                sorted_edges = sorted(traversable_edges, key=lambda x: x[0])

                for edge_key, _ in sorted_edges:
                    new_nodes = node_path + [nxt]
                    new_edges = edge_keys + [edge_key]

                    is_valid_destination = (target_id is None) or (nxt == target_id)

                    if is_valid_destination:
                        # Identify sensitive targets along the path
                        sens_targets = self._identify_sensitive_in_path(new_nodes[1:])
                        path_id = self._generate_path_id(source_id, nxt, new_edges)

                        attack_path = AttackPath(
                            path_id=path_id,
                            source_id=source_id,
                            target_id=nxt,
                            nodes=new_nodes,
                            edges=new_edges,
                            depth=len(new_edges),
                            sensitive_targets=sens_targets,
                            risk=0.0,  # neutral default; Phase 8 does not score risk
                        )
                        discovered_paths.append(attack_path)

                        if len(discovered_paths) >= path_limit:
                            is_truncated = True
                            break

                    # Continue exploring deeper from nxt if within depth limit
                    # and (if target_id is specified, stop exploring past target)
                    if (target_id is None or nxt != target_id) and len(new_edges) < depth_limit:
                        stack.append((nxt, new_nodes, new_edges, visited | {nxt}))

                if is_truncated:
                    break

        # Deterministic sorting: depth asc, target_id asc, nodes, edges
        sorted_paths = sorted(
            discovered_paths,
            key=lambda p: (p.depth, p.target_id, p.nodes, p.edges),
        )

        return sorted_paths, is_truncated

    def identify_affected_subgraph(
        self,
        source_id: str,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
    ) -> dict[str, Any]:
        """Produce a structural snapshot of the affected subgraph from source_id.

        Args:
            source_id: Originating node.
            mode: POTENTIAL or OBSERVED.
            max_depth: Traversal depth limit.

        Returns:
            JSON-serializable dict containing nodes, edges, and statistics.
        """
        self._validate_node_exists(source_id)
        effective_mode = mode or self._config.default_mode
        depth_limit = self._resolve_max_depth(max_depth)

        reachable_nodes = self.find_reachable_nodes(
            source_id=source_id,
            mode=effective_mode,
            max_depth=depth_limit,
            include_source=False,
        )

        affected_node_set = set([source_id] + reachable_nodes)

        # Extract edges within affected region that match the traversable mode
        affected_edges: list[dict[str, Any]] = []
        for u in affected_node_set:
            for v in affected_node_set:
                traversable = self._get_traversable_edges(u, v, effective_mode)
                for k, data in traversable:
                    edge_dict = {
                        "source_id": u,
                        "target_id": v,
                        "key": k,
                        **dict(data),
                    }
                    if "edge_kind" in edge_dict and hasattr(edge_dict["edge_kind"], "value"):
                        edge_dict["edge_kind"] = edge_dict["edge_kind"].value
                    affected_edges.append(edge_dict)

        nodes_data = []
        for nid in sorted(affected_node_set):
            node_attrs = dict(self._graph.get_node(nid))
            if "node_type" in node_attrs and hasattr(node_attrs["node_type"], "value"):
                node_attrs["node_type"] = node_attrs["node_type"].value
            nodes_data.append(node_attrs)

        sorted_edges = sorted(
            affected_edges,
            key=lambda e: (e["source_id"], e["target_id"], e["key"]),
        )

        max_depth_val = self.calculate_propagation_depth(
            source_id=source_id,
            mode=effective_mode,
            max_depth=depth_limit,
        )

        return {
            "source_id": source_id,
            "mode": effective_mode.value,
            "nodes": nodes_data,
            "edges": sorted_edges,
            "statistics": {
                "total_nodes": len(affected_node_set),
                "total_edges": len(sorted_edges),
                "max_depth": max_depth_val,
            },
        }

    # ── High-Level Analysis Orchestrator ─────────────────────────────────────

    def analyze(self, request: PropagationRequest) -> PropagationResult:
        """Execute a comprehensive attack propagation analysis for a request.

        Args:
            request: Validated PropagationRequest instance.

        Returns:
            Structured PropagationResult carrying paths, reachability, sensitive targets,
            and subgraph boundaries.
        """
        source_id = request.source_id
        target_id = request.target_id
        effective_mode = request.mode
        effective_depth = self._resolve_max_depth(request.max_depth)
        effective_paths = self._resolve_max_paths(request.max_paths)

        self._validate_node_exists(source_id)
        if target_id is not None:
            self._validate_node_exists(target_id)

        # 1. Discover paths
        paths, is_truncated = self.find_attack_paths(
            source_id=source_id,
            target_id=target_id,
            mode=effective_mode,
            max_depth=effective_depth,
            max_paths=effective_paths,
        )

        # 2. Reachable nodes
        reachable_nodes = self.find_reachable_nodes(
            source_id=source_id,
            mode=effective_mode,
            max_depth=effective_depth,
            include_source=False,
        )

        # 3. Sensitive targets
        sensitive_meta = self.find_sensitive_targets(
            source_id=source_id,
            mode=effective_mode,
            max_depth=effective_depth,
        )
        sensitive_target_ids = sorted([t["node_id"] for t in sensitive_meta])

        # 4. Propagation depth
        calc_depth = self.calculate_propagation_depth(
            source_id=source_id,
            target_id=target_id,
            mode=effective_mode,
            max_depth=effective_depth,
        )

        # 5. Affected subgraph
        subgraph = self.identify_affected_subgraph(
            source_id=source_id,
            mode=effective_mode,
            max_depth=effective_depth,
        )
        affected_nodes = [n["node_id"] for n in subgraph["nodes"]]
        affected_edge_keys = [e["key"] for e in subgraph["edges"]]

        # 6. Extract evidence and traceability from signal or event
        evidence: dict[str, Any] = {
            "mode": effective_mode.value,
            "max_depth_configured": effective_depth,
            "max_paths_configured": effective_paths,
            "sensitive_threshold": self._config.sensitive_threshold,
        }

        signal_id = request.signal_id
        if request.signal is not None:
            signal_id = request.signal.signal_id
            evidence["originating_signal"] = {
                "signal_id": request.signal.signal_id,
                "rule_id": request.signal.rule_id,
                "category": request.signal.category.value,
                "severity": request.signal.severity.value,
            }

        event_id = request.event_id
        if request.event is not None:
            event_id = request.event.event_id
            evidence["originating_event"] = {
                "event_id": request.event.event_id,
                "action": request.event.action,
                "permission": request.event.permission,
            }

        return PropagationResult(
            source_id=source_id,
            target_id=target_id,
            mode=effective_mode,
            paths=paths,
            reachable_nodes=reachable_nodes,
            sensitive_targets=sensitive_target_ids,
            max_depth=calc_depth,
            affected_nodes=affected_nodes,
            affected_edges=affected_edge_keys,
            is_truncated=is_truncated,
            signal_id=signal_id,
            event_id=event_id,
            evidence=evidence,
        )

    def analyze_signal(
        self,
        signal: SecuritySignal,
        target_id: str | None = None,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
        max_paths: int | None = None,
    ) -> PropagationResult:
        """Convenience method to execute propagation analysis triggered by a SecuritySignal."""
        source_id = signal.evidence.get("source_id")
        if not source_id or not isinstance(source_id, str):
            raise ValidationError(
                f"Cannot extract valid source_id from SecuritySignal evidence: {signal.evidence}",
                field="source_id",
            )

        req = PropagationRequest(
            source_id=source_id,
            target_id=target_id,
            signal=signal,
            signal_id=signal.signal_id,
            mode=mode or self._config.default_mode,
            max_depth=max_depth,
            max_paths=max_paths,
        )
        return self.analyze(req)

    def analyze_event(
        self,
        event: RuntimeEvent,
        target_id: str | None = None,
        mode: PropagationMode | None = None,
        max_depth: int | None = None,
        max_paths: int | None = None,
    ) -> PropagationResult:
        """Convenience method to execute propagation analysis triggered by a RuntimeEvent."""
        req = PropagationRequest(
            source_id=event.source_id,
            target_id=target_id,
            event=event,
            event_id=event.event_id,
            mode=mode or self._config.default_mode,
            max_depth=max_depth,
            max_paths=max_paths,
        )
        return self.analyze(req)

    # ── Internal Helpers ─────────────────────────────────────────────────────

    def _validate_node_exists(self, node_id: str) -> None:
        if not self._graph.has_node(node_id):
            raise EntityNotFoundError("GraphNode", node_id)

    def _resolve_max_depth(self, override: int | None) -> int:
        if override is not None:
            if override <= 0:
                raise ValidationError("max_depth must be positive", field="max_depth")
            return override
        return self._config.max_depth

    def _resolve_max_paths(self, override: int | None) -> int:
        if override is not None:
            if override <= 0:
                raise ValidationError("max_paths must be positive", field="max_paths")
            return override
        return self._config.max_paths

    def _get_traversable_edges(
        self,
        u: str,
        v: str,
        mode: PropagationMode,
    ) -> list[tuple[str, dict[str, Any]]]:
        """Return (key, data) tuples for all traversable directed edges from u to v."""
        if not self._graph.nx_graph.has_edge(u, v):
            return []

        traversable: list[tuple[str, dict[str, Any]]] = []
        for key, data in self._graph.nx_graph[u][v].items():
            kind = data.get("edge_kind")
            if mode == PropagationMode.POTENTIAL:
                if (kind == EdgeKind.CONFIGURED_RELATIONSHIP or kind == EdgeKind.CONFIGURED_RELATIONSHIP.value):
                    if data.get("enabled", True):
                        traversable.append((key, data))
            elif mode == PropagationMode.OBSERVED:
                if (kind == EdgeKind.OBSERVED_INTERACTION or kind == EdgeKind.OBSERVED_INTERACTION.value):
                    traversable.append((key, data))

        return traversable

    def _identify_sensitive_in_path(self, node_ids: list[str]) -> list[str]:
        threshold = self._config.sensitive_threshold
        sensitive: list[str] = []
        for nid in node_ids:
            attrs = self._graph.get_node(nid)
            if attrs.get("sensitivity", 0) >= threshold:
                sensitive.append(nid)
        return sorted(list(set(sensitive)))

    def _generate_path_id(self, source_id: str, target_id: str, edge_keys: list[str]) -> str:
        """Deterministic path identifier generation based on endpoints and edge sequence."""
        joined_edges = "-".join(edge_keys)
        return f"path:{source_id}->{target_id}:{joined_edges}"
