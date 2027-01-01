"""
CyberSentinel — Central Authorization and Policy Engine

Evaluates access requests against the SecurityGraph, configured relationships,
node lifecycle statuses, and security policies.

Rules Implemented:
- R-001: Unknown Source (source must be a recognized, valid agent)
- R-002: Unknown Target (target must exist in security graph)
- R-003: Inactive Source (source agent must have ACTIVE status)
- R-004: Inactive Target (target node must have ACTIVE status)
- R-005: No Authorized Relationship (direct configured relationship must exist)
- R-006: Disabled Relationship (configured relationship must be enabled)
- R-007: Permission Not Granted (relationship must explicitly grant permission)
- R-008: Sensitive Resource / Insufficient Trust (trust score check for sensitive targets)
- R-009: Indirect Access Without Explicit Policy (reachability does not confer authorization)
- R-010: Valid Request (all checks passed -> ALLOW)
"""

import networkx as nx
from typing import Any
from datetime import datetime, timezone

from app.common.enums import (
    AuthDecision,
    AuthRuleId,
    NodeType,
    AgentStatus,
    NodeStatus,
    RiskLevel,
)
from app.models.authorization import AuthorizationRequest, AuthorizationResult
from app.graph.engine import SecurityGraph
from app.simulation.environment import SimulationEnvironment
from app.simulation.setup import build_default_environment
from app.graph.builder import GraphBuilder
from app.authorization.config import AuthorizationConfig


ACTION_PERMISSION_MAP: dict[str, set[str]] = {
    "MESSAGE": {"MESSAGE"},
    "DELEGATE": {"DELEGATE", "MESSAGE"},
    "INVOKE": {"INVOKE", "EXECUTE"},
    "EXECUTE": {"EXECUTE"},
    "READ": {"READ"},
    "WRITE": {"WRITE"},
    "DELETE": {"DELETE"},
    "ACCESS": {"READ", "WRITE", "ACCESS"},
}


class AuthorizationService:
    """Centralized, deterministic authorization engine for multi-agent interactions."""

    def __init__(
        self,
        graph: SecurityGraph,
        config: AuthorizationConfig | None = None,
        env: SimulationEnvironment | None = None,
    ):
        self._graph = graph
        self._env = env
        self._config = config or AuthorizationConfig()

    @property
    def graph(self) -> SecurityGraph:
        return self._graph

    @property
    def config(self) -> AuthorizationConfig:
        return self._config

    # ── Factories ──────────────────────────────────

    @classmethod
    def from_graph(
        cls,
        graph: SecurityGraph,
        env: SimulationEnvironment | None = None,
        config: AuthorizationConfig | None = None,
    ) -> "AuthorizationService":
        """Instantiate service wrapping an existing SecurityGraph."""
        return cls(graph=graph, env=env, config=config)

    @classmethod
    def from_environment(
        cls,
        env: SimulationEnvironment,
        config: AuthorizationConfig | None = None,
    ) -> "AuthorizationService":
        """Instantiate service bootstrapping a SecurityGraph from SimulationEnvironment."""
        builder = GraphBuilder(env)
        graph = builder.build()
        return cls(graph=graph, env=env, config=config)

    @classmethod
    def create_default(
        cls,
        config: AuthorizationConfig | None = None,
    ) -> "AuthorizationService":
        """Instantiate service with default simulation environment and graph."""
        env = build_default_environment()
        return cls.from_environment(env=env, config=config)

    # ── Authorization Evaluation ───────────────────

    def authorize(self, request: AuthorizationRequest) -> AuthorizationResult:
        """Evaluate an authorization request against configured security policies.

        Follows strict deterministic precedence:
        1. R-001: Validate Source Identity (must be known agent)
        2. R-002: Validate Target Identity (must be known graph node)
        3. R-003: Check Source Status (must be ACTIVE)
        4. R-004: Check Target Status (must be ACTIVE)
        5. Check Configured Relationships:
           - If none exist & indirect path exists -> R-009 (Indirect Access Denied)
           - If none exist & no path exists -> R-005 (No Relationship)
        6. R-006: Check Enabled State (at least one must be enabled)
        7. R-007: Check Permission Granted (enabled relationship must grant permission)
        8. R-008: Check Sensitive Resource Trust Requirements
        9. R-010: Access Granted (all checks passed)

        Returns:
            Structured AuthorizationResult with decision, rule ID, and evidence.
        """
        requested_perm = request.effective_permission

        # ── Step 1: Rule R-001 — Validate Source Identity ───────────
        if not self._graph.has_node(request.source_id):
            return self._deny(
                rule_id=AuthRuleId.R_001_UNKNOWN_SOURCE.value,
                reason=f"Source agent '{request.source_id}' does not exist in the security graph.",
                request=request,
            )

        source_node = self._graph.get_node(request.source_id)
        source_type = source_node.get("node_type")
        if source_type != NodeType.AGENT and source_type != NodeType.AGENT.value:
            return self._deny(
                rule_id=AuthRuleId.R_001_UNKNOWN_SOURCE.value,
                reason=f"Source '{request.source_id}' is not an agent (type: {source_type}).",
                request=request,
            )

        # ── Step 2: Rule R-002 — Validate Target Identity ───────────
        if not self._graph.has_node(request.target_id):
            return self._deny(
                rule_id=AuthRuleId.R_002_UNKNOWN_TARGET.value,
                reason=f"Target node '{request.target_id}' cannot be resolved in the security graph.",
                request=request,
            )

        target_node = self._graph.get_node(request.target_id)
        target_type = target_node.get("node_type")

        # ── Step 3: Rule R-003 — Inactive Source ─────────────────────
        source_status = source_node.get("status")
        if not self._is_active_status(source_status, is_agent=True):
            return self._deny(
                rule_id=AuthRuleId.R_003_DISABLED_SOURCE.value,
                reason=f"Source agent '{request.source_id}' is inactive (status: {source_status}).",
                request=request,
            )

        # ── Step 4: Rule R-004 — Inactive Target ─────────────────────
        target_status = target_node.get("status")
        is_target_agent = (target_type == NodeType.AGENT or target_type == NodeType.AGENT.value)
        if not self._is_active_status(target_status, is_agent=is_target_agent):
            return self._deny(
                rule_id=AuthRuleId.R_004_DISABLED_TARGET.value,
                reason=f"Target node '{request.target_id}' is inactive or restricted (status: {target_status}).",
                request=request,
            )

        # ── Step 5: Find Applicable Configured Relationships ─────────
        all_rels = self._graph.get_configured_relationships(
            source_id=request.source_id,
            target_id=request.target_id,
        )

        # If caller explicitly specified a relationship_id, narrow to that relationship
        if request.relationship_id:
            specified_rels = [
                r for r in all_rels
                if r.get("relationship_id") == request.relationship_id
                or r.get("key") == f"relationship:{request.relationship_id}"
            ]
            if not specified_rels:
                return self._deny(
                    rule_id=AuthRuleId.R_005_NO_RELATIONSHIP.value,
                    reason=(
                        f"Specified relationship '{request.relationship_id}' does not exist "
                        f"between source '{request.source_id}' and target '{request.target_id}'."
                    ),
                    request=request,
                )
            all_rels = specified_rels

        # If no direct configured relationship exists between source and target:
        if not all_rels:
            # Check for indirect graph reachability (R-009 vs R-005)
            path_exists, path_nodes = self._find_graph_path(request.source_id, request.target_id)
            if path_exists and not self._config.allow_indirect_access:
                return self._deny(
                    rule_id=AuthRuleId.R_009_PATH_NO_POLICY.value,
                    reason=(
                        f"Indirect access denied: a graph path exists from '{request.source_id}' "
                        f"to '{request.target_id}' ({' -> '.join(path_nodes)}), "
                        "but indirect access requires explicit policy."
                    ),
                    request=request,
                    path_info={"path": path_nodes, "length": len(path_nodes) - 1},
                )

            return self._deny(
                rule_id=AuthRuleId.R_005_NO_RELATIONSHIP.value,
                reason=(
                    f"No authorized configured relationship exists between source "
                    f"'{request.source_id}' and target '{request.target_id}'."
                ),
                request=request,
            )

        # ── Step 6: Rule R-006 — Check Relationship Enabled State ─────
        # Sort relationships deterministically by relationship_id
        sorted_rels = sorted(all_rels, key=lambda r: r.get("relationship_id", ""))
        enabled_rels = [r for r in sorted_rels if r.get("enabled", True)]

        if not enabled_rels:
            matched_rel_id = sorted_rels[0].get("relationship_id")
            return self._deny(
                rule_id=AuthRuleId.R_006_DISABLED_RELATIONSHIP.value,
                reason=(
                    f"Configured relationship '{matched_rel_id}' between "
                    f"'{request.source_id}' and '{request.target_id}' is disabled."
                ),
                request=request,
                matched_relationship_id=matched_rel_id,
            )

        # ── Step 7: Rule R-007 — Check Permission Granted ─────────────
        matching_rels = [
            r for r in enabled_rels
            if self._grants_permission(r.get("permissions", []), request)
        ]

        if not matching_rels:
            all_granted = sorted(list({p for r in enabled_rels for p in r.get("permissions", [])}))
            matched_rel_id = enabled_rels[0].get("relationship_id")
            return self._deny(
                rule_id=AuthRuleId.R_007_PERMISSION_DENIED.value,
                reason=(
                    f"Requested permission '{requested_perm}' is not granted by enabled "
                    f"relationship(s) between '{request.source_id}' and '{request.target_id}' "
                    f"(granted permissions: {all_granted})."
                ),
                request=request,
                matched_relationship_id=matched_rel_id,
                allowed_permissions=all_granted,
            )

        # Primary matching relationship
        selected_rel = matching_rels[0]
        selected_rel_id = selected_rel.get("relationship_id")
        granted_permissions = selected_rel.get("permissions", [])

        # ── Step 8: Rule R-008 — Sensitive Resource / Insufficient Trust
        target_sensitivity = target_node.get("sensitivity", 0)
        source_trust = source_node.get("trust_score", 50)

        # Also check requested resource_id if specified and exists
        if request.resource_id and self._graph.has_node(request.resource_id):
            res_node = self._graph.get_node(request.resource_id)
            target_sensitivity = max(target_sensitivity, res_node.get("sensitivity", 0))

        if target_sensitivity >= self._config.sensitive_threshold:
            if source_trust < self._config.sensitive_min_trust:
                return self._deny(
                    rule_id=AuthRuleId.R_008_SENSITIVE_TRUST.value,
                    reason=(
                        f"Access denied to sensitive target '{request.target_id}' "
                        f"(sensitivity: {target_sensitivity}): source agent trust score "
                        f"{source_trust} is below required threshold {self._config.sensitive_min_trust}."
                    ),
                    request=request,
                    matched_relationship_id=selected_rel_id,
                    allowed_permissions=granted_permissions,
                )

        # ── Step 9: Rule R-010 — Valid Request (ALLOW) ────────────────
        return AuthorizationResult(
            decision=AuthDecision.ALLOW,
            rule_id=AuthRuleId.R_010_ALLOW.value,
            reason=(
                f"Access granted: relationship '{selected_rel_id}' authorizes "
                f"'{requested_perm}' from '{request.source_id}' to '{request.target_id}'."
            ),
            triggered_rules=[AuthRuleId.R_010_ALLOW.value],
            source_id=request.source_id,
            target_id=request.target_id,
            requested_permission=requested_perm,
            allowed_permissions=granted_permissions,
            matched_relationship_id=selected_rel_id,
            risk_score=0.0,
            severity=RiskLevel.LOW,
            decision_timestamp=datetime.now(timezone.utc),
        )

    # ── Helpers ────────────────────────────────────

    def _deny(
        self,
        rule_id: str,
        reason: str,
        request: AuthorizationRequest,
        matched_relationship_id: str | None = None,
        allowed_permissions: list[str] | None = None,
        path_info: dict | None = None,
    ) -> AuthorizationResult:
        """Construct a standardized denial result."""
        return AuthorizationResult(
            decision=AuthDecision.DENY,
            rule_id=rule_id,
            reason=reason,
            triggered_rules=[rule_id],
            source_id=request.source_id,
            target_id=request.target_id,
            requested_permission=request.effective_permission,
            allowed_permissions=allowed_permissions or [],
            matched_relationship_id=matched_relationship_id,
            path_info=path_info,
            risk_score=0.0,
            severity=RiskLevel.LOW,
            decision_timestamp=datetime.now(timezone.utc),
        )

    def _is_active_status(self, status: Any, is_agent: bool) -> bool:
        """Check if an entity status represents active state."""
        status_val = status.value if hasattr(status, "value") else str(status)
        if is_agent:
            return status_val == AgentStatus.ACTIVE.value
        return status_val == NodeStatus.ACTIVE.value

    def _grants_permission(
        self,
        granted_permissions: list[str],
        request: AuthorizationRequest,
    ) -> bool:
        """Check whether granted permissions cover the requested permission or action."""
        granted_upper = {p.upper().strip() for p in granted_permissions}

        # 1. Direct permission match
        if request.effective_permission in granted_upper:
            return True

        # 2. Action-compatible permission matching
        action_upper = request.action.upper().strip()
        compatible_perms = ACTION_PERMISSION_MAP.get(action_upper, {action_upper})
        if any(cp in granted_upper for cp in compatible_perms):
            return True

        return False

    def _find_graph_path(
        self,
        source_id: str,
        target_id: str,
    ) -> tuple[bool, list[str]]:
        """Check if an indirect (multi-hop >= 2 hops) directed path exists in the underlying graph."""
        nx_graph = self._graph._graph
        if nx.has_path(nx_graph, source_id, target_id):
            path = nx.shortest_path(nx_graph, source_id, target_id)
            if len(path) > 2:  # at least 2 hops (source -> intermediate -> target)
                return True, path
        return False, []
