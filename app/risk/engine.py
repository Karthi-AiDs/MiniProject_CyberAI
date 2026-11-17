"""
CyberSentinel — Risk Assessment Engine

Evaluates security signals, propagation findings, and authorization decisions
to produce deterministic, explainable, evidence-backed risk scores and levels.

Strictly non-invasive: does not mutate graph, telemetry, baselines, authorization,
or signal state, and returns scored copies of AttackPaths without modifying inputs.
"""

from typing import Any
from uuid import uuid4

from app.common.enums import AuthDecision, RiskLevel
from app.models.attack_path import AttackPath
from app.models.authorization import AuthorizationResult
from app.models.signal import SecuritySignal
from app.propagation.models import PropagationResult
from app.risk.config import RiskConfig
from app.risk.models import (
    RiskAssessmentRequest,
    RiskAssessmentResult,
    RiskFactorContribution,
)


class RiskEngine:
    """Deterministic, explainable Risk Assessment Engine.

    Combines evidence from:
    1. Threat Detection Signals (scores, severities, rule IDs)
    2. Attack Propagation Analysis (reachable nodes, sensitive targets, path depth)
    3. Authorization Decisions (denial rule, denial reason, risk severity)

    Guarantees:
    - Bounded in [0.0, 100.0] with configurable RiskLevel classification.
    - Deterministic: identical inputs yield identical outputs.
    - Zero side-effects: no input mutations; returns scored copies of AttackPaths.
    - Transparent factor breakdown with explicit limitation tracking for missing data.
    """

    def __init__(self, config: RiskConfig | None = None) -> None:
        self._config = config or RiskConfig()

    @property
    def config(self) -> RiskConfig:
        """Access current risk configuration."""
        return self._config

    # ── High-Level Public API ────────────────────────────────────────────────

    def assess(
        self,
        request: RiskAssessmentRequest | None = None,
        *,
        signals: list[SecuritySignal] | None = None,
        propagation: PropagationResult | None = None,
        attack_paths: list[AttackPath] | None = None,
        authorization_result: AuthorizationResult | None = None,
        source_id: str | None = None,
    ) -> RiskAssessmentResult:
        """Evaluate combined threat risk across all provided evidence sources.

        Accepts either a validated RiskAssessmentRequest or individual keyword arguments.

        Args:
            request: Optional structured request container.
            signals: Optional list of SecuritySignals.
            propagation: Optional PropagationResult from Phase 8.
            attack_paths: Optional list of candidate AttackPath objects.
            authorization_result: Optional AuthorizationResult from Phase 6.
            source_id: Optional identifier of the originating entity.

        Returns:
            RiskAssessmentResult carrying composite risk score, risk level,
            detailed factor breakdown, scored path copies, and explanation.
        """
        # Resolve inputs
        req_signals = list(request.signals if request else (signals or []))
        req_propagation = request.propagation if request else propagation
        req_paths = list(request.attack_paths if request else (attack_paths or []))
        req_auth = request.authorization_result if request else authorization_result
        req_source_id = (request.source_id if request else None) or source_id

        # Merge propagation paths if provided in PropagationResult and not explicit
        if req_propagation and not req_paths:
            req_paths = list(req_propagation.paths)

        if not req_source_id and req_propagation:
            req_source_id = req_propagation.source_id
        elif not req_source_id and req_signals:
            # Attempt to resolve source_id from first signal evidence
            req_source_id = req_signals[0].evidence.get("source_id")

        # 1. Evaluate individual factors
        factors: list[RiskFactorContribution] = []
        limitations: list[str] = []

        sig_factor = self._evaluate_signals(req_signals)
        factors.append(sig_factor)
        if not req_signals:
            limitations.append("No detection signals provided; signal factor contribution is 0.0.")

        prop_factor = self._evaluate_propagation(req_propagation, req_paths)
        factors.append(prop_factor)
        if not req_propagation and not req_paths:
            limitations.append(
                "No propagation data provided; asset exposure and reachability are unassessed."
            )

        auth_factor = self._evaluate_authorization(req_auth)
        factors.append(auth_factor)
        if not req_auth:
            limitations.append(
                "No authorization decision provided; policy violation contribution is 0.0."
            )

        # 2. Calculate composite score
        composite_score = self._calculate_composite_score(factors)
        risk_level = self._config.score_to_risk_level(composite_score)

        # 3. Assess individual attack paths (returning copies with .risk assigned)
        scored_paths = [
            self.assess_attack_path(p, signals=req_signals)
            for p in req_paths
        ]

        # 4. Generate human-readable explanation
        explanation = self._build_explanation(composite_score, risk_level, factors)

        # 5. Compile structured evidence
        evidence_summary: dict[str, Any] = {
            "factor_scores": {f.factor_name: f.raw_score for f in factors},
            "factor_weights": {f.factor_name: f.weight for f in factors},
            "signal_count": len(req_signals),
            "attack_path_count": len(scored_paths),
            "authorization_decision": req_auth.decision.value if req_auth else None,
            "max_path_risk": max([p.risk for p in scored_paths], default=0.0),
        }

        return RiskAssessmentResult(
            assessment_id=f"risk-{uuid4().hex[:12]}",
            risk_score=composite_score,
            risk_level=risk_level,
            source_id=req_source_id,
            signals=req_signals,
            factors=factors,
            attack_paths=scored_paths,
            explanation=explanation,
            evidence=evidence_summary,
            limitations=limitations,
        )

    def assess_signal(
        self,
        signal: SecuritySignal,
        *,
        propagation: PropagationResult | None = None,
        authorization_result: AuthorizationResult | None = None,
    ) -> RiskAssessmentResult:
        """Evaluate risk for a single SecuritySignal with optional context.

        Args:
            signal: The SecuritySignal to assess.
            propagation: Optional PropagationResult relevant to the signal.
            authorization_result: Optional AuthorizationResult relevant to the signal.

        Returns:
            RiskAssessmentResult for the signal.
        """
        source_id = signal.evidence.get("source_id")
        return self.assess(
            signals=[signal],
            propagation=propagation,
            authorization_result=authorization_result,
            source_id=source_id,
        )

    def assess_attack_path(
        self,
        path: AttackPath,
        *,
        signals: list[SecuritySignal] | None = None,
        target_sensitivity: int | None = None,
    ) -> AttackPath:
        """Calculate and assign risk score for a single candidate AttackPath.

        CRITICAL REQUIREMENT: This method returns a validated COPY of the AttackPath
        with `.risk` populated, leaving the input AttackPath completely unmodified.

        Risk Formula for an AttackPath:
        1. Base target score: If path has sensitive targets, base is max target sensitivity
           (or target_sensitivity parameter, default 80.0). If no sensitive targets, base is 25.0.
        2. Proximity factor: Direct access (depth 1) = 1.0; subsequent hops decay by
           depth_proximity_decay^(depth - 1) (default 0.85). Direct attacks present higher
           immediate exposure than distant indirect hops.
        3. Signal modifier: If any high or critical signals are associated with the path,
           add up to +15.0 risk bonus.
        4. Bounded strictly in [0.0, 100.0] and rounded to 2 decimal places.

        Args:
            path: Original AttackPath (not mutated).
            signals: Optional signals associated with the path's source or traversal.
            target_sensitivity: Optional explicit sensitivity rating of the destination.

        Returns:
            New AttackPath instance with risk score populated.
        """
        # 1. Base sensitivity
        if target_sensitivity is not None:
            base_score = float(target_sensitivity)
        elif path.sensitive_targets:
            # Sensitive targets exist along or at the end of the path
            base_score = float(self._config.sensitive_threshold)
            if len(path.sensitive_targets) > 1:
                base_score = min(100.0, base_score + 10.0)
        else:
            base_score = 25.0

        # 2. Depth proximity decay: direct = depth 1 -> factor 1.0; depth 2 -> 0.85, etc.
        effective_depth = max(1, path.depth)
        decay_factor = self._config.depth_proximity_decay ** (effective_depth - 1)
        proximity_score = base_score * decay_factor

        # 3. Signal modifier
        signal_bonus = 0.0
        if signals:
            max_sig_score = max([s.score for s in signals], default=0.0)
            signal_bonus = max_sig_score * 0.15  # Up to 15 points from active alerts

        path_risk = min(100.0, proximity_score + signal_bonus)
        path_risk = max(0.0, round(path_risk, 2))

        # Return a copy without mutating the original path
        return path.model_copy(update={"risk": path_risk})

    def assess_paths(
        self,
        paths: list[AttackPath],
        *,
        signals: list[SecuritySignal] | None = None,
    ) -> list[AttackPath]:
        """Assess a list of attack paths, returning scored copies."""
        return [self.assess_attack_path(p, signals=signals) for p in paths]

    # ── Internal Factor Evaluation ───────────────────────────────────────────

    def _evaluate_signals(self, signals: list[SecuritySignal]) -> RiskFactorContribution:
        """Evaluate detection signals avoiding duplicate-evidence inflation."""
        if not signals:
            return RiskFactorContribution(
                factor_name="detection_signals",
                raw_score=0.0,
                weight=self._config.signal_weight,
                weighted_score=0.0,
                description="No detection signals observed.",
                evidence={"signal_count": 0},
            )

        # Deduplicate signals by rule_id and category to prevent identical alerts
        # from inflating the risk score.
        deduped_signals: list[SecuritySignal] = []
        seen_keys: set[str] = set()

        for s in signals:
            key = f"{s.rule_id}:{s.category.value}:{round(s.score, 1)}"
            if key not in seen_keys:
                seen_keys.add(key)
                deduped_signals.append(s)

        # Primary anchor is the highest-scoring alert
        sorted_signals = sorted(deduped_signals, key=lambda x: x.score, reverse=True)
        primary_score = sorted_signals[0].score

        # Additional distinct alerts contribute with diminishing returns
        secondary_contrib = sum(
            s.score * self._config.signal_diminishing_factor
            for s in sorted_signals[1:]
        )

        raw_score = min(100.0, primary_score + secondary_contrib)

        # Severity floor: Critical signals guarantee at least high-level risk
        has_critical = any(s.severity == RiskLevel.CRITICAL for s in signals)
        has_high = any(s.severity == RiskLevel.HIGH for s in signals)

        if has_critical:
            raw_score = max(raw_score, 75.0)
        elif has_high:
            raw_score = max(raw_score, 50.0)

        raw_score = round(raw_score, 2)
        weighted_score = round(raw_score * self._config.signal_weight, 2)

        desc = (
            f"Evaluated {len(signals)} signals ({len(deduped_signals)} distinct). "
            f"Primary anchor: {primary_score:.1f} ({sorted_signals[0].rule_id})."
        )

        evidence = {
            "total_signals": len(signals),
            "distinct_signals": len(deduped_signals),
            "primary_rule_id": sorted_signals[0].rule_id,
            "primary_score": primary_score,
            "diminishing_contribution": round(secondary_contrib, 2),
            "severities": [s.severity.value for s in deduped_signals],
        }

        return RiskFactorContribution(
            factor_name="detection_signals",
            raw_score=raw_score,
            weight=self._config.signal_weight,
            weighted_score=weighted_score,
            description=desc,
            evidence=evidence,
        )

    def _evaluate_propagation(
        self,
        propagation: PropagationResult | None,
        paths: list[AttackPath],
    ) -> RiskFactorContribution:
        """Evaluate propagation exposure across sensitive targets, reachability, and depth."""
        if not propagation and not paths:
            return RiskFactorContribution(
                factor_name="propagation_exposure",
                raw_score=0.0,
                weight=self._config.propagation_weight,
                weighted_score=0.0,
                description="No propagation or attack path evidence available.",
                evidence={"has_propagation_data": False},
            )

        cfg = self._config

        # 1. Sensitive target sub-score
        sensitive_target_set: set[str] = set()
        if propagation:
            sensitive_target_set.update(propagation.sensitive_targets)
        for p in paths:
            sensitive_target_set.update(p.sensitive_targets)

        if sensitive_target_set:
            # Reaching sensitive assets is a primary threat driver
            sens_count = len(sensitive_target_set)
            sens_score = min(100.0, float(cfg.sensitive_threshold) + (sens_count - 1) * 10.0)
        else:
            sens_score = 0.0

        # 2. Reachability scope sub-score
        reachable_count = 0
        if propagation:
            reachable_count = len(propagation.reachable_nodes)
        else:
            # Fallback: distinct nodes visited across paths
            unique_nodes = {n for p in paths for n in p.nodes}
            reachable_count = len(unique_nodes)

        reach_score = min(100.0, (reachable_count / cfg.max_reachability_nodes) * 100.0)

        # 3. Path depth & proximity sub-score
        # Shorter paths to targets mean immediate, direct exposure (higher risk).
        # Deeper paths indicate wide propagation potential.
        if paths:
            min_depth = min([max(1, p.depth) for p in paths])
            # Direct proximity (depth 1) gives highest exposure score
            depth_score = max(20.0, 100.0 * (cfg.depth_proximity_decay ** (min_depth - 1)))
        elif propagation and propagation.max_depth > 0:
            depth_score = min(100.0, propagation.max_depth * 20.0)
        else:
            depth_score = 0.0

        # Weighted combination of propagation sub-factors
        sub_total_weight = cfg.sensitive_target_weight + cfg.reachability_weight + cfg.depth_weight
        raw_score = (
            (sens_score * cfg.sensitive_target_weight)
            + (reach_score * cfg.reachability_weight)
            + (depth_score * cfg.depth_weight)
        ) / sub_total_weight

        raw_score = round(max(0.0, min(100.0, raw_score)), 2)
        weighted_score = round(raw_score * cfg.propagation_weight, 2)

        desc = (
            f"Propagation exposure: {len(sensitive_target_set)} sensitive targets reachable, "
            f"{reachable_count} reachable nodes, {len(paths)} candidate paths."
        )

        evidence = {
            "sensitive_targets": sorted(list(sensitive_target_set)),
            "sensitive_target_count": len(sensitive_target_set),
            "sensitive_sub_score": round(sens_score, 2),
            "reachable_nodes_count": reachable_count,
            "reachability_sub_score": round(reach_score, 2),
            "depth_sub_score": round(depth_score, 2),
            "candidate_paths_count": len(paths),
        }

        return RiskFactorContribution(
            factor_name="propagation_exposure",
            raw_score=raw_score,
            weight=cfg.propagation_weight,
            weighted_score=weighted_score,
            description=desc,
            evidence=evidence,
        )

    def _evaluate_authorization(
        self,
        authorization_result: AuthorizationResult | None,
    ) -> RiskFactorContribution:
        """Evaluate authorization decision evidence without re-executing policies."""
        if not authorization_result:
            return RiskFactorContribution(
                factor_name="authorization_denial",
                raw_score=0.0,
                weight=self._config.authorization_weight,
                weighted_score=0.0,
                description="No authorization decision provided.",
                evidence={"has_auth_result": False},
            )

        if authorization_result.decision == AuthDecision.ALLOW:
            return RiskFactorContribution(
                factor_name="authorization_denial",
                raw_score=0.0,
                weight=self._config.authorization_weight,
                weighted_score=0.0,
                description="Operation was permitted by authorization policy.",
                evidence={
                    "decision": "ALLOW",
                    "rule_id": authorization_result.rule_id,
                },
            )

        # Authorization DENY
        rule_id = authorization_result.rule_id
        if authorization_result.risk_score > 0.0:
            raw_score = authorization_result.risk_score
        else:
            raw_score = self._config.rule_severity_scores.get(
                rule_id, self._config.denial_default_score
            )

        raw_score = round(max(0.0, min(100.0, raw_score)), 2)
        weighted_score = round(raw_score * self._config.authorization_weight, 2)

        desc = (
            f"Action denied by policy rule {rule_id}: {authorization_result.reason}"
        )

        evidence = {
            "decision": "DENY",
            "rule_id": rule_id,
            "reason": authorization_result.reason,
            "triggered_rules": authorization_result.triggered_rules,
            "requested_permission": authorization_result.requested_permission,
        }

        return RiskFactorContribution(
            factor_name="authorization_denial",
            raw_score=raw_score,
            weight=self._config.authorization_weight,
            weighted_score=weighted_score,
            description=desc,
            evidence=evidence,
        )

    def _calculate_composite_score(
        self,
        factors: list[RiskFactorContribution],
    ) -> float:
        """Calculate normalized composite score from active evidence factors.

        If only a subset of evidence sources are present, normalizes weights
        proportionally among active factors so missing data does not dilute score.
        If no evidence exists at all, returns 0.0.
        """
        active_factors = [f for f in factors if f.raw_score > 0.0]
        if not active_factors:
            return 0.0

        total_active_weight = sum(f.weight for f in active_factors)
        if total_active_weight <= 0.0:
            return 0.0

        # Normalized weighted sum over active evidence
        weighted_sum = sum(f.raw_score * f.weight for f in active_factors)
        composite = weighted_sum / total_active_weight

        return round(max(0.0, min(100.0, composite)), 2)

    def _build_explanation(
        self,
        composite_score: float,
        risk_level: RiskLevel,
        factors: list[RiskFactorContribution],
    ) -> str:
        """Generate human-readable summary of risk score and contributing evidence."""
        if composite_score == 0.0:
            return "Risk assessment score is 0.0 (LOW). No threat indicators, sensitive exposures, or policy violations detected."

        active = [f for f in factors if f.raw_score > 0.0]
        factor_summaries = [
            f"{f.factor_name.replace('_', ' ').title()}: {f.raw_score:.1f} (weight {f.weight:.2f})"
            for f in active
        ]

        summary_str = "; ".join(factor_summaries)
        return (
            f"Assessed as {risk_level.value} risk (score: {composite_score:.1f}/100.0). "
            f"Contributing factors: {summary_str}."
        )
