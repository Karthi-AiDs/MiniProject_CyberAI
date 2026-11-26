"""
CyberSentinel — Incident Correlation Engine

Correlates security signals, runtime events, attack propagation paths,
risk assessments, blast radius results, and containment plans into
deterministic, explainable incidents with ordered timelines.

STRICT SAFETY GUARANTEE:
This engine is analytical and read-only. It never modifies telemetry events,
graphs, baselines, signals, or containment recommendations.
"""

from datetime import datetime, timezone
import hashlib
from typing import Any

from app.common.enums import IncidentStatus, RiskLevel
from app.incidents.config import IncidentConfig
from app.incidents.models import (
    CorrelatedIncident,
    IncidentCorrelationRequest,
    IncidentCorrelationResult,
    TimelineEntry,
)
from app.models.attack_path import AttackPath
from app.models.blast_radius import BlastRadius
from app.models.event import RuntimeEvent
from app.models.risk import RiskAssessment
from app.models.signal import SecuritySignal
from app.propagation.models import PropagationResult
from app.containment.models import ContainmentPlan


SEVERITY_RANK = {
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


class IncidentCorrelationEngine:
    """Deterministic, explainable incident correlation engine."""

    def __init__(self, config: IncidentConfig | None = None):
        self._config = config or IncidentConfig()

    @property
    def config(self) -> IncidentConfig:
        return self._config

    # ══════════════════════════════════════════════
    # PRIMARY CORRELATION API
    # ══════════════════════════════════════════════

    def correlate(
        self,
        request: IncidentCorrelationRequest | None = None,
        *,
        signals: list[SecuritySignal] | None = None,
        events: list[RuntimeEvent] | None = None,
        propagation_results: list[PropagationResult] | None = None,
        attack_paths: list[AttackPath] | None = None,
        risk_assessments: list[RiskAssessment] | None = None,
        blast_radius_results: list[BlastRadius] | None = None,
        containment_plans: list[ContainmentPlan] | None = None,
    ) -> IncidentCorrelationResult:
        """Correlates security signals and telemetry into structured incidents.

        Args:
            request: Optional pre-constructed IncidentCorrelationRequest.
            signals: Optional list of security signals.
            events: Optional list of runtime events.
            propagation_results: Optional propagation analysis findings.
            attack_paths: Optional attack paths.
            risk_assessments: Optional risk assessment outputs.
            blast_radius_results: Optional blast radius outputs.
            containment_plans: Optional containment plans.

        Returns:
            IncidentCorrelationResult with correlated incidents and ordered timelines.
        """
        req = request or IncidentCorrelationRequest(
            signals=signals or [],
            events=events or [],
            propagation_results=propagation_results or [],
            attack_paths=attack_paths or [],
            risk_assessments=risk_assessments or [],
            blast_radius_results=blast_radius_results or [],
            containment_plans=containment_plans or [],
        )

        # 1. Deduplicate signals and events by ID
        unique_signals = self._deduplicate_signals(req.signals)
        unique_events = self._deduplicate_events(req.events)

        if not unique_signals and not unique_events:
            return IncidentCorrelationResult(
                incidents=[],
                total_incidents=0,
                total_signals_correlated=0,
                total_events_correlated=0,
                unassociated_signals=[],
                summary="No signals or events provided for incident correlation.",
                limitations=["No input evidence supplied."],
            )

        # Enforce maximum evidence items limit
        if len(unique_signals) > self._config.max_evidence_items:
            unique_signals = unique_signals[: self._config.max_evidence_items]

        # 2. Extract signal metadata for fast comparison
        sig_meta = [self._extract_signal_meta(s) for s in unique_signals]

        # 3. Build correlation links (Pairwise graph)
        n = len(unique_signals)
        adj: dict[int, list[tuple[int, str]]] = {i: [] for i in range(n)}

        for i in range(n):
            for j in range(i + 1, n):
                link_reasons = self._evaluate_pairwise_rules(
                    sig_meta[i],
                    sig_meta[j],
                    unique_signals[i],
                    unique_signals[j],
                    req.attack_paths,
                    req.propagation_results,
                )
                if link_reasons:
                    reason_str = "; ".join(link_reasons)
                    adj[i].append((j, reason_str))
                    adj[j].append((i, reason_str))

        # 4. Extract connected components
        visited: set[int] = set()
        components: list[list[int]] = []
        component_reasons: list[list[str]] = []

        for i in range(n):
            if i not in visited:
                comp: list[int] = []
                reasons_set: set[str] = set()
                queue = [i]
                visited.add(i)

                while queue:
                    curr = queue.pop(0)
                    comp.append(curr)
                    for neighbor, reason in adj[curr]:
                        reasons_set.add(reason)
                        if neighbor not in visited:
                            visited.add(neighbor)
                            queue.append(neighbor)

                components.append(comp)
                component_reasons.append(sorted(list(reasons_set)))

        # 5. Assemble CorrelatedIncident objects
        incidents: list[CorrelatedIncident] = []
        unassociated: list[str] = []

        for comp_indices, reasons in zip(components, component_reasons):
            member_signals = [unique_signals[idx] for idx in comp_indices]

            # Enforce minimum signals threshold
            if len(member_signals) < self._config.min_signals_for_incident:
                for s in member_signals:
                    unassociated.append(s.signal_id)
                continue

            incident = self._build_incident(
                signals=member_signals,
                reasons=reasons,
                all_events=unique_events,
                risk_assessments=req.risk_assessments,
                blast_radius_results=req.blast_radius_results,
                containment_plans=req.containment_plans,
                attack_paths=req.attack_paths,
                propagation_results=req.propagation_results,
            )
            incidents.append(incident)

        # 6. Sort incidents deterministically
        incidents.sort(key=lambda inc: (inc.first_seen, inc.incident_id))

        total_sigs = sum(len(inc.signal_ids) for inc in incidents)
        total_evts = sum(len(inc.event_ids) for inc in incidents)

        summary = (
            f"Correlated {len(unique_signals)} signal(s) and {len(unique_events)} event(s) "
            f"into {len(incidents)} incident(s)."
        )

        return IncidentCorrelationResult(
            incidents=incidents,
            total_incidents=len(incidents),
            total_signals_correlated=total_sigs,
            total_events_correlated=total_evts,
            unassociated_signals=unassociated,
            summary=summary,
            limitations=[
                "Incident correlation is an analytical grouping of evidence; it does not confirm attack success or compromise.",
                "Timeline ordering reflects recorded telemetry timestamps, not verified causation."
            ],
        )

    def correlate_signals(self, signals: list[SecuritySignal], **kwargs) -> IncidentCorrelationResult:
        """Convenience method to correlate a list of SecuritySignals."""
        return self.correlate(signals=signals, **kwargs)

    def correlate_events(self, events: list[RuntimeEvent], **kwargs) -> IncidentCorrelationResult:
        """Convenience method to correlate events with minimal context."""
        return self.correlate(events=events, **kwargs)

    # ══════════════════════════════════════════════
    # CORRELATION RULES EVALUATION
    # ══════════════════════════════════════════════

    def _evaluate_pairwise_rules(
        self,
        meta_i: dict[str, Any],
        meta_j: dict[str, Any],
        sig_i: SecuritySignal,
        sig_j: SecuritySignal,
        attack_paths: list[AttackPath],
        propagation_results: list[PropagationResult],
    ) -> list[str]:
        """Evaluates deterministic pairwise correlation rules between two signals."""
        reasons: list[str] = []

        # Temporal delta
        t_i = sig_i.timestamp if sig_i.timestamp.tzinfo else sig_i.timestamp.replace(tzinfo=timezone.utc)
        t_j = sig_j.timestamp if sig_j.timestamp.tzinfo else sig_j.timestamp.replace(tzinfo=timezone.utc)
        dt = abs((t_i - t_j).total_seconds())
        within_window = dt <= self._config.time_window_seconds

        # Rule 1: Shared Underlying Event ID (links exact same event)
        if self._config.enable_shared_event:
            ev_i = meta_i.get("event_id")
            ev_j = meta_j.get("event_id")
            if ev_i and ev_j and ev_i == ev_j:
                reasons.append(f"Shared underlying runtime event '{ev_i}'")

        # Rules 2 & 3 require temporal proximity
        if within_window:
            src_i = meta_i.get("source_id")
            src_j = meta_j.get("source_id")
            tgt_i = meta_i.get("target_id")
            tgt_j = meta_j.get("target_id")

            # Rule 2: Shared Source Entity
            if self._config.enable_shared_source and src_i and src_j and src_i == src_j:
                reasons.append(f"Shared source entity '{src_i}' within temporal window ({dt:.1f}s)")

            # Rule 3: Shared Target Entity
            if self._config.enable_shared_target and tgt_i and tgt_j and tgt_i == tgt_j:
                reasons.append(f"Shared target entity '{tgt_i}' within temporal window ({dt:.1f}s)")

            # Rule 4: Shared Propagation Path / Target Overlap
            if self._config.enable_propagation_overlap:
                if self._check_path_overlap(src_i, tgt_i, src_j, tgt_j, attack_paths, propagation_results):
                    reasons.append(f"Overlapping propagation path connecting '{src_i}' and '{tgt_j}'")

            # Rule 5: Causal Delegation / Target-to-Source Chain
            if (tgt_i and src_j and tgt_i == src_j) or (tgt_j and src_i and tgt_j == src_i):
                reasons.append(f"Direct delegation chain ({tgt_i or tgt_j} -> {src_j or src_i}) within temporal window")

        return reasons

    def _check_path_overlap(
        self,
        src_i: str | None,
        tgt_i: str | None,
        src_j: str | None,
        tgt_j: str | None,
        attack_paths: list[AttackPath],
        propagation_results: list[PropagationResult],
    ) -> bool:
        """Checks if signals share attack paths or reach the same sensitive targets."""
        nodes_i = {src_i, tgt_i} - {None}
        nodes_j = {src_j, tgt_j} - {None}

        for path in attack_paths:
            path_nodes = set(path.nodes)
            if nodes_i.intersection(path_nodes) and nodes_j.intersection(path_nodes):
                return True

        for prop in propagation_results:
            prop_nodes = set(prop.reachable_nodes) | {prop.source_id}
            if nodes_i.intersection(prop_nodes) and nodes_j.intersection(prop_nodes):
                return True

        return False

    # ══════════════════════════════════════════════
    # INCIDENT & TIMELINE ASSEMBLY
    # ══════════════════════════════════════════════

    def _build_incident(
        self,
        signals: list[SecuritySignal],
        reasons: list[str],
        all_events: list[RuntimeEvent],
        risk_assessments: list[RiskAssessment],
        blast_radius_results: list[BlastRadius],
        containment_plans: list[ContainmentPlan],
        attack_paths: list[AttackPath],
        propagation_results: list[PropagationResult],
    ) -> CorrelatedIncident:
        """Constructs a deterministic, explainable CorrelatedIncident."""
        # 1. Determine sources, targets, and signal IDs
        signal_ids = sorted(list({s.signal_id for s in signals}))
        source_ids = sorted(list({
            str(self._extract_signal_meta(s)["source_id"])
            for s in signals
            if self._extract_signal_meta(s).get("source_id") is not None
        }))
        target_ids = sorted(list({
            str(self._extract_signal_meta(s)["target_id"])
            for s in signals
            if self._extract_signal_meta(s).get("target_id") is not None
        }))

        primary_source = source_ids[0] if source_ids else "unknown"
        primary_target = target_ids[0] if target_ids else None

        # 2. Correlate associated runtime events
        event_ids_from_signals: set[str] = {
            str(self._extract_signal_meta(s)["event_id"])
            for s in signals
            if self._extract_signal_meta(s).get("event_id") is not None
        }

        associated_events: list[RuntimeEvent] = []
        for ev in all_events:
            if ev.event_id in event_ids_from_signals or (
                ev.source_id in source_ids and ev.target_id in target_ids
            ):
                associated_events.append(ev)

        event_ids = sorted(list(event_ids_from_signals | {str(ev.event_id) for ev in associated_events}))

        # 3. Assemble unified chronological timeline
        timeline_entries: list[TimelineEntry] = []

        for s in signals:
            t = s.timestamp if s.timestamp.tzinfo else s.timestamp.replace(tzinfo=timezone.utc)
            meta = self._extract_signal_meta(s)
            timeline_entries.append(
                TimelineEntry(
                    timestamp=t,
                    entry_type="SIGNAL",
                    entry_id=s.signal_id,
                    source_id=meta.get("source_id") or primary_source,
                    target_id=meta.get("target_id") or (primary_target or ""),
                    description=s.description,
                    details={"rule_id": s.rule_id, "score": s.score, "severity": s.severity.value},
                )
            )

        for ev in associated_events:
            t = ev.timestamp if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=timezone.utc)
            timeline_entries.append(
                TimelineEntry(
                    timestamp=t,
                    entry_type="EVENT",
                    entry_id=ev.event_id,
                    source_id=ev.source_id,
                    target_id=ev.target_id,
                    description=f"Action '{ev.action}' on {ev.target_type.value}",
                    details={"action": ev.action, "status": ev.status.value},
                )
            )

        # Sort timeline deterministically
        timeline_entries.sort(key=lambda e: (e.timestamp, 0 if e.entry_type == "EVENT" else 1, e.entry_id))

        first_seen = timeline_entries[0].timestamp if timeline_entries else datetime.now(timezone.utc)
        last_seen = timeline_entries[-1].timestamp if timeline_entries else first_seen

        # 4. Synthesize severity and risk
        highest_severity = max(signals, key=lambda s: SEVERITY_RANK.get(s.severity, 1)).severity

        # Cross-phase risk matching
        matched_risk = next(
            (r for r in risk_assessments if getattr(r, "source_id", None) in source_ids),
            None
        )
        risk_score = matched_risk.risk_score if matched_risk else max(s.score for s in signals)
        risk_assessment_id = getattr(matched_risk, "assessment_id", None) if matched_risk else None

        # Cross-phase blast radius matching
        matched_blast = next(
            (b for b in blast_radius_results if getattr(b, "source_id", None) in source_ids),
            None
        )
        blast_score = matched_blast.score if matched_blast else 0.0

        # Cross-phase containment matching
        matched_containment = next(
            (c for c in containment_plans if c.source_id in source_ids),
            None
        )
        containment_status = matched_containment.status if matched_containment else "NONE"
        containment_rec_ids = (
            [r.target_id for r in matched_containment.recommendations]
            if matched_containment else []
        )

        # Matched attack paths (strictly scoped to incident source_ids)
        matched_paths = sorted(list({
            p.path_id for p in attack_paths
            if p.source_id in source_ids
        }))

        # 5. Deterministic Incident ID Generation
        canonical_key = "|".join([
            ",".join(signal_ids),
            ",".join(event_ids),
            first_seen.isoformat(),
        ])
        digest = hashlib.sha256(canonical_key.encode("utf-8")).hexdigest()[:12]
        incident_id = f"inc-{digest}"

        correlation_reasons = reasons if reasons else ["Single detected security signal"]
        detection_reason = "; ".join(correlation_reasons)

        return CorrelatedIncident(
            incident_id=incident_id,
            severity=highest_severity,
            status=IncidentStatus.OPEN,
            source_id=primary_source,
            target_id=primary_target,
            event_ids=event_ids,
            attack_paths=matched_paths,
            risk_score=round(risk_score, 1),
            blast_radius_score=round(blast_score, 1),
            detection_reason=detection_reason,
            containment_status=containment_status,
            first_seen=first_seen,
            last_seen=last_seen,
            created_at=first_seen,
            updated_at=last_seen,
            signal_ids=signal_ids,
            source_ids=source_ids,
            target_ids=target_ids,
            correlation_reasons=correlation_reasons,
            timeline=timeline_entries,
            signals=signals,
            risk_assessment_id=risk_assessment_id,
            containment_recommendation_ids=containment_rec_ids,
            limitations=[
                "Incident correlation reflects structural and temporal proximity; it does not constitute proof of compromise.",
                "Timeline entries reflect telemetry timestamp ordering."
            ],
        )

    # ══════════════════════════════════════════════
    # HELPER EXTRACTION & DEDUPLICATION METHODS
    # ══════════════════════════════════════════════

    def _extract_signal_meta(self, signal: SecuritySignal) -> dict[str, Any]:
        """Extracts source_id, target_id, and event_id from a SecuritySignal."""
        meta: dict[str, Any] = {"source_id": None, "target_id": None, "event_id": None}
        if isinstance(signal.evidence, dict):
            meta["source_id"] = signal.evidence.get("source_id")
            meta["target_id"] = (
                signal.evidence.get("target_id")
                or signal.evidence.get("resource_id")
                or signal.evidence.get("tool_id")
            )
            meta["event_id"] = signal.evidence.get("event_id")
        return meta

    def _deduplicate_signals(self, signals: list[SecuritySignal]) -> list[SecuritySignal]:
        """Deduplicates signals by signal_id while preserving stable order."""
        seen: set[str] = set()
        deduped: list[SecuritySignal] = []
        for s in signals:
            if s.signal_id not in seen:
                seen.add(s.signal_id)
                deduped.append(s)
        return deduped

    def _deduplicate_events(self, events: list[RuntimeEvent]) -> list[RuntimeEvent]:
        """Deduplicates events by event_id while preserving stable order."""
        seen: set[str] = set()
        deduped: list[RuntimeEvent] = []
        for e in events:
            if e.event_id not in seen:
                seen.add(e.event_id)
                deduped.append(e)
        return deduped
