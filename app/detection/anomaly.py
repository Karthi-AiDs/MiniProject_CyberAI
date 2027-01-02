"""Offline behavioral anomaly detector using scikit-learn IsolationForest."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Sequence

from sklearn.ensemble import IsolationForest

from app.common.enums import RiskLevel, SignalCategory
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.simulation.environment import SimulationEnvironment
from app.simulation.scenarios import run_normal_operation
from app.simulation.setup import build_default_environment

FEATURE_NAMES: tuple[str, ...] = (
    "source_request_frequency",
    "unique_target_count",
    "target_sensitivity_score",
    "edge_novelty",
)


@dataclass(frozen=True)
class AnomalyAnalysisResult:
    """Summary of offline IsolationForest anomaly evaluation for an event sequence."""

    detector: str = "IsolationForest"
    flagged: bool = False
    anomaly_score: float = 0.0
    flagged_events_count: int = 0
    feature_deviations: list[str] = field(default_factory=list)
    signals: list[SecuritySignal] = field(default_factory=list)


def _build_env_lookups(
    env: SimulationEnvironment,
) -> tuple[dict[str, float], set[tuple[str, str]]]:
    sensitivity_map: dict[str, float] = {}
    for collection in (env.agents, env.tools, env.services, env.resources):
        for entity in collection:
            sensitivity_map[entity.id] = float(getattr(entity, "sensitivity", 0) or 0)

    known_edges: set[tuple[str, str]] = {
        (rel.source_id, rel.target_id)
        for rel in env.relationships
        if getattr(rel, "enabled", True)
    }
    return sensitivity_map, known_edges


def _extract_feature_matrix(
    events: Sequence[RuntimeEvent],
    sensitivity_map: dict[str, float],
    baseline_edges: set[tuple[str, str]],
) -> list[list[float]]:
    source_counts: dict[str, int] = defaultdict(int)
    source_targets: dict[str, set[str]] = defaultdict(set)
    matrix: list[list[float]] = []

    for event in events:
        source_counts[event.source_id] += 1
        source_targets[event.source_id].add(event.target_id)
        matrix.append(
            [
                float(source_counts[event.source_id]),
                float(len(source_targets[event.source_id])),
                sensitivity_map.get(event.target_id, 0.0),
                0.0 if (event.source_id, event.target_id) in baseline_edges else 1.0,
            ]
        )
    return matrix


class BehavioralAnomalyDetector:
    """Deterministic IsolationForest detector fitted on canonical benign baseline events."""

    def __init__(self, random_state: int = 42) -> None:
        self.random_state = random_state
        baseline_env = build_default_environment()
        baseline_events = run_normal_operation(baseline_env)
        self._sensitivity_map, env_edges = _build_env_lookups(baseline_env)
        self._baseline_edges = env_edges | {
            (event.source_id, event.target_id) for event in baseline_events
        }
        baseline_matrix = _extract_feature_matrix(
            baseline_events,
            self._sensitivity_map,
            self._baseline_edges,
        )

        self._model = IsolationForest(
            n_estimators=100,
            random_state=self.random_state,
            contamination="auto",
        )
        self._model.fit(baseline_matrix)
        baseline_scores = self._model.decision_function(baseline_matrix)
        self._threshold = float(min(baseline_scores)) - 1e-6
        self._baseline_max = [
            max(row[idx] for row in baseline_matrix)
            for idx in range(len(FEATURE_NAMES))
        ]

    def _explain_deviations(self, vector: list[float]) -> list[str]:
        deviations: list[str] = []
        for idx, name in enumerate(FEATURE_NAMES):
            if vector[idx] > self._baseline_max[idx]:
                deviations.append(
                    f"{name}={vector[idx]:g} (baseline_max={self._baseline_max[idx]:g})"
                )
        if not deviations:
            deviations.append("multivariate_baseline_deviation")
        return deviations

    def analyze_events(
        self,
        events: Sequence[RuntimeEvent],
        env: SimulationEnvironment | None = None,
    ) -> AnomalyAnalysisResult:
        if not events:
            return AnomalyAnalysisResult()

        if env is not None:
            sensitivity_map, _ = _build_env_lookups(env)
            merged_sensitivity = {**self._sensitivity_map, **sensitivity_map}
        else:
            merged_sensitivity = self._sensitivity_map

        matrix = _extract_feature_matrix(
            events,
            merged_sensitivity,
            self._baseline_edges,
        )
        raw_scores = self._model.decision_function(matrix)

        signals: list[SecuritySignal] = []
        all_deviations: list[str] = []
        seen_deviations: set[str] = set()
        peak_score = 0.0

        for event, vector, raw_score_val in zip(events, matrix, raw_scores):
            raw_score = float(raw_score_val)
            effective_score = raw_score - (0.35 * vector[3])
            if effective_score >= self._threshold:
                continue

            margin = self._threshold - effective_score
            norm_score = round(min(100.0, max(25.0, 40.0 + margin * 250.0)), 2)
            peak_score = max(peak_score, norm_score)
            deviations = self._explain_deviations(vector)
            for dev in deviations:
                if dev not in seen_deviations:
                    seen_deviations.add(dev)
                    all_deviations.append(dev)

            severity = RiskLevel.HIGH if len(deviations) >= 2 or norm_score >= 70.0 else RiskLevel.MEDIUM
            signals.append(
                SecuritySignal(
                    rule_id="DET-ANOMALY",
                    category=SignalCategory.BEHAVIOR_DEVIATION,
                    severity=severity,
                    score=norm_score,
                    description=(
                        f"Advisory behavioral anomaly for {event.source_id} -> {event.target_id}: "
                        + ", ".join(deviations)
                    ),
                    evidence={
                        "source_id": event.source_id,
                        "target_id": event.target_id,
                        "event_id": event.event_id,
                        "anomaly_score": norm_score,
                        "decision_function": round(raw_score, 6),
                        "feature_deviations": deviations,
                        "advisory_only": True,
                    },
                    timestamp=event.timestamp,
                )
            )

        return AnomalyAnalysisResult(
            detector="IsolationForest",
            flagged=len(signals) > 0,
            anomaly_score=peak_score,
            flagged_events_count=len(signals),
            feature_deviations=all_deviations,
            signals=signals,
        )
