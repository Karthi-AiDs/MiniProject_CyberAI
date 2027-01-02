"""Unit tests for offline IsolationForest behavioral anomaly detection."""

from __future__ import annotations

from app.authorization.service import AuthorizationRequest, AuthorizationService
from app.common.enums import Permission, RelationshipType
from app.detection.anomaly import BehavioralAnomalyDetector
from app.detection.engine import DetectionEngine
from app.graph.builder import GraphBuilder
from app.models.relationship import Relationship
from app.simulation.scenarios import run_normal_operation
from app.simulation.setup import (
    FINANCIAL_DB_ID,
    KNOWLEDGE_API_ID,
    PLANNER_ID,
    build_default_environment,
)


class TestBehavioralAnomalyDetector:
    def test_canonical_benign_baseline_has_zero_false_positives(self) -> None:
        env = build_default_environment()
        benign_events = run_normal_operation(env)

        detector = BehavioralAnomalyDetector(random_state=42)
        result = detector.analyze_events(benign_events, env=env)

        assert result.detector == "IsolationForest"
        assert result.flagged is False
        assert result.anomaly_score == 0.0
        assert result.flagged_events_count == 0
        assert result.feature_deviations == []
        assert result.signals == []

    def test_novel_out_of_policy_pattern_bypassing_static_rules_triggers_anomaly(
        self,
    ) -> None:
        env = build_default_environment()
        env.create_relationship(
            Relationship(
                id="rel-novel-allowed-direct",
                source_id=PLANNER_ID,
                target_id=KNOWLEDGE_API_ID,
                relationship_type=RelationshipType.ACCESSES,
                permissions=[Permission.READ],
                enabled=True,
                description="Novel direct read edge for anomaly bypass test",
            )
        )
        novel_event = env.emit_event(
            source_id=PLANNER_ID,
            target_id=KNOWLEDGE_API_ID,
            action=Permission.READ,
            permission=Permission.READ,
            resource_id=KNOWLEDGE_API_ID,
        )

        auth_service = AuthorizationService.from_environment(env)
        auth_result = auth_service.authorize(
            AuthorizationRequest(
                source_id=novel_event.source_id,
                target_id=novel_event.target_id,
                action=novel_event.action,
                permission=novel_event.permission,
                resource_id=novel_event.resource_id,
            )
        )
        assert auth_result.decision.value == "ALLOW"

        static_signals = DetectionEngine(
            graph=GraphBuilder(env).build()
        ).evaluate_event(novel_event, auth_result=auth_result)
        assert static_signals == []

        detector = BehavioralAnomalyDetector(random_state=42)
        anomaly_result = detector.analyze_events([novel_event], env=env)

        assert anomaly_result.flagged is True
        assert anomaly_result.anomaly_score > 0.0
        assert anomaly_result.flagged_events_count == 1
        assert any("edge_novelty=1" in d for d in anomaly_result.feature_deviations)
        assert len(anomaly_result.signals) == 1
        sig = anomaly_result.signals[0]
        assert sig.rule_id == "DET-ANOMALY"
        assert "edge_novelty" in sig.description
        assert sig.evidence["advisory_only"] is True

    def test_detector_is_deterministic_with_fixed_random_state(self) -> None:
        env = build_default_environment()
        novel_event = env.emit_event(
            source_id=PLANNER_ID,
            target_id=FINANCIAL_DB_ID,
            action=Permission.READ,
        )
        r1 = BehavioralAnomalyDetector(random_state=42).analyze_events([novel_event], env=env)
        r2 = BehavioralAnomalyDetector(random_state=42).analyze_events([novel_event], env=env)

        assert r1.anomaly_score == r2.anomaly_score
        assert r1.feature_deviations == r2.feature_deviations
        assert r1.flagged == r2.flagged
