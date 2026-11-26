"""
CyberSentinel — Rule-Based Threat Detection Package

Centralized, deterministic detection engine and modular detection rules.
"""

from app.detection.config import DetectionConfig
from app.detection.rules import (
    BaseDetectionRule,
    DetectionContext,
    UnauthorizedAccessRule,
    PermissionViolationRule,
    UnexpectedToolRule,
    SensitiveResourceRule,
    PrivilegedOperationRule,
    FrequencySpikeRule,
    TargetScanningRule,
    BehaviorDeviationRule,
    SuspiciousRelationshipRule,
)
from app.detection.engine import DetectionEngine, build_default_rules
from app.detection.errors import DetectionRuleExecutionError

__all__ = [
    "DetectionConfig",
    "DetectionContext",
    "BaseDetectionRule",
    "UnauthorizedAccessRule",
    "PermissionViolationRule",
    "UnexpectedToolRule",
    "SensitiveResourceRule",
    "PrivilegedOperationRule",
    "FrequencySpikeRule",
    "TargetScanningRule",
    "BehaviorDeviationRule",
    "SuspiciousRelationshipRule",
    "DetectionEngine",
    "build_default_rules",
    "DetectionRuleExecutionError",
]
