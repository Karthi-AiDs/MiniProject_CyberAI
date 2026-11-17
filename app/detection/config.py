"""
CyberSentinel — Threat Detection Configuration

Centralized configuration for the Rule-Based Threat Detection Engine.
Defines thresholds, windows, and settings for all detection rules.
Keeps detection parameters transparent, explainable, and tunable.
"""

from pydantic import BaseModel, Field


class DetectionConfig(BaseModel):
    """Configuration parameters for the Detection Engine and its rules.

    Attributes:
        sensitive_threshold: Node sensitivity threshold (0-100) to trigger
            sensitive resource inspection under DET-004.
            Default: 80.
        sensitive_min_trust: Minimum required agent trust score (0-100)
            below which sensitive resource access is considered suspicious.
            Default: 70.
        privileged_actions: Set of action names considered privileged under DET-005.
            Default: {"WRITE", "DELETE", "EXECUTE", "ADMIN"}.
        target_scan_threshold: Number of distinct targets in the scanning window
            that triggers DET-007 (TargetScanningRule).
            Default: 3.
        target_scan_window_seconds: Sliding window duration in seconds for
            target scanning evaluation.
            Default: 60.
        target_scan_exclude_expected: If True, target scanning counts only targets
            that are NOT in the source agent's expected baseline targets.
            Default: True (prevents false positives on orchestrators/planners).
        default_frequency_window: Default sliding window duration in seconds
            for frequency spike evaluation when no agent baseline exists.
            Default: 60.
        default_frequency_limit: Default max event count within the frequency window
            when no agent baseline exists.
            Default: 10.
        enabled_rules: List of rule IDs enabled for evaluation.
            Default: all 9 rules DET-001 through DET-009.
    """

    sensitive_threshold: int = Field(default=80, ge=0, le=100)
    sensitive_min_trust: int = Field(default=70, ge=0, le=100)
    privileged_actions: set[str] = Field(
        default_factory=lambda: {"WRITE", "DELETE", "EXECUTE", "ADMIN"}
    )
    target_scan_threshold: int = Field(default=3, ge=1)
    target_scan_window_seconds: int = Field(default=60, gt=0)
    target_scan_exclude_expected: bool = Field(default=True)
    default_frequency_window: int = Field(default=60, gt=0)
    default_frequency_limit: int = Field(default=10, gt=0)
    enabled_rules: list[str] = Field(
        default_factory=lambda: [
            "DET-001",
            "DET-002",
            "DET-003",
            "DET-004",
            "DET-005",
            "DET-006",
            "DET-007",
            "DET-008",
            "DET-009",
        ]
    )

    model_config = {"from_attributes": True}
