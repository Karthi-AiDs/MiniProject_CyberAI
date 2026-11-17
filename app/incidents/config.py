"""
CyberSentinel — Incident Correlation Configuration

Defines validated configuration parameters for the Incident Correlation Engine (Phase 12).
"""

from pydantic import BaseModel, Field, model_validator


class IncidentConfig(BaseModel):
    """Configuration settings for the Incident Correlation Engine.

    Attributes:
        time_window_seconds: Maximum time difference between events/signals
            for temporal correlation (default: 300 seconds / 5 minutes).
        enable_shared_source: Whether signals/events sharing the same source entity
            within the time window should be correlated.
        enable_shared_target: Whether signals/events sharing the same target entity
            within the time window should be correlated.
        enable_shared_event: Whether separate signals referencing the same underlying
            runtime event should be correlated.
        enable_propagation_overlap: Whether signals referencing overlapping attack
            paths or sensitive targets should be correlated.
        min_signals_for_incident: Minimum number of signals required to form an incident
            (default: 1, ensuring single critical alerts are not dropped).
        max_evidence_items: Upper limit on evidence items evaluated per correlation run.
    """

    time_window_seconds: float = Field(default=300.0, ge=1.0, le=86400.0)
    enable_shared_source: bool = True
    enable_shared_target: bool = True
    enable_shared_event: bool = True
    enable_propagation_overlap: bool = True
    min_signals_for_incident: int = Field(default=1, ge=1, le=100)
    max_evidence_items: int = Field(default=500, ge=1, le=10000)

    @model_validator(mode="after")
    def validate_rules_enabled(self) -> "IncidentConfig":
        if not (
            self.enable_shared_source
            or self.enable_shared_target
            or self.enable_shared_event
            or self.enable_propagation_overlap
        ):
            raise ValueError("At least one correlation rule must be enabled.")
        return self

    model_config = {"frozen": True}
