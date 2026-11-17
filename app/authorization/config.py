"""
CyberSentinel — Authorization Configuration

Configuration parameters for the Authorization and Policy Engine.
Keeps security-sensitive thresholds centralized, configurable, and explainable.
"""

from pydantic import BaseModel, Field


class AuthorizationConfig(BaseModel):
    """Configuration for authorization evaluation rules.

    Attributes:
        sensitive_threshold: Target sensitivity threshold (0-100) to trigger
            sensitive resource access checks under Rule R-008.
            Default: 80 (e.g. Finance API: 80, Financial DB: 95, Credential Store: 100).
        sensitive_min_trust: Minimum trust score (0-100) required for a source agent
            to access sensitive resources.
            Default: 70 (e.g. Finance Agent: 75, Planner: 85).
        allow_indirect_access: Whether multi-hop graph paths without direct configured
            relationships can confer authorization.
            Default: False (Rule R-009 strictly enforces direct relationship requirements).
    """

    sensitive_threshold: int = Field(default=80, ge=0, le=100)
    sensitive_min_trust: int = Field(default=70, ge=0, le=100)
    allow_indirect_access: bool = Field(default=False)

    model_config = {"from_attributes": True}
