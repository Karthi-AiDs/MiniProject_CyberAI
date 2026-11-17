"""
CyberSentinel — Authorization Decision Model

Structured output from the authorization engine.
Every decision is explainable — it carries the full chain of evidence.
"""

from datetime import datetime, timezone
from uuid import uuid4
from pydantic import BaseModel, Field

from app.common.enums import AuthDecision, RiskLevel


class AuthorizationRequest(BaseModel):
    """Structured request for an authorization evaluation.
    
    Carries the full context of a requested action:
    - Who is requesting? (source_id)
    - Who is targeted? (target_id)
    - What action is proposed? (action)
    - What permission is requested? (permission)
    - What resource is targeted? (resource_id, optional)
    - Which configured relationship is claimed? (relationship_id, optional)
    """

    request_id: str = Field(default_factory=lambda: str(uuid4()))
    source_id: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    action: str = Field(min_length=1)
    permission: str | None = None
    resource_id: str | None = None
    relationship_id: str | None = None
    context: dict = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def effective_permission(self) -> str:
        """Return the explicit requested permission or normalize from action."""
        if self.permission:
            return self.permission.upper().strip()
        return self.action.upper().strip()

    model_config = {"from_attributes": True}


class AuthorizationResult(BaseModel):
    """The structured result of an authorization evaluation.
    
    Every field exists to make the decision explainable:
    - Who requested? (source)
    - Who was targeted? (target)  
    - What was requested? (requested_permission, action)
    - What was allowed? (allowed_permissions)
    - Which rule decided? (rule_id, triggered_rules)
    - Why? (reason)
    - How dangerous? (risk_score, severity)
    """

    decision: AuthDecision
    reason: str
    rule_id: str
    triggered_rules: list[str] = Field(default_factory=list)
    source_id: str = ""
    target_id: str = ""
    requested_permission: str = ""
    allowed_permissions: list[str] = Field(default_factory=list)
    matched_relationship_id: str | None = None
    path_info: dict | None = None
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    severity: RiskLevel = RiskLevel.LOW
    decision_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = {"from_attributes": True}
