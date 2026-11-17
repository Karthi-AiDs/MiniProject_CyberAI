"""
CyberSentinel — Agent Model

Represents an autonomous agent in the multi-agent system.
Agents are primary graph nodes with identity, trust, and lifecycle status.
"""

from datetime import datetime, timezone
from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import AgentType, AgentStatus, TrustLevel


class Agent(BaseModel):
    """Core agent entity. Every agent has a unique identity, type, trust score, and lifecycle status."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    type: AgentType
    status: AgentStatus = AgentStatus.ACTIVE
    trust_score: int = Field(default=50, ge=0, le=100)
    capabilities: list[str] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def trust_level(self) -> TrustLevel:
        """Derive human-readable trust level from numeric score."""
        if self.trust_score >= 80:
            return TrustLevel.VERY_HIGH
        elif self.trust_score >= 60:
            return TrustLevel.HIGH
        elif self.trust_score >= 30:
            return TrustLevel.MEDIUM
        else:
            return TrustLevel.LOW

    @property
    def is_active(self) -> bool:
        return self.status == AgentStatus.ACTIVE

    @property
    def is_restricted(self) -> bool:
        return self.status in (AgentStatus.SUSPENDED, AgentStatus.QUARANTINED, AgentStatus.DISABLED)

    model_config = {"from_attributes": True}


class AgentCreate(BaseModel):
    """Schema for creating a new agent via API."""

    name: str = Field(min_length=1, max_length=200)
    type: AgentType
    trust_score: int = Field(default=50, ge=0, le=100)
    capabilities: list[str] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)


class AgentUpdate(BaseModel):
    """Schema for updating an existing agent."""

    name: str | None = None
    status: AgentStatus | None = None
    trust_score: int | None = Field(default=None, ge=0, le=100)
    capabilities: list[str] | None = None
    metadata: dict | None = None
