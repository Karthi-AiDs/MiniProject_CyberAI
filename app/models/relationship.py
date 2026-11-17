"""
CyberSentinel — Relationship Model

Represents directed edges in the security graph.
A relationship connects any two graph nodes and carries permissions,
risk weight, and enabled/disabled state.

The existence of a relationship does NOT automatically imply unrestricted access.
Permissions must be explicitly granted and evaluated.
"""

from datetime import datetime, timezone
from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import RelationshipType


class Relationship(BaseModel):
    """A directed edge between two graph nodes with permissions and risk metadata."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    source_id: str
    target_id: str
    relationship_type: RelationshipType
    permissions: list[str] = Field(default_factory=list)
    risk: float = Field(default=0.0, ge=0.0, le=100.0)
    enabled: bool = True
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class RelationshipCreate(BaseModel):
    """Schema for creating a new relationship."""

    source_id: str
    target_id: str
    relationship_type: RelationshipType
    permissions: list[str] = Field(default_factory=list)
    risk: float = Field(default=0.0, ge=0.0, le=100.0)
    metadata: dict = Field(default_factory=dict)
