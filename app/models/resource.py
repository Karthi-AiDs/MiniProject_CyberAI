"""
CyberSentinel — Resource Model

Represents data resources (Knowledge DB, Financial DB, Credential Store, etc.).
Resources are terminal graph nodes with sensitivity ratings and permission requirements.
"""

from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import NodeStatus


class Resource(BaseModel):
    """A data resource node in the security graph. The most sensitive targets."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    resource_type: str
    sensitivity: int = Field(default=0, ge=0, le=100)
    permissions: list[str] = Field(default_factory=list)
    status: NodeStatus = NodeStatus.ACTIVE
    metadata: dict = Field(default_factory=dict)

    @property
    def is_sensitive(self) -> bool:
        """A resource is considered sensitive if its sensitivity score >= 70."""
        return self.sensitivity >= 70

    model_config = {"from_attributes": True}


class ResourceCreate(BaseModel):
    """Schema for creating a new resource."""

    name: str = Field(min_length=1, max_length=200)
    resource_type: str
    sensitivity: int = Field(default=0, ge=0, le=100)
    permissions: list[str] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)
