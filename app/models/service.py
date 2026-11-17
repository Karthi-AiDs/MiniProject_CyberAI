"""
CyberSentinel — Service Model

Represents external services/APIs that agents or tools communicate with
(Knowledge API, Finance API, etc.). Services are graph nodes.
"""

from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import NodeStatus


class Service(BaseModel):
    """A service/API node in the security graph."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    service_type: str
    sensitivity: int = Field(default=0, ge=0, le=100)
    status: NodeStatus = NodeStatus.ACTIVE
    metadata: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class ServiceCreate(BaseModel):
    """Schema for creating a new service."""

    name: str = Field(min_length=1, max_length=200)
    service_type: str
    sensitivity: int = Field(default=0, ge=0, le=100)
    metadata: dict = Field(default_factory=dict)
