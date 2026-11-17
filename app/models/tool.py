"""
CyberSentinel — Tool Model

Represents tools that agents can invoke (Search Tool, Admin Tool, etc.).
Tools are graph nodes with sensitivity ratings.
"""

from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import NodeStatus


class Tool(BaseModel):
    """A tool node in the security graph. Agents invoke tools to perform actions."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    tool_type: str
    sensitivity: int = Field(default=0, ge=0, le=100)
    capabilities: list[str] = Field(default_factory=list)
    status: NodeStatus = NodeStatus.ACTIVE
    metadata: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class ToolCreate(BaseModel):
    """Schema for creating a new tool."""

    name: str = Field(min_length=1, max_length=200)
    tool_type: str
    sensitivity: int = Field(default=0, ge=0, le=100)
    capabilities: list[str] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)
