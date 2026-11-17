"""
CyberSentinel — Attack Path Model

Represents a discovered path through the security graph
that a threat could potentially traverse.
"""

from pydantic import BaseModel, Field
from uuid import uuid4


class AttackPath(BaseModel):
    """A discovered attack propagation path through the security graph."""

    path_id: str = Field(default_factory=lambda: str(uuid4()))
    source_id: str
    target_id: str
    nodes: list[str] = Field(default_factory=list)
    edges: list[str] = Field(default_factory=list)
    depth: int = 0
    sensitive_targets: list[str] = Field(default_factory=list)
    risk: float = Field(default=0.0, ge=0.0, le=100.0)

    model_config = {"from_attributes": True}
