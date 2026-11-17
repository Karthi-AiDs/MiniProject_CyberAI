"""
CyberSentinel — Blast Radius Model

Quantifies the potential impact of a security threat based on
graph reachability and resource sensitivity.

Blast radius is distinct from risk:
  - Risk = How dangerous is the behavior?
  - Blast radius = How much of the system could be affected?
"""

from pydantic import BaseModel, Field


class BlastRadius(BaseModel):
    """Assessment of the potential impact area of a threat in the security graph."""

    score: float = Field(default=0.0, ge=0.0, le=100.0)
    affected_nodes: list[str] = Field(default_factory=list)
    affected_resources: list[str] = Field(default_factory=list)
    max_path_depth: int = 0
    risky_path_count: int = 0
    explanation: str = ""

    model_config = {"from_attributes": True}
