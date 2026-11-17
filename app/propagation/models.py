"""
CyberSentinel — Propagation Models

Domain schemas for attack propagation analysis requests and structured results.
Complies with the existing AttackPath model and domain conventions.
"""

from pydantic import BaseModel, Field
from app.models.attack_path import AttackPath
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.propagation.config import PropagationMode


class PropagationRequest(BaseModel):
    """Structured request for attack propagation analysis.

    Attributes:
        source_id: Originating suspicious node identifier.
        target_id: Optional specific target node to find paths to.
        signal: Optional originating SecuritySignal that triggered analysis.
        signal_id: Optional ID of the originating signal.
        event: Optional originating RuntimeEvent that triggered analysis.
        event_id: Optional ID of the originating event.
        mode: Traversal mode (POTENTIAL or OBSERVED). Default: POTENTIAL.
        max_depth: Optional override for traversal depth limit.
        max_paths: Optional override for maximum paths returned.
    """

    source_id: str = Field(min_length=1)
    target_id: str | None = None
    signal: SecuritySignal | None = None
    signal_id: str | None = None
    event: RuntimeEvent | None = None
    event_id: str | None = None
    mode: PropagationMode = PropagationMode.POTENTIAL
    max_depth: int | None = Field(default=None, ge=1)
    max_paths: int | None = Field(default=None, ge=1)

    model_config = {"from_attributes": True}


class PropagationResult(BaseModel):
    """Structured output of attack propagation analysis.

    Provides complete explainable findings:
    - Which node was analyzed? (source_id)
    - What target was investigated? (target_id, optional)
    - Which edge kinds were traversed? (mode)
    - What paths exist? (paths, list of AttackPath)
    - Which nodes are reachable? (reachable_nodes)
    - Which sensitive entities are reachable? (sensitive_targets)
    - What is the maximum propagation depth? (max_depth)
    - What is the affected subgraph boundary? (affected_nodes, affected_edges)
    - Was path enumeration truncated? (is_truncated)
    - Traceability metadata: signal_id, event_id, evidence
    """

    source_id: str
    target_id: str | None = None
    mode: PropagationMode
    paths: list[AttackPath] = Field(default_factory=list)
    reachable_nodes: list[str] = Field(default_factory=list)
    sensitive_targets: list[str] = Field(default_factory=list)
    max_depth: int = 0
    affected_nodes: list[str] = Field(default_factory=list)
    affected_edges: list[str] = Field(default_factory=list)
    is_truncated: bool = False
    signal_id: str | None = None
    event_id: str | None = None
    evidence: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}
