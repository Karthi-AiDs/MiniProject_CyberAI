"""
CyberSentinel — Runtime Event Model

The raw security telemetry object. Every agent interaction produces a RuntimeEvent.
This is the primary input to the detection and authorization pipeline.
"""

from datetime import datetime, timezone
from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import EventStatus, NodeType


class RuntimeEvent(BaseModel):
    """Trusted internal/replay telemetry event representing an observed agent interaction.

    Used by SimulationEnvironment, ScenarioRunner, and EventRepository for historical
    replay with preserved event_id, UTC timestamp, and computed EventStatus.
    Public REST write endpoints must NOT accept this model directly (use RuntimeEventCreate).
    """

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_id: str
    target_id: str
    source_type: NodeType
    target_type: NodeType
    action: str
    permission: str | None = None
    resource_id: str | None = None
    parameters: dict = Field(default_factory=dict)
    status: EventStatus = EventStatus.PENDING
    context: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class RuntimeEventCreate(BaseModel):
    """Strict public API creation schema for untrusted telemetry ingestion.

    Forbids server-owned top-level fields (event_id, timestamp, status) and unknown
    extra fields. Nested parameters/context are treated as untrusted client data.
    """

    source_id: str
    target_id: str
    source_type: NodeType
    target_type: NodeType
    action: str
    permission: str | None = None
    resource_id: str | None = None
    parameters: dict = Field(default_factory=dict)
    context: dict = Field(default_factory=dict)

    model_config = {"extra": "forbid"}
