"""
CyberSentinel — Audit Record Model

Append-only audit trail for all security-significant actions.
Audit records must never be updated or deleted.
"""

from datetime import datetime, timezone
from pydantic import BaseModel, Field
from uuid import uuid4

from app.common.enums import AuditAction


class AuditRecord(BaseModel):
    """An immutable audit log entry. Captures who did what to which entity."""

    audit_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    actor_id: str
    action: AuditAction
    entity_type: str
    entity_id: str
    before: dict | None = None
    after: dict | None = None
    metadata: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}
