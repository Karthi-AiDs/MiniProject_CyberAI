"""
CyberSentinel — Blast Radius Models

Domain schemas for blast radius requests, sensitive target exposures,
and structured, explainable impact analysis results.
Subclasses and extends the existing BlastRadius domain contract.
"""

from datetime import datetime, timezone
from uuid import uuid4
from pydantic import BaseModel, Field

from app.models.attack_path import AttackPath
from app.models.blast_radius import BlastRadius
from app.models.event import RuntimeEvent
from app.models.signal import SecuritySignal
from app.propagation.config import PropagationMode


class SensitiveTargetExposure(BaseModel):
    """Details of a sensitive target asset reachable within the blast radius."""

    node_id: str
    name: str = ""
    node_type: str = ""
    sensitivity: int = 0
    min_depth: int = 0

    model_config = {"from_attributes": True}


class BlastRadiusRequest(BaseModel):
    """Structured request for blast radius analysis.

    Supports single-source, multi-source, signal-driven, or event-driven analysis.
    """

    source_id: str | None = None
    source_ids: list[str] | None = None
    mode: PropagationMode = PropagationMode.POTENTIAL
    max_depth: int | None = Field(default=None, ge=1)
    signal: SecuritySignal | None = None
    event: RuntimeEvent | None = None
    context: dict = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class BlastRadiusResult(BlastRadius):
    """Comprehensive, explainable output of the Blast-Radius Analysis Engine.

    Subclasses BlastRadius for 100% backward compatibility with existing domain contracts,
    while enriching output with entity type breakdowns, depth distributions,
    sensitive target details, and graph coverage metrics.
    """

    analysis_id: str = Field(default_factory=lambda: f"blast-{uuid4().hex[:12]}")
    source_id: str = ""
    source_ids: list[str] = Field(default_factory=list)
    mode: PropagationMode = PropagationMode.POTENTIAL

    # ── Scope & Classification Metrics ──────────────────────────────────────
    affected_count: int = 0
    affected_by_type: dict[str, int] = Field(default_factory=dict)
    affected_services: list[str] = Field(default_factory=list)

    # ── Sensitive Target Exposures ──────────────────────────────────────────
    sensitive_targets: list[str] = Field(default_factory=list)
    sensitive_target_count: int = 0
    sensitive_target_details: list[SensitiveTargetExposure] = Field(default_factory=list)

    # ── Depth Distribution ──────────────────────────────────────────────────
    depth_distribution: dict[int, int] = Field(default_factory=dict)

    # ── Path & Graph Coverage Metrics ───────────────────────────────────────
    paths: list[AttackPath] = Field(default_factory=list)
    graph_total_nodes: int = 0
    graph_coverage_denominator: int = 0
    graph_coverage_pct: float = 0.0

    # ── Multi-Source Tracking ───────────────────────────────────────────────
    multi_source_breakdown: dict[str, list[str]] = Field(default_factory=dict)

    # ── Traceability & Limitations ──────────────────────────────────────────
    is_truncated: bool = False
    limitations: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = {"from_attributes": True}
