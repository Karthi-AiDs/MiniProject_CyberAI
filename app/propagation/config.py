"""
CyberSentinel — Propagation Analysis Configuration

Centralized configuration for the Attack Propagation Analysis Engine (Phase 8).
Defines traversal limits, default modes, and sensitivity thresholds.
"""

from enum import Enum
from pydantic import BaseModel, Field


class PropagationMode(str, Enum):
    """Specifies which graph edge kinds to traverse during propagation analysis.

    POTENTIAL: Traverses directed, enabled CONFIGURED_RELATIONSHIP edges.
        Answers: "According to configured topology, which components are reachable
        from this source through defined relationships?"
    OBSERVED: Traverses directed OBSERVED_INTERACTION edges.
        Answers: "Which connections or interaction paths are represented by
        recorded runtime events?"
    """

    POTENTIAL = "POTENTIAL"
    OBSERVED = "OBSERVED"


class PropagationConfig(BaseModel):
    """Configuration parameters for attack propagation traversal and analysis.

    Attributes:
        max_depth: Maximum propagation depth (in edge hops) to explore.
            Default: 5 (covers all simulation pipelines with safety bound).
        max_paths: Maximum number of distinct attack paths returned per query.
            Default: 50 (prevents combinatorial explosion in dense/cyclic graphs).
        sensitive_threshold: Target sensitivity threshold (0-100) to classify
            a node as sensitive. Default: 80 (consistent with Phases 6 and 7).
        default_mode: Default edge traversal mode if not specified in request.
            Default: PropagationMode.POTENTIAL.
    """

    max_depth: int = Field(default=5, ge=1)
    max_paths: int = Field(default=50, ge=1)
    sensitive_threshold: int = Field(default=80, ge=0, le=100)
    default_mode: PropagationMode = Field(default=PropagationMode.POTENTIAL)

    model_config = {"from_attributes": True}
