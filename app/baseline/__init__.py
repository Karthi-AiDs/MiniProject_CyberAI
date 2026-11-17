"""
CyberSentinel — Baseline Package

Provides the Normal-Behavior Baseline Engine:
- AgentBehaviorProfile: domain model for expected behavior
- FrequencyLimit: configurable rate baseline
- InteractionPattern: expected workflow patterns
- BaselineProvenance: provenance tracking for baseline configurations
- BaselineService: central registry, query, and validation service
- build_profiles_from_environment, build_default_profiles: profile factories
"""

from app.common.enums import BaselineProvenance
from app.models.baseline import (
    AgentBehaviorProfile, FrequencyLimit, InteractionPattern,
)
from app.baseline.builder import (
    build_profiles_from_environment, build_default_profiles,
)
from app.baseline.service import BaselineService

__all__ = [
    "BaselineProvenance",
    "AgentBehaviorProfile",
    "FrequencyLimit",
    "InteractionPattern",
    "build_profiles_from_environment",
    "build_default_profiles",
    "BaselineService",
]
