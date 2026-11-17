"""
CyberSentinel — Authorization Package

Provides the Authorization and Policy Engine:
- AuthorizationRequest: access request contract
- AuthorizationResult: structured explainable decision
- AuthorizationConfig: configurable policy thresholds
- AuthorizationService: central evaluation engine implementing rules R-001 through R-010
- ACTION_PERMISSION_MAP: explicit action to permission compatibility mapping
"""

from app.models.authorization import AuthorizationRequest, AuthorizationResult
from app.authorization.config import AuthorizationConfig
from app.authorization.service import AuthorizationService, ACTION_PERMISSION_MAP

__all__ = [
    "AuthorizationRequest",
    "AuthorizationResult",
    "AuthorizationConfig",
    "AuthorizationService",
    "ACTION_PERMISSION_MAP",
]
