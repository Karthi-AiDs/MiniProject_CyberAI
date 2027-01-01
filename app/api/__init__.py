"""
CyberSentinel — FastAPI API Layer

Exposes stored simulation telemetry, detection signals, incidents,
analysis findings, advisory containment plans, and audit logs.
"""

from app.api.dependencies import (
    get_analysis_repo,
    get_audit_repo,
    get_db,
    get_event_repo,
    get_incident_repo,
    get_signal_repo,
)
from app.api.errors import setup_exception_handlers
from app.api.routes import (
    analysis_router,
    audit_router,
    containment_router,
    demo_router,
    events_router,
    health_router,
    incidents_router,
    signals_router,
)

__all__ = [
    # Dependencies
    "get_db",
    "get_event_repo",
    "get_signal_repo",
    "get_incident_repo",
    "get_analysis_repo",
    "get_audit_repo",
    # Error Handlers
    "setup_exception_handlers",
    # Routers
    "health_router",
    "events_router",
    "signals_router",
    "incidents_router",
    "analysis_router",
    "containment_router",
    "audit_router",
    "demo_router",
]
