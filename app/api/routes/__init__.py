"""
CyberSentinel — API Route Aggregator

Exports individual domain route blueprints for mounting in FastAPI application.
"""

from app.api.routes.analysis import router as analysis_router
from app.api.routes.audit import router as audit_router
from app.api.routes.containment import router as containment_router
from app.api.routes.demo import router as demo_router
from app.api.routes.events import router as events_router
from app.api.routes.health import router as health_router
from app.api.routes.incidents import router as incidents_router
from app.api.routes.signals import router as signals_router

__all__ = [
    "analysis_router",
    "audit_router",
    "containment_router",
    "demo_router",
    "events_router",
    "health_router",
    "incidents_router",
    "signals_router",
]
