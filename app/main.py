"""
CyberSentinel — FastAPI Application Entry Point

Main factory function and module-level application instance for running
the CyberSentinel REST API with Uvicorn.
"""

from contextlib import asynccontextmanager
import threading
from typing import AsyncGenerator
from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.errors import setup_exception_handlers
from app.api.security import (
    ApiSecurityMiddleware,
    RequestBodySizeLimitMiddleware,
    SlidingWindowRateLimiter,
    require_reader,
)
from app.api.security_config import ApiSecurityConfig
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
from app.persistence.config import PersistenceConfig
from app.persistence.database import DatabaseManager


def create_app(
    db_manager: DatabaseManager | None = None,
    persistence_config: PersistenceConfig | None = None,
    security_config: ApiSecurityConfig | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> FastAPI:
    """Create and configure a CyberSentinel FastAPI application instance.

    Args:
        db_manager: Optional pre-configured DatabaseManager instance (useful for testing).
        persistence_config: Optional custom configuration for the database manager.

    Returns:
        Configured FastAPI application.
    """

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        # Startup
        if getattr(app.state, "db_manager", None) is None:
            if db_manager is not None:
                app.state.db_manager = db_manager
            else:
                config = persistence_config or PersistenceConfig()
                app.state.db_manager = DatabaseManager(config)

        # Initialize schema idempotently
        if hasattr(app.state, "db_manager") and app.state.db_manager is not None:
            app.state.db_manager.initialize_schema()

        yield

        # Shutdown
        if (
            hasattr(app.state, "db_manager")
            and app.state.db_manager is not None
            and not app.state.db_manager.is_closed
        ):
            app.state.db_manager.close()

    sec_cfg = security_config or ApiSecurityConfig.from_env()
    limiter = rate_limiter or SlidingWindowRateLimiter(
        window_seconds=sec_cfg.rate_limit_window_seconds,
        max_buckets=sec_cfg.max_rate_limiter_buckets,
    )

    app = FastAPI(
        title="CyberSentinel API",
        description=(
            "REST API for CyberSentinel — Graph-Based Framework for Runtime Detection "
            "and Selective Containment of Cascading Attacks in Multi-Agent Systems. "
            "Simulation telemetry, signals, incidents, analysis findings, and advisory containment."
        ),
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs" if sec_cfg.expose_docs else None,
        redoc_url="/redoc" if sec_cfg.expose_docs else None,
        openapi_url="/openapi.json" if sec_cfg.expose_docs else None,
    )

    # Initialize app state
    if db_manager is not None:
        app.state.db_manager = db_manager
    app.state.security_config = sec_cfg
    app.state.rate_limiter = limiter
    app.state.demo_run_lock = threading.Lock()

    # Register custom exception handlers
    setup_exception_handlers(app)

    # Middleware order: RequestBodySizeLimitMiddleware outermost (413), then ApiSecurityMiddleware (503/401/429)
    app.add_middleware(
        ApiSecurityMiddleware,
        security_config=sec_cfg,
        rate_limiter=limiter,
    )
    app.add_middleware(
        RequestBodySizeLimitMiddleware,
        security_config=sec_cfg,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Health check route (mounted at /health; readiness-only)
    app.include_router(health_router)

    # API v1 routes (mounted under /api/v1; requires at least READER role)
    from fastapi import Depends

    v1_router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_reader)])
    v1_router.include_router(events_router)
    v1_router.include_router(signals_router)
    v1_router.include_router(incidents_router)
    v1_router.include_router(analysis_router)
    v1_router.include_router(containment_router)
    v1_router.include_router(audit_router)
    v1_router.include_router(demo_router)
    app.include_router(v1_router)

    return app


# Module-level instance for uvicorn (e.g. uvicorn app.main:app --reload)
app = create_app()
