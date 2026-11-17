"""
CyberSentinel — API Error Handlers and Mapping

Maps domain and persistence exceptions to clean, standardized HTTP responses.
Prevents leaking raw SQL, internal paths, or unhandled tracebacks.
"""

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from app.persistence.errors import (
    ConstraintViolationError,
    DatabaseConnectionError,
    DatabaseInitializationError,
    DeserializationError,
    PersistenceError,
    RecordConflictError,
    RecordNotFoundError,
    SerializationError,
)


def setup_exception_handlers(app: FastAPI) -> None:
    """Register custom exception handlers on the FastAPI application."""

    @app.exception_handler(RecordConflictError)
    def handle_conflict(request: Request, exc: RecordConflictError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc), "error": "Conflict"},
        )

    @app.exception_handler(RecordNotFoundError)
    def handle_not_found(request: Request, exc: RecordNotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": str(exc), "error": "NotFound"},
        )

    @app.exception_handler(ConstraintViolationError)
    def handle_constraint(
        request: Request, exc: ConstraintViolationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc), "error": "ConstraintViolation"},
        )

    @app.exception_handler(SerializationError)
    @app.exception_handler(DeserializationError)
    def handle_serialization_error(
        request: Request, exc: PersistenceError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "Data serialization or reconstruction failed.",
                "error": "InternalSerializationError",
            },
        )

    @app.exception_handler(DatabaseConnectionError)
    @app.exception_handler(DatabaseInitializationError)
    def handle_database_unavailable(
        request: Request, exc: PersistenceError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": "Database service is currently unavailable.",
                "error": "DatabaseUnavailable",
            },
        )
