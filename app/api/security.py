"""
CyberSentinel — API Authentication, RBAC, Rate Limiting, and Stream Size Guards (H07)

Provides:
- Constant-time X-API-Key authentication (fail-closed when unconfigured)
- Role-based authorization dependencies (reader vs. operator)
- Process-local thread-safe sliding-window rate limiter with bounded memory
- Streaming ASGI request-body byte-limit middleware (enforced on actual received bytes)
"""

from __future__ import annotations

from collections import OrderedDict, deque
import hashlib
import hmac
import math
import threading
import time
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.security_config import ApiRole, ApiSecurityConfig


class AuthenticatedPrincipal(BaseModel):
    """Verified API caller principal stored on request state (contains no raw secrets)."""

    role: ApiRole
    principal_id: str
    actor_origin: str

    model_config = {"frozen": True}


class _BodyTooLargeError(Exception):
    """Internal signal raised when streamed ASGI request body exceeds byte limit."""


class RequestBodySizeLimitMiddleware:
    """Pure ASGI middleware enforcing actual streamed byte limits on write requests."""

    def __init__(self, app: ASGIApp, security_config: ApiSecurityConfig) -> None:
        self.app = app
        self.config = security_config

    def _limit_for_path(self, path: str) -> int:
        if path.rstrip("/") == "/api/v1/events/batch":
            return self.config.batch_event_max_bytes
        if path.rstrip("/") == "/api/v1/events":
            return self.config.single_event_max_bytes
        return self.config.default_max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        path = scope.get("path", "")
        if method not in ("POST", "PUT", "PATCH") or not path.startswith("/api/v1"):
            await self.app(scope, receive, send)
            return

        max_bytes = self._limit_for_path(path)

        # Early check on declared Content-Length (still enforced on actual stream below)
        for raw_name, raw_val in scope.get("headers", []):
            if raw_name.lower() == b"content-length":
                try:
                    if int(raw_val.decode("ascii")) > max_bytes:
                        resp = JSONResponse(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            content={
                                "detail": "Request payload exceeds maximum allowed size.",
                                "error": "PayloadTooLarge",
                            },
                        )
                        await resp(scope, receive, send)
                        return
                except ValueError:
                    pass

        received_bytes = 0

        async def bounded_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > max_bytes:
                    raise _BodyTooLargeError()
            return message

        response_started = False

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, tracked_send)
        except _BodyTooLargeError:
            if not response_started:
                resp = JSONResponse(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    content={
                        "detail": "Request payload exceeds maximum allowed size.",
                        "error": "PayloadTooLarge",
                    },
                )
                await resp(scope, receive, send)


class SlidingWindowRateLimiter:
    """Thread-safe, process-local sliding-window rate limiter with bounded bucket state."""

    def __init__(
        self,
        window_seconds: int = 60,
        max_buckets: int = 4096,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._window = window_seconds
        self._max_buckets = max_buckets
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def check_and_record(self, bucket_key: str, limit: int) -> tuple[bool, int]:
        """Check whether bucket_key is within limit; record hit if allowed.

        Returns:
            (allowed, retry_after_seconds)
        """
        now = self._clock()
        cutoff = now - self._window

        with self._lock:
            dq = self._buckets.get(bucket_key)
            if dq is None:
                if len(self._buckets) >= self._max_buckets:
                    self._buckets.popitem(last=False)
                dq = deque()
                self._buckets[bucket_key] = dq
            else:
                self._buckets.move_to_end(bucket_key)

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= limit:
                oldest = dq[0]
                retry_after = max(1, int(math.ceil((oldest + self._window) - now)))
                return False, retry_after

            dq.append(now)
            return True, 0


def _authenticate_key(api_key: str, config: ApiSecurityConfig) -> ApiRole | None:
    """Constant-time API key verification against configured roles."""
    matched_role: ApiRole | None = None
    for candidate in config.operator_keys:
        if hmac.compare_digest(api_key, candidate):
            matched_role = ApiRole.OPERATOR
    for candidate in config.reader_keys:
        if hmac.compare_digest(api_key, candidate):
            if matched_role is None:
                matched_role = ApiRole.READER
    return matched_role


def _safe_key_bucket_id(api_key: str, role: ApiRole) -> str:
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:12]
    return f"auth:{role.value}:{digest}"


class ApiSecurityMiddleware(BaseHTTPMiddleware):
    """Enforces fail-closed API-key authentication and rate limiting on all /api/v1/* routes."""

    def __init__(
        self,
        app: ASGIApp,
        security_config: ApiSecurityConfig,
        rate_limiter: SlidingWindowRateLimiter,
    ) -> None:
        super().__init__(app)
        self.config = security_config
        self.rate_limiter = rate_limiter

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if not request.url.path.startswith("/api/v1"):
            return await call_next(request)

        # Fail closed when no API keys are configured
        if not self.config.has_configured_keys:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "detail": "API authentication is not configured.",
                    "error": "SecurityNotConfigured",
                },
            )

        api_key = request.headers.get("X-API-Key", "")
        role = _authenticate_key(api_key, self.config) if api_key else None

        if role is None:
            client_host = request.client.host if request.client else "unknown"
            allowed, retry_after = self.rate_limiter.check_and_record(
                f"unauth:{client_host}",
                self.config.invalid_auth_rate_limit_per_minute,
            )
            if not allowed:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "detail": "Too many failed authentication attempts.",
                        "error": "RateLimitExceeded",
                    },
                )
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={
                    "detail": "Missing or invalid API key.",
                    "error": "Unauthorized",
                },
            )

        is_write = request.method.upper() in ("POST", "PUT", "PATCH", "DELETE")
        limit = (
            self.config.write_rate_limit_per_minute
            if is_write
            else self.config.read_rate_limit_per_minute
        )
        allowed, retry_after = self.rate_limiter.check_and_record(
            _safe_key_bucket_id(api_key, role),
            limit,
        )
        if not allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": str(retry_after)},
                content={
                    "detail": "Rate limit exceeded.",
                    "error": "RateLimitExceeded",
                },
            )

        principal_id = self.config.principal_id_for_key(api_key)
        request.state.principal = AuthenticatedPrincipal(
            role=role,
            principal_id=principal_id,
            actor_origin=f"api-key:{role.value}:{principal_id}",
        )
        return await call_next(request)


def get_authenticated_principal(request: Request) -> AuthenticatedPrincipal:
    """Retrieve the verified API principal from request state."""
    principal = getattr(request.state, "principal", None)
    if not isinstance(principal, AuthenticatedPrincipal):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid API key.",
        )
    return principal


def require_reader(
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
) -> AuthenticatedPrincipal:
    """Require at least READER role."""
    if principal.role not in (ApiRole.READER, ApiRole.OPERATOR):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for this operation.",
        )
    return principal


def require_operator(
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
) -> AuthenticatedPrincipal:
    """Require OPERATOR role for state-mutating operations."""
    if principal.role != ApiRole.OPERATOR:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for this operation.",
        )
    return principal
