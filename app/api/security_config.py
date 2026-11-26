"""
CyberSentinel — API Security Configuration (H07)

Defines validated API key roles, fail-closed credential configuration,
request-body byte limits, batch item bounds, and rate-limit settings.
Never hardcodes production or repository-default API keys.
"""

from __future__ import annotations

from enum import Enum
import hashlib
import os
import re
from pydantic import BaseModel, Field, model_validator


_DISALLOWED_PLACEHOLDERS = frozenset({
    "change-me",
    "change-me-in-production",
    "secret",
    "password",
    "test",
    "default",
    "admin",
})
_MIN_KEY_LENGTH = 16
_SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class ApiRole(str, Enum):
    """Configured API authorization roles."""

    READER = "reader"
    OPERATOR = "operator"


def _parse_key_env(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(k.strip() for k in raw.split(",") if k.strip())


def _validate_key_material(key: str, role_name: str) -> None:
    if len(key) < _MIN_KEY_LENGTH:
        raise ValueError(
            f"Configured {role_name} API key must be at least {_MIN_KEY_LENGTH} characters."
        )
    if key.lower() in _DISALLOWED_PLACEHOLDERS:
        raise ValueError(
            f"Configured {role_name} API key uses a disallowed placeholder value."
        )


class ApiSecurityConfig(BaseModel):
    """Fail-closed security configuration for the CyberSentinel REST API."""

    reader_keys: tuple[str, ...] = ()
    operator_keys: tuple[str, ...] = ()
    key_labels: dict[str, str] = Field(default_factory=dict)

    single_event_max_bytes: int = Field(default=65_536, ge=1024, le=1_048_576)
    batch_event_max_bytes: int = Field(default=262_144, ge=1024, le=4_194_304)
    default_max_body_bytes: int = Field(default=65_536, ge=1024, le=1_048_576)
    max_batch_items: int = Field(default=100, ge=1, le=500)

    read_rate_limit_per_minute: int = Field(default=60, ge=1)
    write_rate_limit_per_minute: int = Field(default=30, ge=1)
    invalid_auth_rate_limit_per_minute: int = Field(default=15, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    max_rate_limiter_buckets: int = Field(default=4096, ge=16)

    expose_docs: bool = False

    model_config = {"frozen": True}

    @model_validator(mode="after")
    def _validate_keys(self) -> "ApiSecurityConfig":
        for k in self.reader_keys:
            _validate_key_material(k, "reader")
        for k in self.operator_keys:
            _validate_key_material(k, "operator")

        if set(self.reader_keys).intersection(set(self.operator_keys)):
            raise ValueError(
                "Duplicate API key configured across reader and operator roles."
            )
        all_keys = set(self.reader_keys) | set(self.operator_keys)
        for key, label in self.key_labels.items():
            if not _SAFE_LABEL_RE.match(label):
                raise ValueError(
                    "Configured key label must match ^[A-Za-z0-9._-]{1,64}$."
                )
            if label in all_keys:
                raise ValueError("Configured key label must not equal any API key secret.")
        return self

    def principal_id_for_key(self, api_key: str) -> str:
        """Return a stable, non-secret identifier for a configured API key."""
        if api_key in self.key_labels:
            return self.key_labels[api_key]
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:8]

    @property
    def has_configured_keys(self) -> bool:
        return bool(self.reader_keys or self.operator_keys)

    @classmethod
    def from_env(cls) -> "ApiSecurityConfig":
        """Load API security configuration from environment variables."""
        expose_docs_raw = os.getenv("CYBERSENTINEL_EXPOSE_DOCS", "false").strip().lower()
        return cls(
            reader_keys=_parse_key_env(os.getenv("CYBERSENTINEL_READER_API_KEYS")),
            operator_keys=_parse_key_env(os.getenv("CYBERSENTINEL_OPERATOR_API_KEYS")),
            expose_docs=expose_docs_raw in ("1", "true", "yes"),
        )
