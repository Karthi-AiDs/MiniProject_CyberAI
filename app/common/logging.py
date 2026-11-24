"""
CyberSentinel — Structured Logging

JSON-structured logs for security observability.
Every log entry includes structured fields for filtering and analysis.
"""

import logging
import json
from datetime import datetime, timezone
from typing import Any


class StructuredFormatter(logging.Formatter):
    """Formats log records as JSON for structured log aggregation."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Attach any extra structured fields
        for field in (
            "event_type", "source", "target", "action", "decision",
            "risk", "severity", "rule", "incident_id", "event_id",
        ):
            val = getattr(record, field, None)
            if val is not None:
                log_entry[field] = val

        return json.dumps(log_entry)


def get_logger(name: str) -> logging.Logger:
    """Create a structured logger for the given module name."""
    logger = logging.getLogger(f"cybersentinel.{name}")

    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(StructuredFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False

    return logger


def security_log(
    logger: logging.Logger,
    message: str,
    *,
    event_type: str | None = None,
    source: str | None = None,
    target: str | None = None,
    action: str | None = None,
    decision: str | None = None,
    risk: float | None = None,
    severity: str | None = None,
    rule: str | None = None,
    incident_id: str | None = None,
    event_id: str | None = None,
    level: int = logging.INFO,
) -> None:
    """Emit a structured security log entry with domain-specific fields."""
    extra: dict[str, Any] = {}
    if event_type is not None:
        extra["event_type"] = event_type
    if source is not None:
        extra["source"] = source
    if target is not None:
        extra["target"] = target
    if action is not None:
        extra["action"] = action
    if decision is not None:
        extra["decision"] = decision
    if risk is not None:
        extra["risk"] = risk
    if severity is not None:
        extra["severity"] = severity
    if rule is not None:
        extra["rule"] = rule
    if incident_id is not None:
        extra["incident_id"] = incident_id
    if event_id is not None:
        extra["event_id"] = event_id

    logger.log(level, message, extra=extra)
