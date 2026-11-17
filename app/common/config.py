"""
CyberSentinel — Application Configuration

All configurable parameters loaded from environment variables with safe defaults.
Security-sensitive values (weights, thresholds) are centralized here
so they are not buried in engine code.
"""

from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Application-wide configuration. Loaded from .env or environment variables."""

    # ── Application ──────────────────────────────
    app_name: str = "CyberSentinel"
    app_env: str = "development"
    app_debug: bool = True
    app_host: str = "0.0.0.0"
    app_port: int = 8000

    # ── Database ─────────────────────────────────
    database_path: str = "data/cybersentinel.db"

    # ── Security ─────────────────────────────────
    api_secret_key: str = "change-me-in-production"
    admin_api_key: str = "change-me-in-production"

    # ── Logging ──────────────────────────────────
    log_level: str = "INFO"
    log_format: str = "json"

    # ── Risk Engine Weights ──────────────────────
    risk_weight_unauthorized: int = Field(default=30, ge=0, le=100)
    risk_weight_privilege_escalation: int = Field(default=25, ge=0, le=100)
    risk_weight_sensitive_resource: int = Field(default=20, ge=0, le=100)
    risk_weight_repeated_attempts: int = Field(default=15, ge=0, le=100)
    risk_weight_low_trust: int = Field(default=10, ge=0, le=100)
    risk_weight_unusual_path: int = Field(default=15, ge=0, le=100)
    risk_weight_behavior_deviation: int = Field(default=20, ge=0, le=100)
    risk_weight_target_scanning: int = Field(default=15, ge=0, le=100)
    risk_weight_frequency_spike: int = Field(default=10, ge=0, le=100)

    # ── Detection Thresholds ─────────────────────
    detection_repeated_threshold: int = Field(default=5, ge=1)
    detection_window_seconds: int = Field(default=300, ge=10)
    detection_frequency_spike_multiplier: float = Field(default=3.0, ge=1.0)
    detection_target_scan_threshold: int = Field(default=3, ge=2)

    # ── Trust ────────────────────────────────────
    trust_default_score: int = Field(default=50, ge=0, le=100)
    trust_decay_on_violation: int = Field(default=10, ge=0, le=100)
    trust_decay_on_critical: int = Field(default=25, ge=0, le=100)
    trust_recovery_per_normal: int = Field(default=2, ge=0, le=100)
    trust_min_score: int = 0
    trust_max_score: int = 100

    # ── Alert Thresholds ─────────────────────────
    alert_risk_threshold: int = Field(default=60, ge=0, le=100)

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": False,
    }


# Singleton instance
settings = Settings()
