"""
CyberSentinel — Base Repository

Common persistence abstractions, deterministic JSON serialization,
deserialization, timezone formatting, and conflict detection helpers.
"""

from datetime import datetime, timezone
import json
from typing import Type, TypeVar
from pydantic import BaseModel, ValidationError

from app.persistence.database import DatabaseManager
from app.persistence.errors import DeserializationError, SerializationError

T = TypeVar("T", bound=BaseModel)


class BaseRepository:
    """Base class for all CyberSentinel domain repositories."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def _serialize(self, model: BaseModel) -> str:
        """Deterministic JSON serialization of a Pydantic model.

        Dumps with mode='json' (preserving enums, timestamps, and UUIDs)
        and canonical key sorting.
        """
        try:
            dumped = model.model_dump(mode="json")
            return json.dumps(dumped, sort_keys=True)
        except Exception as exc:
            raise SerializationError(
                f"Failed to serialize {model.__class__.__name__}: {exc}"
            ) from exc

    def _deserialize(self, model_cls: Type[T], raw_json: str) -> T:
        """Reconstruct a validated domain model from its stored JSON payload.

        Enforces full validation and preserves original field types,
        nested models, and timezone awareness.
        """
        try:
            return model_cls.model_validate_json(raw_json)
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            raise DeserializationError(
                f"Failed to reconstruct {model_cls.__name__} from stored payload: {exc}"
            ) from exc

    def _to_iso(self, dt: datetime) -> str:
        """Convert a datetime to an ISO-8601 string, ensuring timezone awareness."""
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()

    def _from_iso(self, iso_str: str) -> datetime:
        """Parse an ISO-8601 string into a timezone-aware UTC datetime."""
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt

    def _payloads_match(self, raw1: str, raw2: str) -> bool:
        """Check whether two JSON payloads represent equivalent domain models.

        Compares parsed dictionaries to be insensitive to key ordering differences.
        """
        try:
            d1 = json.loads(raw1)
            d2 = json.loads(raw2)
            return d1 == d2
        except Exception:
            return raw1.strip() == raw2.strip()

