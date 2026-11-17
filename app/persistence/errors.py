"""
CyberSentinel — Persistence Errors

Exception hierarchy for database operations, constraint violations,
serialization issues, and record conflicts.
"""


class PersistenceError(Exception):
    """Base exception for all persistence layer errors."""


class DatabaseConnectionError(PersistenceError):
    """Raised when establishing a database connection fails."""


class DatabaseInitializationError(PersistenceError):
    """Raised when schema creation or migration fails."""


class RecordNotFoundError(PersistenceError):
    """Raised when a requested record does not exist in the database."""


class RecordConflictError(PersistenceError):
    """Raised when a record with the same ID already exists with conflicting data."""


class ConstraintViolationError(PersistenceError):
    """Raised when a foreign key or unique constraint is violated."""


class SerializationError(PersistenceError):
    """Raised when converting a domain model to database format fails."""


class DeserializationError(PersistenceError):
    """Raised when reconstructing a domain model from database format fails."""

