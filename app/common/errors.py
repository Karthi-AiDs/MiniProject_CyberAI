"""
CyberSentinel — Domain Error Classes

Structured errors for the security engine.
Each error carries enough context to produce a useful API response
without exposing internal implementation details.
"""


class CyberSentinelError(Exception):
    """Base error for all CyberSentinel domain exceptions."""

    def __init__(self, message: str, code: str = "INTERNAL_ERROR", status_code: int = 500):
        self.message = message
        self.code = code
        self.status_code = status_code
        super().__init__(self.message)


# ── Entity Errors ────────────────────────────────

class EntityNotFoundError(CyberSentinelError):
    """Raised when a requested entity does not exist."""

    def __init__(self, entity_type: str, entity_id: str):
        super().__init__(
            message=f"{entity_type} with id '{entity_id}' not found",
            code="ENTITY_NOT_FOUND",
            status_code=404,
        )
        self.entity_type = entity_type
        self.entity_id = entity_id


class DuplicateEntityError(CyberSentinelError):
    """Raised when attempting to create an entity that already exists."""

    def __init__(self, entity_type: str, identifier: str):
        super().__init__(
            message=f"{entity_type} '{identifier}' already exists",
            code="DUPLICATE_ENTITY",
            status_code=409,
        )
        self.entity_type = entity_type
        self.identifier = identifier


class InvalidStateTransitionError(CyberSentinelError):
    """Raised when an entity state transition is not allowed."""

    def __init__(self, entity_type: str, entity_id: str, current_state: str, target_state: str):
        super().__init__(
            message=(
                f"Cannot transition {entity_type} '{entity_id}' "
                f"from {current_state} to {target_state}"
            ),
            code="INVALID_STATE_TRANSITION",
            status_code=400,
        )


# ── Validation Errors ────────────────────────────

class ValidationError(CyberSentinelError):
    """Raised when input data fails validation."""

    def __init__(self, message: str, field: str | None = None):
        super().__init__(
            message=message,
            code="VALIDATION_ERROR",
            status_code=400,
        )
        self.field = field


class InvalidPermissionError(CyberSentinelError):
    """Raised when a requested permission is not recognized."""

    def __init__(self, permission: str):
        super().__init__(
            message=f"Invalid permission: '{permission}'",
            code="INVALID_PERMISSION",
            status_code=400,
        )


# ── Authorization Errors ─────────────────────────

class AuthorizationDeniedError(CyberSentinelError):
    """Raised when an access request is denied by the authorization engine.
    
    Note: This is NOT typically raised as an exception in normal flow.
    The authorization engine returns structured decisions instead.
    This error is for cases where authorization failure must halt processing.
    """

    def __init__(self, reason: str, rule_id: str | None = None):
        super().__init__(
            message=f"Authorization denied: {reason}",
            code="AUTHORIZATION_DENIED",
            status_code=403,
        )
        self.reason = reason
        self.rule_id = rule_id


class AuthenticationError(CyberSentinelError):
    """Raised when identity verification fails."""

    def __init__(self, message: str = "Authentication failed"):
        super().__init__(
            message=message,
            code="AUTHENTICATION_FAILED",
            status_code=401,
        )


# ── Relationship Errors ──────────────────────────

class RelationshipError(CyberSentinelError):
    """Raised for relationship-specific errors."""

    def __init__(self, message: str):
        super().__init__(
            message=message,
            code="RELATIONSHIP_ERROR",
            status_code=400,
        )


class SelfRelationshipError(RelationshipError):
    """Raised when attempting to create a relationship from a node to itself."""

    def __init__(self, node_id: str):
        super().__init__(message=f"Cannot create self-relationship for node '{node_id}'")


# ── Persistence Errors ───────────────────────────

class PersistenceError(CyberSentinelError):
    """Raised when a database operation fails."""

    def __init__(self, message: str):
        super().__init__(
            message=message,
            code="PERSISTENCE_ERROR",
            status_code=500,
        )


# ── Graph Errors ─────────────────────────────────

class GraphError(CyberSentinelError):
    """Raised for graph-engine-specific errors."""

    def __init__(self, message: str):
        super().__init__(
            message=message,
            code="GRAPH_ERROR",
            status_code=500,
        )


# ── Detection Errors ─────────────────────────────

class DetectionRuleExecutionError(CyberSentinelError):
    """Raised when a threat detection rule fails unexpectedly during event evaluation."""

    def __init__(self, rule_id: str, event_id: str, message: str | None = None):
        safe_msg = (
            message
            or f"Detection rule '{rule_id}' failed while evaluating event '{event_id}'"
        )
        super().__init__(
            message=safe_msg,
            code="DETECTION_RULE_EXECUTION_ERROR",
            status_code=500,
        )
        self.rule_id = rule_id
        self.event_id = event_id

