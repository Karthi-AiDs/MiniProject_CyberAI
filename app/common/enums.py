"""
CyberSentinel — Common Enums

All domain-level enumerations used across the security engine.
Centralized here to avoid scattered string constants.
"""

from enum import Enum


# ──────────────────────────────────────────────
# Agent
# ──────────────────────────────────────────────

class AgentType(str, Enum):
    """Classification of agent roles in the multi-agent system."""
    ORCHESTRATOR = "ORCHESTRATOR"
    DATA_AGENT = "DATA_AGENT"
    ANALYSIS_AGENT = "ANALYSIS_AGENT"
    RESEARCH_AGENT = "RESEARCH_AGENT"
    FINANCE_AGENT = "FINANCE_AGENT"
    USER_AGENT = "USER_AGENT"


class AgentStatus(str, Enum):
    """Lifecycle status of an agent. Determines participation in the system."""
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    QUARANTINED = "QUARANTINED"
    DISABLED = "DISABLED"


class NodeStatus(str, Enum):
    """Generic status for non-agent graph nodes (tools, services, resources)."""
    ACTIVE = "ACTIVE"
    RESTRICTED = "RESTRICTED"
    DISABLED = "DISABLED"


# ──────────────────────────────────────────────
# Trust
# ──────────────────────────────────────────────

class TrustLevel(str, Enum):
    """Human-readable trust classification derived from numeric score."""
    LOW = "LOW"              # 0–29
    MEDIUM = "MEDIUM"        # 30–59
    HIGH = "HIGH"            # 60–79
    VERY_HIGH = "VERY_HIGH"  # 80–100


# ──────────────────────────────────────────────
# Permissions & Actions
# ──────────────────────────────────────────────

class Permission(str, Enum):
    """Actions that can be requested or granted between graph nodes."""
    READ = "READ"
    WRITE = "WRITE"
    EXECUTE = "EXECUTE"
    DELETE = "DELETE"
    DELEGATE = "DELEGATE"
    MESSAGE = "MESSAGE"
    INVOKE = "INVOKE"


# ──────────────────────────────────────────────
# Relationships
# ──────────────────────────────────────────────

class RelationshipType(str, Enum):
    """Classification of edges in the security graph."""
    COMMUNICATES_WITH = "COMMUNICATES_WITH"
    INVOKES = "INVOKES"
    ACCESSES = "ACCESSES"
    TRUSTS = "TRUSTS"
    DELEGATES_TO = "DELEGATES_TO"
    DATA_FLOW = "DATA_FLOW"


# ──────────────────────────────────────────────
# Graph Node Types
# ──────────────────────────────────────────────

class NodeType(str, Enum):
    """Types of nodes in the security graph."""
    AGENT = "AGENT"
    TOOL = "TOOL"
    SERVICE = "SERVICE"
    RESOURCE = "RESOURCE"


# ──────────────────────────────────────────────
# Risk & Severity
# ──────────────────────────────────────────────

class RiskLevel(str, Enum):
    """Risk severity classification. Derived from numeric score."""
    LOW = "LOW"              # 0–29
    MEDIUM = "MEDIUM"        # 30–59
    HIGH = "HIGH"            # 60–79
    CRITICAL = "CRITICAL"    # 80–100


class SignalCategory(str, Enum):
    """Categories of security signals produced by the detection engine."""
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"
    PERMISSION_VIOLATION = "PERMISSION_VIOLATION"
    BEHAVIOR_DEVIATION = "BEHAVIOR_DEVIATION"
    SENSITIVE_RESOURCE = "SENSITIVE_RESOURCE"
    PRIVILEGED_OPERATION = "PRIVILEGED_OPERATION"
    FREQUENCY_SPIKE = "FREQUENCY_SPIKE"
    TARGET_SCANNING = "TARGET_SCANNING"
    UNEXPECTED_TOOL = "UNEXPECTED_TOOL"
    SUSPICIOUS_RELATIONSHIP = "SUSPICIOUS_RELATIONSHIP"


# ──────────────────────────────────────────────
# Incident
# ──────────────────────────────────────────────

class IncidentStatus(str, Enum):
    """Lifecycle status of a security incident."""
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    DISMISSED = "DISMISSED"


# ──────────────────────────────────────────────
# Containment
# ──────────────────────────────────────────────

class ContainmentAction(str, Enum):
    """Types of containment actions the engine can recommend."""
    MONITOR = "MONITOR"
    RESTRICT_EDGE = "RESTRICT_EDGE"
    BLOCK_EDGE = "BLOCK_EDGE"
    REVOKE_TOOL = "REVOKE_TOOL"
    ISOLATE_AGENT = "ISOLATE_AGENT"


class ApprovalStatus(str, Enum):
    """Lifecycle approval decision status for advisory containment plans."""
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


# ──────────────────────────────────────────────
# Authorization
# ──────────────────────────────────────────────

class AuthDecision(str, Enum):
    """Result of an authorization evaluation."""
    ALLOW = "ALLOW"
    DENY = "DENY"


class AuthRuleId(str, Enum):
    """Named authorization rules. Each maps to one testable check."""
    R_001_UNKNOWN_SOURCE = "R-001"
    R_002_UNKNOWN_TARGET = "R-002"
    R_003_DISABLED_SOURCE = "R-003"
    R_004_DISABLED_TARGET = "R-004"
    R_005_NO_RELATIONSHIP = "R-005"
    R_006_DISABLED_RELATIONSHIP = "R-006"
    R_007_PERMISSION_DENIED = "R-007"
    R_008_SENSITIVE_TRUST = "R-008"
    R_009_PATH_NO_POLICY = "R-009"
    R_010_ALLOW = "R-010"


# ──────────────────────────────────────────────
# Audit
# ──────────────────────────────────────────────

class AuditAction(str, Enum):
    """Types of auditable actions in the system."""
    AGENT_CREATED = "AGENT_CREATED"
    AGENT_UPDATED = "AGENT_UPDATED"
    AGENT_STATUS_CHANGED = "AGENT_STATUS_CHANGED"
    TRUST_CHANGED = "TRUST_CHANGED"
    RELATIONSHIP_CREATED = "RELATIONSHIP_CREATED"
    RELATIONSHIP_REMOVED = "RELATIONSHIP_REMOVED"
    RELATIONSHIP_UPDATED = "RELATIONSHIP_UPDATED"
    ACCESS_REQUESTED = "ACCESS_REQUESTED"
    ACCESS_ALLOWED = "ACCESS_ALLOWED"
    ACCESS_DENIED = "ACCESS_DENIED"
    POLICY_CREATED = "POLICY_CREATED"
    POLICY_UPDATED = "POLICY_UPDATED"
    INCIDENT_CREATED = "INCIDENT_CREATED"
    INCIDENT_UPDATED = "INCIDENT_UPDATED"
    CONTAINMENT_RECOMMENDED = "CONTAINMENT_RECOMMENDED"
    CONTAINMENT_APPROVED = "CONTAINMENT_APPROVED"
    CONTAINMENT_REJECTED = "CONTAINMENT_REJECTED"
    CONTAINMENT_EXECUTED = "CONTAINMENT_EXECUTED"


# ──────────────────────────────────────────────
# Runtime Event Status
# ──────────────────────────────────────────────

class EventStatus(str, Enum):
    """Status of a runtime event after processing."""
    PENDING = "PENDING"
    ALLOWED = "ALLOWED"
    DENIED = "DENIED"
    FLAGGED = "FLAGGED"


# ──────────────────────────────────────────────
# Graph Edge Kind
# ──────────────────────────────────────────────

class EdgeKind(str, Enum):
    """Distinguishes edge types in the security graph.

    CONFIGURED_RELATIONSHIP: An explicitly defined relationship between entities
        (from Phase 2 topology). Key format: 'relationship:<relationship_id>'
    OBSERVED_INTERACTION: A runtime event observed through monitoring
        (from Phase 3 events). Key format: 'event:<event_id>'

    These are structurally distinct facts:
    - A configured relationship does NOT prove observed interaction.
    - An observed interaction does NOT prove authorized relationship.
    """
    CONFIGURED_RELATIONSHIP = "CONFIGURED_RELATIONSHIP"
    OBSERVED_INTERACTION = "OBSERVED_INTERACTION"


# ──────────────────────────────────────────────
# Baseline Provenance
# ──────────────────────────────────────────────

class BaselineProvenance(str, Enum):
    """Origin and calibration source of a baseline configuration."""
    CONFIGURED_DEFAULT = "CONFIGURED_DEFAULT"
    NORMAL_OPERATION_SAMPLE = "NORMAL_OPERATION_SAMPLE"
    MANUAL_OVERRIDE = "MANUAL_OVERRIDE"

