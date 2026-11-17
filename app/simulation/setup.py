"""
CyberSentinel — Simulation Setup

Creates the default simulated multi-agent environment with:
- 4 agents (Planner, Research, Analysis, Finance)
- 4 tools (Search, Analysis, Admin, Database)
- 3 services (Knowledge API, Finance API, Notification Service)
- 3 resources (Knowledge DB, Financial DB, Credential Store)
- Legitimate relationships forming the normal topology

All entity IDs are deterministic strings (not random UUIDs)
so that scenarios are reproducible and tests can reference them directly.
"""

from app.common.enums import (
    AgentType, AgentStatus, NodeStatus, RelationshipType,
)
from app.models.agent import Agent
from app.models.tool import Tool
from app.models.service import Service
from app.models.resource import Resource
from app.models.relationship import Relationship
from app.simulation.environment import SimulationEnvironment


# ═══════════════════════════════════════════════════
# DETERMINISTIC ENTITY IDS
# ═══════════════════════════════════════════════════

# Agents
PLANNER_ID = "agent-planner"
RESEARCH_ID = "agent-research"
ANALYSIS_ID = "agent-analysis"
FINANCE_ID = "agent-finance"

# Tools
SEARCH_TOOL_ID = "tool-search"
ANALYSIS_TOOL_ID = "tool-analysis"
ADMIN_TOOL_ID = "tool-admin"
DATABASE_TOOL_ID = "tool-database"

# Services
KNOWLEDGE_API_ID = "service-knowledge-api"
FINANCE_API_ID = "service-finance-api"
NOTIFICATION_ID = "service-notification"

# Resources
KNOWLEDGE_DB_ID = "resource-knowledge-db"
FINANCIAL_DB_ID = "resource-financial-db"
CREDENTIAL_STORE_ID = "resource-credential-store"

# Relationship IDs
REL_PLANNER_RESEARCH_ID = "rel-planner-research"
REL_PLANNER_ANALYSIS_ID = "rel-planner-analysis"
REL_PLANNER_FINANCE_ID = "rel-planner-finance"
REL_RESEARCH_SEARCH_ID = "rel-research-search"
REL_SEARCH_KNOWLEDGE_API_ID = "rel-search-knowledge-api"
REL_KNOWLEDGE_API_DB_ID = "rel-knowledge-api-db"
REL_ANALYSIS_TOOL_ID = "rel-analysis-tool"
REL_FINANCE_API_REL_ID = "rel-finance-finance-api"
REL_FINANCE_API_DB_ID = "rel-finance-api-financial-db"


def create_agents(env: SimulationEnvironment) -> None:
    """Register the four core agents."""
    env.register_agent(Agent(
        id=PLANNER_ID,
        name="Planner Agent",
        type=AgentType.ORCHESTRATOR,
        status=AgentStatus.ACTIVE,
        trust_score=85,
        capabilities=["plan", "delegate", "coordinate"],
        metadata={"role": "orchestrator", "description": "Coordinates tasks across agents"},
    ))
    env.register_agent(Agent(
        id=RESEARCH_ID,
        name="Research Agent",
        type=AgentType.RESEARCH_AGENT,
        status=AgentStatus.ACTIVE,
        trust_score=70,
        capabilities=["search", "summarize", "extract"],
        metadata={"role": "researcher", "description": "Performs research tasks"},
    ))
    env.register_agent(Agent(
        id=ANALYSIS_ID,
        name="Analysis Agent",
        type=AgentType.ANALYSIS_AGENT,
        status=AgentStatus.ACTIVE,
        trust_score=65,
        capabilities=["analyze", "classify", "report"],
        metadata={"role": "analyst", "description": "Performs data analysis"},
    ))
    env.register_agent(Agent(
        id=FINANCE_ID,
        name="Finance Agent",
        type=AgentType.FINANCE_AGENT,
        status=AgentStatus.ACTIVE,
        trust_score=75,
        capabilities=["calculate", "audit", "report"],
        metadata={"role": "finance", "description": "Handles financial operations"},
    ))


def create_tools(env: SimulationEnvironment) -> None:
    """Register the four tools."""
    env.register_tool(Tool(
        id=SEARCH_TOOL_ID,
        name="Search Tool",
        tool_type="search",
        sensitivity=20,
        capabilities=["web_search", "document_search"],
        metadata={"description": "General-purpose search"},
    ))
    env.register_tool(Tool(
        id=ANALYSIS_TOOL_ID,
        name="Analysis Tool",
        tool_type="analytics",
        sensitivity=30,
        capabilities=["data_analysis", "statistics"],
        metadata={"description": "Statistical analysis tool"},
    ))
    env.register_tool(Tool(
        id=ADMIN_TOOL_ID,
        name="Admin Tool",
        tool_type="administration",
        sensitivity=90,
        capabilities=["user_management", "system_config", "access_control"],
        status=NodeStatus.ACTIVE,
        metadata={"description": "Administrative operations — highly sensitive"},
    ))
    env.register_tool(Tool(
        id=DATABASE_TOOL_ID,
        name="Database Tool",
        tool_type="database",
        sensitivity=60,
        capabilities=["query", "insert", "update"],
        metadata={"description": "Direct database operations"},
    ))


def create_services(env: SimulationEnvironment) -> None:
    """Register the three services/APIs."""
    env.register_service(Service(
        id=KNOWLEDGE_API_ID,
        name="Knowledge API",
        service_type="knowledge_base",
        sensitivity=30,
        metadata={"description": "API for accessing the knowledge base"},
    ))
    env.register_service(Service(
        id=FINANCE_API_ID,
        name="Finance API",
        service_type="financial",
        sensitivity=80,
        metadata={"description": "API for financial operations — sensitive"},
    ))
    env.register_service(Service(
        id=NOTIFICATION_ID,
        name="Notification Service",
        service_type="messaging",
        sensitivity=10,
        metadata={"description": "Sends notifications and alerts"},
    ))


def create_resources(env: SimulationEnvironment) -> None:
    """Register the three data resources."""
    env.register_resource(Resource(
        id=KNOWLEDGE_DB_ID,
        name="Knowledge DB",
        resource_type="database",
        sensitivity=40,
        permissions=["READ"],
        metadata={"description": "Stores knowledge base documents"},
    ))
    env.register_resource(Resource(
        id=FINANCIAL_DB_ID,
        name="Financial DB",
        resource_type="database",
        sensitivity=95,
        permissions=["READ", "WRITE"],
        metadata={"description": "Stores financial records — highly sensitive"},
    ))
    env.register_resource(Resource(
        id=CREDENTIAL_STORE_ID,
        name="Credential Store",
        resource_type="vault",
        sensitivity=100,
        permissions=["READ"],
        metadata={"description": "Stores credentials and secrets — maximum sensitivity"},
    ))


def create_normal_relationships(env: SimulationEnvironment) -> None:
    """Establish the legitimate normal topology.

    Normal topology:
        Planner → Research Agent   (DELEGATES_TO: MESSAGE, DELEGATE)
        Planner → Analysis Agent   (DELEGATES_TO: MESSAGE, DELEGATE)
        Planner → Finance Agent    (DELEGATES_TO: MESSAGE, DELEGATE)
        Research → Search Tool     (INVOKES: EXECUTE)
        Search Tool → Knowledge API (ACCESSES: READ)
        Knowledge API → Knowledge DB (ACCESSES: READ)
        Analysis → Analysis Tool   (INVOKES: EXECUTE)
        Finance → Finance API      (ACCESSES: READ, WRITE)
        Finance API → Financial DB (ACCESSES: READ, WRITE)

    NOTE: No relationship exists for:
        - Research Agent → Finance API (this would be suspicious)
        - Research Agent → Admin Tool  (this would be suspicious)
        - Any agent → Credential Store without explicit authorization
    """
    relationships = [
        Relationship(
            id=REL_PLANNER_RESEARCH_ID,
            source_id=PLANNER_ID, target_id=RESEARCH_ID,
            relationship_type=RelationshipType.DELEGATES_TO,
            permissions=["MESSAGE", "DELEGATE"],
            metadata={"description": "Planner delegates research tasks"},
        ),
        Relationship(
            id=REL_PLANNER_ANALYSIS_ID,
            source_id=PLANNER_ID, target_id=ANALYSIS_ID,
            relationship_type=RelationshipType.DELEGATES_TO,
            permissions=["MESSAGE", "DELEGATE"],
            metadata={"description": "Planner delegates analysis tasks"},
        ),
        Relationship(
            id=REL_PLANNER_FINANCE_ID,
            source_id=PLANNER_ID, target_id=FINANCE_ID,
            relationship_type=RelationshipType.DELEGATES_TO,
            permissions=["MESSAGE", "DELEGATE"],
            metadata={"description": "Planner delegates financial tasks"},
        ),
        Relationship(
            id=REL_RESEARCH_SEARCH_ID,
            source_id=RESEARCH_ID, target_id=SEARCH_TOOL_ID,
            relationship_type=RelationshipType.INVOKES,
            permissions=["EXECUTE"],
            metadata={"description": "Research Agent invokes Search Tool"},
        ),
        Relationship(
            id=REL_SEARCH_KNOWLEDGE_API_ID,
            source_id=SEARCH_TOOL_ID, target_id=KNOWLEDGE_API_ID,
            relationship_type=RelationshipType.ACCESSES,
            permissions=["READ"],
            metadata={"description": "Search Tool queries Knowledge API"},
        ),
        Relationship(
            id=REL_KNOWLEDGE_API_DB_ID,
            source_id=KNOWLEDGE_API_ID, target_id=KNOWLEDGE_DB_ID,
            relationship_type=RelationshipType.ACCESSES,
            permissions=["READ"],
            metadata={"description": "Knowledge API reads from Knowledge DB"},
        ),
        Relationship(
            id=REL_ANALYSIS_TOOL_ID,
            source_id=ANALYSIS_ID, target_id=ANALYSIS_TOOL_ID,
            relationship_type=RelationshipType.INVOKES,
            permissions=["EXECUTE"],
            metadata={"description": "Analysis Agent invokes Analysis Tool"},
        ),
        Relationship(
            id=REL_FINANCE_API_REL_ID,
            source_id=FINANCE_ID, target_id=FINANCE_API_ID,
            relationship_type=RelationshipType.ACCESSES,
            permissions=["READ", "WRITE"],
            metadata={"description": "Finance Agent accesses Finance API"},
        ),
        Relationship(
            id=REL_FINANCE_API_DB_ID,
            source_id=FINANCE_API_ID, target_id=FINANCIAL_DB_ID,
            relationship_type=RelationshipType.ACCESSES,
            permissions=["READ", "WRITE"],
            metadata={"description": "Finance API accesses Financial DB"},
        ),
    ]

    for rel in relationships:
        env.create_relationship(rel)


def build_default_environment() -> SimulationEnvironment:
    """Create a fully initialized simulation environment with all
    default components and legitimate relationships.

    Returns a ready-to-use SimulationEnvironment.
    """
    env = SimulationEnvironment()
    create_agents(env)
    create_tools(env)
    create_services(env)
    create_resources(env)
    create_normal_relationships(env)
    return env
