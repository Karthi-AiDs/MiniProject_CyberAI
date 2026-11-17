# CyberSentinel — Architectural Decisions Log

## ADR-001: Python + FastAPI over Node.js + Express

**Context**: The implementation plan specifies Python/FastAPI/NetworkX/SQLite.
The host machine has Python 3.13 and Node.js 22 available. No Java.

**Decision**: Use Python as specified in the plan.

**Rationale**:
- NetworkX is a Python-native graph library — no equivalent quality in Node.js
- Pydantic provides robust validation aligned with FastAPI
- pytest is mature for security rule testing
- Aligns with the documented project stack

---

## ADR-002: SQLite over PostgreSQL

**Context**: Need persistent storage for all domain entities.

**Decision**: SQLite via `aiosqlite` for async compatibility with FastAPI.

**Rationale**:
- Zero configuration, single file database
- Sufficient for prototype/demo workloads
- Can be swapped for PostgreSQL later without domain model changes
- Repository pattern keeps persistence separate from domain logic

---

## ADR-003: Rule-Based Detection over ML

**Context**: Detection engine must identify suspicious behavior.

**Decision**: Deterministic, rule-based detection. No ML in MVP.

**Rationale**:
- Explainable and reproducible results
- Independently testable rules
- Avoids training data requirements
- ML is a documented future extension point

---

## ADR-004: Blast Radius Separate from Risk

**Context**: Need to assess both danger level and impact scope.

**Decision**: Separate engines — risk answers "how dangerous?" and blast radius answers "how much could be affected?"

**Rationale**:
- Different inputs and calculations
- A low-risk event could have a large blast radius (or vice versa)
- Separating them produces richer security intelligence
- Containment uses blast radius; alerting uses risk

---

## ADR-005: Containment is Recommended, Not Executed

**Context**: MVP needs containment capabilities without destructive actions.

**Decision**: Containment engine produces recommendations. Graph modifications
(edge blocking, agent isolation) are simulated, not automatically executed.

**Rationale**:
- Safe prototype behavior
- Allows investigation before action
- Demonstrates the concept without real-world consequences

---

## ADR-006: Path Access Denied by Default

**Context**: If A→B→C exists, should A implicitly access C?

**Decision**: No. Indirect path access is DENIED unless an explicit policy allows it.

**Rationale**:
- Safer default interpretation
- Prevents implicit privilege escalation through graph traversal
- Path existence is useful for propagation analysis, not for authorization
