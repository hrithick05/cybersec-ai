# Architecture Decision Records

## ADR-001: Local-first demo implementation
- **Status:** Accepted
- **Context:** Docker and external datasets may be unavailable.
- **Decision:** Use a deterministic mock-LLM and synthetic event generator as the default executable path, while retaining provider and infrastructure abstractions.
- **Consequences:** Demo metrics are synthetic and must not be represented as real-world performance.

## ADR-002: Simulated responses only
- **Status:** Accepted
- **Context:** The system handles security findings.
- **Decision:** Responses are recorded in ledgers and no real network or host command is executed.
- **Consequences:** Production response integrations are intentionally excluded.
