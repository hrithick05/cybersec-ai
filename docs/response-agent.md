# Response agent and human approval

The investigation graph proposes a Pydantic-validated `BLOCK_IP` response only.
That is the current response whitelist; unsupported action types fail schema
validation. Targets must match an incident/alert source IP, be globally routable,
and not match a critical IP/CIDR in
[`ai-service/agents/protected_assets.yaml`](../ai-service/agents/protected_assets.yaml).
The configured private, link-local, shared, multicast, and reserved ranges are
also refused. Missing or malformed protection configuration fails closed.

An approved response is **simulation only**. The executor calls the
service-token-protected backend endpoint `POST /api/blocked-ips/simulated`,
which verifies the action is approved and inserts a unique row in `blocked_ips`.
It does not invoke a host firewall or make network changes.

## Approval flow

```mermaid
sequenceDiagram
    autonumber
    participant D as Detector
    participant B as Spring backend
    participant K as Kafka
    participant A as AI service / LangGraph
    participant S as SQLite checkpointer
    participant U as Analyst/Admin UI
    participant DB as MySQL

    D->>B: Detection alert
    B->>K: incidents.created
    K->>A: Consume incident event
    A->>B: Fetch incident, alerts, IP history
    A->>A: Analyze, map MITRE, score severity
    A->>B: PUT incident analysis
    A->>A: Validate proposed BLOCK_IP + protected target policy
    A->>B: PATCH incident status PENDING_APPROVAL
    A->>K: actions.proposed (proposalId)
    K->>B: Consume proposal
    B->>DB: Insert proposed_actions (unique proposalId)
    B->>DB: Set incident PENDING_APPROVAL
    A->>S: Checkpoint graph state (thread_id = incident_id)
    A->>A: interrupt before execution
    U->>B: GET /api/approvals?status=PENDING
    B->>DB: Load incident, evidence, proposal
    B-->>U: Approval queue
    U->>B: POST /api/approvals/{id}/decision + comment
    B->>DB: Lock pending action, save decision + audit_logs
    B->>K: actions.decided
    B->>A: POST /resume (proposalId, actionId, decision)
    A->>S: Resume checkpoint by incident thread_id
    alt Approved
        A->>B: POST /api/blocked-ips/simulated
        B->>DB: Insert unique simulated blocked_ips row
        A->>B: Set incident ACTIONED
    else Rejected
        A->>B: Set incident INVESTIGATING
        Note over A,B: No block is executed
    end
    U->>B: GET /api/blocked-ips and /api/audit-logs
    B-->>U: Simulated actions and decision audit trail
```

## Persistence, roles, and idempotency

- LangGraph checkpoints use SQLite at `LANGGRAPH_CHECKPOINT_DB`; Compose mounts
  the file under the persistent `ai-state` volume. Each incident uses its
  numeric ID as `thread_id`.
- The AI service publishes `actions.proposed`. The backend stores proposals in
  `proposed_actions` with a unique `proposal_id`; Kafka redelivery does not
  create a second proposal.
- Approval reads and decisions are restricted to `ANALYST` and `ADMIN` JWT
  roles. Set `ANALYST_USERNAME` and `ANALYST_PASSWORD` to enable an analyst
  login; the configured `ADMIN_USERNAME` and `ADMIN_PASSWORD` provide the
  administrator login.
- A decision requires a nonblank comment. The backend locks the pending row;
  repeating the same decision/comment is an idempotent dispatch retry and does
  not write another audit entry. A conflicting or second decision returns
  `409 Conflict`.
- The resume route validates the proposal ID against the checkpoint and refuses
  stale or already-completed graph state. The simulated blocked-IP row is
  unique per action, so a resume retry cannot duplicate execution records.
- `actions.decided`, `audit_logs`, and the final incident status preserve the
  accountable outcome. Rejection returns the incident to `INVESTIGATING`.

## Local configuration

The Compose `demo` profile supplies Kafka topic names, the internal AI URL,
shared service token, protection-file path, and checkpoint-volume path. Put
non-default credentials in `.env`, including an analyst password if needed.
After starting the profile, ingest the knowledge base as documented in
[`investigation-agent.md`](./investigation-agent.md).
