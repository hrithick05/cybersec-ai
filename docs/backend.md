# Phase 5 — Spring Boot Backend and Alert Management

Java 21 / Spring Boot 3.5.6 backend (`backend/`, package `com.aegismesh.backend`)
that consumes `alerts.detected` from Kafka, persists alerts in MySQL, exposes
authenticated REST APIs, groups alerts into incidents using Redis state, and
broadcasts new alerts to dashboard clients over STOMP WebSocket.

## Architecture

```
alerts.detected ──► AlertKafkaConsumer ──► AlertService.ingest ──► Redis + MySQL
                                          │  de-duplicate by src_ip + attack_type
                                          │  group within source-IP incident window
                                          ├── AFTER_COMMIT ──► incidents.created
                                          └── AFTER_COMMIT ──► /topic/alerts (STOMP)

/api/auth/login ──► JWT ──► /api/alerts/** (Spring Security, stateless)
```

- **Kafka**: `AlertKafkaConsumer` reads raw JSON strings, deserializes to
  `DetectionAlertMessage` (mirrors the Phase 4 Pydantic schema; unknown fields
  ignored), bean-validates, then persists. Malformed/schema-invalid messages
  are logged and skipped; persistence failures propagate to the container error
  handler for retry. Group ID and topic are configurable.
- **Severity** is *derived*, not model-provided — documented rules in
  `alert/Severity.java`: CRITICAL ≥ 0.90, HIGH ≥ 0.75, MEDIUM ≥ 0.50,
  LOW < 0.50 (covers `SUSPICIOUS_THRESHOLD` override alerts).
- **Idempotency**: unique `alert_id` column + `existsByAlertId` pre-check +
  `DuplicateKeyException` race handling. Kafka redeliveries never duplicate rows.
- **Redis and incident grouping**: activity for each unique alert ID updates
  per-IP rolling counts and last-seen history. Repeated source-IP/attack-type
  alerts are merged into one persisted alert during the dedup window. A distinct
  alert from the same source attaches to its open incident when it is at most
  five minutes from the incident's last-seen time; otherwise a new incident is
  created. The interval boundary is inclusive. Redis key names and TTLs are
  documented in [redis-keys.md](./redis-keys.md).
- **Incident events**: newly created incidents publish their JSON event to the
  configurable Kafka topic `incidents.created` after the database transaction
  commits.
- **WebSocket**: STOMP endpoint `/ws`, simple broker `/topic`; the
  `AlertBroadcastListener` fires `AFTER_COMMIT`, so clients only see alerts
  that are actually persisted.

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `MYSQL_URL` / `MYSQL_USER` / `MYSQL_PASSWORD` | `jdbc:mysql://localhost:3306/aegismesh`, `aegismesh`, *(required)* | Datasource |
| `JPA_DDL_AUTO` | `update` | Hibernate DDL mode |
| `KAFKA_BOOTSTRAP` or `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Kafka brokers |
| `KAFKA_ALERT_TOPIC` | `alerts.detected` | Consumed topic |
| `KAFKA_CONSUMER_GROUP` | `aegismesh-backend` | Consumer group |
| `KAFKA_AUTO_OFFSET_RESET` | `earliest` | Offset reset policy |
| `KAFKA_INCIDENT_TOPIC` | `incidents.created` | Published incident creation topic |
| `KAFKA_ACTION_PROPOSED_TOPIC` | `actions.proposed` | Consumed response proposal topic |
| `KAFKA_ACTION_DECIDED_TOPIC` | `actions.decided` | Published approval decision topic |
| `AI_SERVICE_URL` | `http://localhost:8000` | Internal AI service `/resume` callback |
| `SPRING_DATA_REDIS_HOST` / `SPRING_DATA_REDIS_PORT` | `localhost` / `6379` | Spring Data Redis connection |
| `IP_COUNTER_WINDOW_MS` | `300000` | Rolling per-IP activity window |
| `IP_HISTORY_TTL_SECONDS` | `2592000` | IP history retention |
| `ALERT_DEDUP_WINDOW_MS` | `60000` | Same-IP, same-attack alert merge window |
| `INCIDENT_GROUPING_WINDOW_MS` | `300000` | Open-incident grouping window |
| `SERVER_PORT` / `BACKEND_PORT` | `8080` | HTTP port |
| `JWT_SECRET` | *(ephemeral if unset)* | HS256 signing key, ≥32 bytes |
| `JWT_EXPIRATION_MS` | `3600000` | Token TTL |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin`, *(required for login)* | Dashboard credentials (BCrypt-hashed at startup) |
| `ANALYST_USERNAME` / `ANALYST_PASSWORD` | unset | Optional analyst credentials; grants approval access |
| `WS_ALLOWED_ORIGINS` | `*` | STOMP endpoint CORS |

No credentials are hardcoded. If `JWT_SECRET` is unset an ephemeral key is
generated (tokens invalidate on restart); if `ADMIN_PASSWORD` is unset the
login endpoint returns 503.

## Running

```powershell
cd backend
# build
<path-to-maven>/bin/mvn -DskipTests package
# run (env vars as above)
$env:MYSQL_PASSWORD="aegismesh"; $env:ADMIN_PASSWORD="change-me"
$env:JWT_SECRET="<64-hex-chars>"; $env:SERVER_PORT="8081"
java -jar target/aegismesh-backend-0.1.0.jar
```

Requires the Phase 4 Kafka broker and MySQL schema (auto-created via
`ddl-auto: update`), and Redis. Start Redis with:

```powershell
docker compose --profile core up -d redis
```

## REST API (all under `/api`, JWT required except `/api/auth/**`)

| Endpoint | Description |
|---|---|
| `POST /api/auth/login` | `{username, password}` → `{token, tokenType, role, expiresInMs}` |
| `GET /api/alerts` | Paged list; filters `status`, `severity`, `attackType`, `srcIp`; `page`, `size` (≤200), `sort=field,dir` (whitelisted fields) |
| `GET /api/alerts/{id}` | Single alert, 404 JSON error if absent |
| `GET /api/alerts/summary` | `{total, byStatus, bySeverity, last24h}` |
| `GET /api/alerts/recent?limit=N` | Latest N alerts (≤200) |
| `PATCH /api/alerts/{id}/status` | `{status}` ∈ `NEW, ACKNOWLEDGED, INVESTIGATING, RESOLVED, FALSE_POSITIVE` |
| `GET /api/incidents` | Paged list; filters `status`, `severity`; `page`, `size` |
| `GET /api/incidents/{id}` | Incident detail incl. linked alerts |
| `GET /api/incidents/{id}/alerts` | Alert rows linked to the incident |
| `GET /api/incidents/summary` | `{total, byStatus}` |
| `POST /api/incidents` | `{title, summary?, severity?, alertIds?[]}` → 201 |
| `POST /api/incidents/{id}/alerts/{alertId}` | Link an alert to an incident |
| `PATCH /api/incidents/{id}/status` | `{status}` ∈ `OPEN, INVESTIGATING, PENDING_APPROVAL, ACTIONED, CLOSED` |
| `GET /api/actions` | Paged list; filter `status`; `page`, `size` |
| `GET /api/actions/{id}` | Single proposed/decided action |
| `GET /api/actions/summary` | `{total, byStatus, pending}` |
| `GET /api/actions/history?limit=N` | Decided actions (APPROVED/REJECTED), newest first |
| `POST /api/actions` | Propose a bounded action `{incidentId?, actionType, target, tier?, blastRadius?, reason?, criticVerdict?}` → 201; moves linked incident to `PENDING_APPROVAL` |
| `PATCH /api/actions/{id}/decision` | `{decision: APPROVED\|REJECTED, comment}` — comment mandatory; records `decidedBy` from JWT subject |
| `GET /api/approvals?status=PENDING` | Analyst/Admin approval queue with incident evidence and proposal risk |
| `POST /api/approvals/{id}/decision` | Analyst/Admin decision `{decision, comment}`; duplicate same decision is an idempotent retry |
| `GET /api/blocked-ips` | Simulated block records (Analyst/Admin) |
| `POST /api/blocked-ips/simulated` | Service-token-only; records an approved `BLOCK_IP` in `blocked_ips`; never changes a firewall |
| `GET /api/audit-logs` | Analyst/Admin approval audit trail |

Public IDs are derived from the PK: incidents `INC-0007`, actions `ACT-0003`.
Incident severity/confidence are recomputed from linked alerts (highest
severity wins; `Severity` enum is ordered most-severe-first).

Errors use a consistent `{timestamp, status, error, message, path}` body.

The response-agent approval lifecycle, persistent graph resume, role setup,
and Mermaid sequence diagram are documented in
[response-agent.md](./response-agent.md).

WebSocket: connect to `ws://<host>:<port>/ws` (STOMP `v12.stomp`), subscribe
to `/topic/alerts` for `AlertResponse` JSON on every newly persisted alert.
The React Incidents view provides a grouped incident list and detail header,
linked alert table, and first/last-seen timeline.

## Tests

```powershell
cd backend
<path-to-maven>/bin/mvn test
```

Tests use an H2 in-memory datasource; Kafka listener auto-startup is disabled,
and integration tests mock Redis/Kafka boundaries (no Docker/Testcontainers
required):

- `AlertKafkaConsumerTest` — valid/malformed/null/schema-invalid JSON,
  persistence-failure propagation
- `AlertRepositoryTest` — persistence, unique `alert_id` constraint, aggregates
- `AlertServiceTest` — severity derivation, duplicate short-circuit, event publish
- `IncidentGroupingPolicyTest` — same-source/open-only grouping and exact
  five-minute boundary behavior, including out-of-order alert timestamps
- `AlertApiIntegrationTest` (@SpringBootTest + MockMvc) — 401 unauthenticated,
  login success/failure, list/get/summary/recent, filters, pagination bounds,
  sort whitelist, PATCH status + invalid status, idempotent duplicate ingest
- `AlertBroadcastListenerTest` — STOMP broadcast payload verification
- `AlertApiIntegrationTest` — 1,000 detections from one source deduplicate to
  one persisted alert linked to one incident, with incident occurrence count
  and `GET /api/incidents/{id}/alerts` response verification

## Live verification (2026-12-04)

- `mvn test`: **21 run, 0 failures**.
- App started on `SERVER_PORT=8081` against the Phase 4 Kafka broker and local
  MySQL 8.0 (`aegismesh` schema auto-created).
- Consumer group `aegismesh-backend` joined `alerts.detected-0` and persisted
  all retained alerts: MySQL `alerts` table = **27 rows, 27 distinct
  alert_ids**.
- REST verified live: login → JWT; `/api/alerts/summary` →
  `{total:27, bySeverity:{CRITICAL:10,HIGH:5,MEDIUM:10,LOW:2}}`; filtered
  list, `PATCH /status` persisted (`ACKNOWLEDGED`); bad status → 400;
  bad login → 401; unauthenticated → 401.
- WebSocket verified live: STOMP handshake `101` on `/ws`; a test alert
  published to `alerts.detected` was broadcast to a subscribed client as
  `AlertResponse` JSON on `/topic/alerts`.
