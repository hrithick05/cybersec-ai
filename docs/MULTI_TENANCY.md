# Multi-Tenancy (Phase 1)

AegisMesh is multi-tenant. Every tenant-owned row carries a `tenant_id`
slugs that isolates data across the database, Kafka, Redis, WebSocket,
AI service, and Qdrant knowledge base. The seeded `default` organization
keeps every pre-existing flow working unchanged.

## Tenant model

- `organizations` table (`slug`, `name`, `created_at`); `default` is seeded
  by `V2__multi_tenancy.sql` (H2/Flyway). The MySQL compose profile uses
  `ddl-auto: update` and has no Flyway migrations — see *Known gaps*.
- `AppRole`: `USER`, `VIEWER` (read-only), `ANALYST`, `ADMIN` (tenant-scoped),
  `PLATFORM_ADMIN` (cross-tenant, can create organizations via
  `/api/platform/organizations`).
- JWT carries a `tenantId` claim. `JwtAuthenticationFilter` (Bearer) and
  `ServiceTokenAuthenticationFilter` (`X-Service-Token` + optional
  `X-Tenant-Id`) populate `TenantContext`, a `ThreadLocal` defaulting to
  `default`.

## Enforcement points

| Layer | Mechanism |
| --- | --- |
| DB | Hibernate discriminator multi-tenancy: `@TenantId` on `Alert`, `Incident`, `Action`, `AuditLog`, `BlockedIp`, `IncidentReport`, `ResourceAccessLog`. Resolver bean wired via `HibernatePropertiesCustomizer` in `AegisMeshApplication`. `AppUser` is deliberately NOT `@TenantId` — login happens before tenant resolution; `AuthService` scopes user queries manually. |
| Kafka | `tenant_id` on `DetectionAlertMessage`, `ActionProposalEvent`, `IncidentCreatedEvent`. Consumers validate against `TenantDirectory` (`organizations` table); unknown tenants are poison → DLQ. `TenantContext` is set for the handling thread and cleared in `finally`. |
| Redis | All keys prefixed `t:{tenant}:` (`RedisAlertState`, `RedisIncidentState`) — dedup and incident grouping are per tenant. |
| WebSocket | Alerts broadcast to `/topic/tenants/{tenant}/alerts`. `WebSocketAuthInterceptor` validates the STOMP CONNECT JWT, stores the session tenant, and drops SUBSCRIBE frames to other tenants' topics. |
| AI service | `agents/tenancy.py` ContextVar; consumer reads `tenant_id` from `incidents.created`; `InvestigationRunner` sets backend `X-Tenant-Id`, scopes the LangGraph `thread_id` to `{tenant}:{incidentId}`, and passes `tenant_id` into graph state for per-tenant protected assets (`protected_assets.<tenant>.yaml` override). |
| Qdrant | Payload `tenant_id` on every chunk; `search_knowledge` always appends a `tenant_id` MatchAny filter of `{tenant, global}` — tenant docs can never leak across tenants; shared MITRE content lives under `global`. Ingest derives tenant from `tenants/<slug>/` paths or `tenant_id` front matter. |
| Audit | `resource_access_logs` records actor + tenant + timestamp for incident/report/PDF reads (`AccessAuditService`). |

## Frontend

- Login response stores `tenantId`; API client sends it as `X-Tenant-Id`
  on service-style calls and the WS URL subscribes to the tenant topic.
- Header shows tenant name; `VIEWER` hides triage, incident creation,
  status changes, retry, and approval controls.
- `PLATFORM_ADMIN` gets an **Organizations** view (`/api/platform/organizations`).

## Acceptance tests

- `backend/.../TenantIsolationIntegrationTest` (7 tests): cross-tenant
  404s on every resource endpoint, list-endpoint isolation, same source IP
  never groups across tenants, VIEWER write denial, PLATFORM_ADMIN grant
  restrictions, org management authz.
- `backend/.../websocket/WebSocketAuthInterceptorTest` (5 tests): per-tenant
  topic subscribe authorization.
- `ai-service/tests/test_tenancy.py` (8 tests): consumer tenant extraction
  + poison rejection, runner thread/backend scoping, `X-Tenant-Id` header,
  Qdrant tenant filter construction.

## Known gaps / risks

- **MySQL profile**: no Flyway migrations exist for MySQL; `ddl-auto: update`
  will add `tenant_id` columns on boot but will not backfill or create the
  `organizations` seed row. Provisioning a MySQL tenant requires manual SQL.
- `external-validation runs` table mentioned in the phase spec does not
  exist as a tenant-owned entity yet (evaluation API is read-only metadata).
- Qdrant payload filtering works without explicit payload indexes but is
  slower at scale; add `tenant_id` keyword indexes when volume grows.
- `tenant_id` on Kafka messages is trusted after `TenantDirectory`
  validation; producers (detector) currently emit the default tenant only.
