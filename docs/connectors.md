# Security Data Connectors (Phase 3)

AegisMesh now ingests non-network telemetry (auth logs, firewall alerts,
endpoint events, server logs) alongside CICIDS flow data, through a
tenant-authenticated HTTP API, per-class Kafka topics, format parsers, and
transparent stateful detection rules.

## Ingestion API (Spring Boot)

Base path: `/api/ingest`

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/ingest/keys` | JWT, ADMIN/PLATFORM_ADMIN | Issue a tenant API key (plaintext returned once) |
| `GET /api/ingest/keys` | JWT, any role | List own tenant's keys (prefix only, never the secret) |
| `DELETE /api/ingest/keys/{id}` | JWT, ADMIN/PLATFORM_ADMIN | Revoke a key (tenant-scoped; foreign ids → 404) |
| `POST /api/ingest/events/{event_class}` | `X-Api-Key` header | Ingest raw log content |

`event_class` ∈ `network_flow, auth_log, firewall_alert, endpoint_event,
server_log`.

Keys look like `amk_<tenant>_<48 hex>`; only the SHA-256 hash is stored
(`tenant_api_keys` table, `V4__tenant_api_keys.sql`). Resolution derives the
tenant **from the key row** — a key can never ingest into another tenant, and
the payload cannot override `tenant_id`. Optional `rateLimitRpm` per key;
exceeding it returns `429`.

Request body: `text/plain` or `application/json`. Text is one record (may
contain multiple lines); JSON may be a single object or an array of records.
Each record is published as an envelope:

```json
{"schema":"ingest.v1","event_class":"auth_log","tenant_id":"default",
 "received_at":"...","raw":"<original record>"}
```

to Kafka topic `events.<event_class>`, keyed by tenant. Response `202`:
`{"accepted": N, "topic": "events.auth_log", "tenant_id": "..."}`.

## AI service: connectors package (`ai-service/connectors/`)

- `normalized.py` — `NormalizedEvent` (schema_version 2.0 contract in
  `contracts/normalized-event.schema.json`).
- `parsers.py` — `parse_event(event_class, raw)` → list of `NormalizedEvent`:
  - `auth_log`: Linux auth.log/syslog sshd/pam lines (Failed/Accepted password,
    invalid user, session opened/closed).
  - `endpoint_event`: Windows Security JSON — 4624 (logon), 4625 (failed
    logon), 4688 (process creation); EventData `Name`/`Value` pairs flattened.
  - `firewall_alert`: CSV (header row) or JSON/NDJSON.
  - `server_log`: generic key=value / JSON-lines application logs.
  - `network_flow`: Zeek conn.log and plain JSON flow records.
  - Unparseable input raises `ParseError` → DLQ.
- `rules.py` — `AuthRuleEngine`: stateful rules loaded from
  `config/rules/*.yaml` with `engine: auth_stateful`:
  - `AUTH-001` brute force (T1110): N failures per (src, account) / window.
  - `AUTH-002` password spray (T1110.003): N distinct accounts per src.
  - `AUTH-003` impossible travel (T1078): geo-distance vs elapsed time via the
    local GeoIP stub (`connectors/geoip.py`, offline; no external calls).
  - `AUTH-004` off-hours login (T1078): success outside UTC hour band, with
    per-key cooldown.
  Each rule supports `tenant_overrides: {tenant: false}` for per-tenant
  enable/disable; fired rules clear their window so alerts re-arm.
- `service.py` — `ConnectorConsumer`: subscribes `events.*` topics, validates
  the `ingest.v1` envelope (malformed → DLQ JSONL via `CONNECTOR_DLQ_PATH`),
  parses, routes through the **mapping layer**, and publishes
  `DetectionAlert`s to `alerts.detected` with `tenant_id`, `event_class`,
  `detector`, `rule_id`, `attack_ids`, `evidence`, `matched` fields.

Enabled in the API process with `CONNECTOR_KAFKA_ENABLED=true`
(`api/main.py` lifespan); topics via `CONNECTOR_TOPICS`, group via
`KAFKA_CONNECTOR_GROUP`.

## Mapping layer (replaces "rejects incomplete vectors")

`ConnectorConsumer._evaluate` routes every `NormalizedEvent`:

- `network_flow` **with** a non-empty `features` dict → ML flow detector
  (same `DetectorService.predict` path as `network.events`).
- `network_flow` **without** CICIDS features → counted as `skipped`, rules
  only. Fabricated features are never sent to the ML model.
- All other event types → rule engine only (it self-filters by
  `event_class`).

## Detection Coverage

`GET /api/ai/coverage?tenant=<slug>` (backend proxies with the caller's
tenant) returns every rule YAML including `engine` and `event_class`; the
frontend Rule inventory table shows both. Per-tenant `tenant_overrides` are
reflected in `enabled`.

## Live acceptance

`scripts/connector_e2e.py` runs the real consumer against Kafka: produces a
brute-force burst plus malformed payloads on `events.auth_log`, waits for
processing, and verifies stats + DLQ. On this machine consumer-group
coordination takes minutes — the script waits up to `--wait` (default 300s).

```
python scripts/connector_e2e.py --wait 300
# then check GET /api/incidents for src_ip 198.51.100.77
```

Unit/integration coverage: `ai-service/tests/test_connectors.py` (20 tests:
parsers ×6 sources, all 4 rules, per-tenant disable, consumer e2e incl.
DLQ paths, mapping-layer ML routing, tenant propagation) and
`backend/.../ingest/IngestApiIntegrationTest.java` (9 tests: key lifecycle,
hash-at-rest, tenant derivation, revocation, rate limit, cross-tenant
isolation, JSON array ingest).

## Known limitations

- Rule state is in-memory per consumer instance; restarts reset windows.
- GeoIP is a static stub (`connectors/geoip.py`) — extend with a real MMDB
  before relying on impossible-travel accuracy.
- Per-tenant rule toggles are config-file `tenant_overrides`, not a runtime
  API; hot-reload of `config/rules` is not implemented (restart required).
- `network_flow` JSON records without `features` are skipped by design; use
  the CICIDS producer for ML-scored flows.
