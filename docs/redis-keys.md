# Redis key design

The backend uses Redis for short-lived alert deduplication, per-source IP
activity history, and an incident lookup cache. Keys are namespaced with
`aegismesh`; source addresses and source/type pairs are SHA-256 hashed so raw
addresses and attack labels do not appear in Redis key names.

| Key | Value | Default TTL | Behavior |
|---|---|---:|---|
| `aegismesh:ip:<sha256-ip>:events` | Sorted set of alert IDs, scored by ingest time in epoch milliseconds | 30 days | Each unique incoming `alert_id` is added atomically. Entries older than the rolling counter window are pruned on the next activity for that IP. The current count is the sorted-set cardinality after pruning. |
| `aegismesh:ip:<sha256-ip>:last_seen` | Latest observed alert timestamp in epoch milliseconds | 30 days | Updated atomically only when the incoming alert timestamp is later than the stored timestamp. |
| `aegismesh:alert:dedup:<sha256-ip-and-attack-type>` | Canonical persisted alert ID | 60 seconds | Same source IP and attack type resolve to the original alert during the sliding deduplication window. A duplicate refreshes the key TTL and increments the canonical alert's occurrence count and last-seen time without creating another alert row. |
| `aegismesh:incident:open:<sha256-ip>` | Open incident database ID | 5 minutes | Cache pointer used to find the current open incident for a source IP. The TTL is refreshed as alerts are attached; a miss falls back to the database. Closed, missing, or out-of-window incidents are not reused. |

Defaults can be changed with these backend environment variables:

| Variable | Default | Purpose |
|---|---:|---|
| `IP_COUNTER_WINDOW_MS` | `300000` | Rolling per-IP counter window (5 minutes) |
| `IP_HISTORY_TTL_SECONDS` | `2592000` | Retention for per-IP event history and last-seen |
| `ALERT_DEDUP_WINDOW_MS` | `60000` | Sliding alert deduplication window (1 minute) |
| `INCIDENT_GROUPING_WINDOW_MS` | `300000` | Incident grouping and open-incident lookup window (5 minutes) |

The counter update and last-seen update use one Redis Lua operation. The
incident's `alert_count` counts ingested detections, including deduplicated
occurrences; its alert table contains the canonical persisted alert rows. Redis
operations are required for alert ingestion; a Redis failure propagates from
the Kafka listener so the message can be retried rather than silently bypassing
deduplication or reputation history.
