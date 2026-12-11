# Operations Runbook — Detector Serving

## Artifact layout

```
models/
  detector.joblib + detector.manifest.json   # active verified bundle
  flow_rules.joblib + flow_rules.manifest.json  # calibrated rules fallback
  drift_reference.json                        # PSI reference (features+score)
  versions/<version>/                         # registered immutable copies
  registry/index.json                         # active/previous/history
```

`Detector` refuses to load any artifact whose SHA-256 does not match its
manifest. Never copy an artifact without its `.manifest.json`.

## Retraining procedure

1. Back up `models/`, `results/`, `docs/` (`backups/`).
2. Run the smoke gate first: `PYTHONPATH=ai-service python -m detector.train --smoke`.
   All five days must complete before a full run.
3. Full run: `PYTHONPATH=ai-service python -m detector.train` (resumable per
   day; `--force` reruns, `--days` subsets).
4. Regenerate docs: `python scripts/render_eval.py`.
5. Register the new version:
   `python scripts/model_registry.py register results/<run>/deployment_model --metrics models/metrics.json`
   (or copy `models/detector.joblib*` + `flow_rules.joblib*` into a version dir first).
6. Rollback if needed: `python scripts/model_registry.py rollback --reason "<why>"`.

## Shadow mode

Set `SHADOW_MODE=true` on the API service. The detector scores and logs
alerts (`incident_raised=false`) without raising incidents. Compare a
candidate with `scripts/shadow_compare.py --candidate <path>` before
promoting.

## Drift and auto-rollback

`DetectorService` accepts a `drift_observer`; wire `detector.drift.DriftMonitor`
loaded from `models/drift_reference.json`. On `level == "critical"` or a
failed health check, call `detector.registry.maybe_auto_rollback(...)`.
Rebuild the reference after retraining:
`python scripts/build_drift_reference.py`.

## Dead-letter queue

Poison events are appended as JSONL (`DLQ_PATH` env var on the API). Replay
or inspect with any JSONL tool; the consumer is never blocked by DLQ writes.

## Health and metrics

- `GET /health` — status, degraded flag, model version, window-store size.
- `GET /metrics` — Prometheus: alerts/minute, unknown rate, score quantiles,
  latency, DLQ count, degraded gauge, model version info.

## Phase 6 observability

- Backend Prometheus: `/actuator/prometheus`
- AI Prometheus: `/metrics`
- Correlation and tenant fields are included in structured JSON logs.
- Grafana provisioning is in `monitoring/grafana/`; the full compose profile
  starts Prometheus and Grafana.
- `scripts/phase6_benchmark.py` measures live endpoint availability and p50/p95
  latency. It writes only observed values and does not infer recovery success.

## Secret startup validation

Non-local/default startup validates:

- `JWT_SECRET` >=32 characters, no weak/default marker
- `INVESTIGATION_SERVICE_TOKEN` >=32 characters
- `ADMIN_PASSWORD` >=16 characters
- `ANALYST_PASSWORD` >=16 characters

The local profile and test configuration disable startup secret validation.

## Windows local stack and Kafka storage

The Windows launcher stores Kafka records under
`%LOCALAPPDATA%\AegisMesh\kafka-data` by default, outside the repository and
OneDrive synchronization. On the first launch after this setting is applied,
the launcher preserves an existing configured Kafka log directory as
`kafka-data-old-<timestamp>` beside its former location, switches
`server.properties` to the new path, and formats an empty local Kafka store.
The archived directory is not deleted or reused automatically.

Override the location with `AEGISMESH_KAFKA_DATA_DIR` when necessary. Use a
local NTFS path that is not synchronized or redirected; avoid repositories,
OneDrive, network shares, and removable drives. If the launcher warns that the
repository path contains `OneDrive`, that warning concerns repository placement;
the broker data still defaults to local AppData.

Windows Defender exclusions are **recommended** for the Kafka data
directory. Phase 6 observed the broker crash with
`AccessDeniedException` while renaming a partition directory during topic
deletion — even with `kafka-data` under `%LOCALAPPDATA%` (outside OneDrive) —
consistent with real-time protection or the search indexer briefly locking
the directory. To add a narrowly scoped exclusion (administrator prompt):

```powershell
Add-MpPreference -ExclusionPath "$env:LOCALAPPDATA\AegisMesh\kafka-data"
```

Do not exclude the whole repository, OneDrive, or user profile. OneDrive
exclusions are not needed for the default Kafka data path; keep Kafka data
outside OneDrive rather than excluding the repository from synchronization.
If `AEGISMESH_KAFKA_DATA_DIR` points elsewhere, exclude that path instead.

An explicitly labelled deterministic demo can be started with
`.\scripts\run_local.ps1 -MockProvider`. The UI displays
**MOCK PROVIDER – demo mode**; these results are not live LLM analysis. Omit
`-MockProvider` to use the real provider selected in `.env`.

## Bulk investigation retry budget (dev override)

`POST /api/incidents/{id}/analysis/retry` and
`POST /api/incidents/analysis/retry-pending` are rate-limited to 5 incidents
per UTC day plus a 15-minute batch cooldown, tracked in Redis
(`aegismesh:bulk-retry:*`). Do not delete those keys by hand.

For local development only, set `AEGISMESH_DEV_BULK_RETRY_UNLIMITED=true`
before starting the backend under the `local` or `dev` Spring profile (the
launcher already sets `SPRING_PROFILES_ACTIVE=local`). The flag bypasses both
the daily cap and the cooldown so large backlogs can be drained in one run.
The flag is ignored under every other profile, so production keeps the
budget unconditionally.
