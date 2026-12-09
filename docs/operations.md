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
