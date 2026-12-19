# AegisMesh

AegisMesh is an offline-first cybersecurity defence platform for synthetic telemetry, multi-layer detection, incident investigation, and simulated response approval.

## Quick start

```powershell
python -m pip install -r ai-service/requirements.txt
python scripts/verify.py
PYTHONPATH=ai-service python -m simulation.demo
```

For containers:

```powershell
Copy-Item .env.example .env
# Replace all replace-with values; generate JWT_SECRET and
# INVESTIGATION_SERVICE_TOKEN independently with:
# python -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose --profile demo up --build -d
```

The `demo` profile name selects the application services (frontend, backend,
AI service, and their dependencies); it does not load demo data. Open
`http://localhost:5173` for the web UI, `http://localhost:8080` for the backend
API, or `http://localhost:8000` for the AI service. Add `--profile full` to
also run Prometheus and Grafana.

For a repeatable full-stack restart, run:

```powershell
.\scripts\restart_stack.ps1
```

The script stops AegisMesh-managed local processes and all Compose services,
preserves Docker volumes, rebuilds the `full` profile, and waits for every
service and the live LLM/investigation consumer to become ready. It does not
start the `replay` profile, so it cannot replay events unexpectedly.

For a deterministic, stratified 10,000-event CICIDS2017 Docker replay across
Tuesday–Friday attack captures, prepare the ground-truth manifest first:

```powershell
$runId = "cicids2017-demo-$(Get-Date -Format yyyyMMdd-HHmmss)"
python scripts/replay_cicids2017_demo.py prepare --run-id $runId
docker compose --profile replay run --no-deps -T --name "aegismesh-$runId-producer" demo-producer
```

The preparation step writes `results/external_run/<runId>/manifest.json`
before the producer starts. It stratifies benign, DoS, PortScan, brute-force,
and web-attack rows; retains real source/destination IPs and original
timestamps; and sorts the selected events chronologically. The producer
receives only prepared `NetworkEvent` JSONL, never the manifest or its
ground-truth labels. The event metadata, manifest, and External Validation
view carry the exact warning `demo: not evidence of performance`. After the
producer exits, join the run's manifest with
`/app/data/state/detector_eval.jsonl` and run the finalizer to write
`comparison.json`; it records per-label detected/missed counts, recall, and
false-alarm metrics at both operating thresholds. Skipped events are reported
separately and excluded from scored confusion-matrix denominators. The page
lets analysts switch thresholds and inspect the confusion matrix, false alarms,
and first 20 alerts.
These are training data diagnostics, not performance evidence. The backend
mounts `results/` read-only at `/results`. Copy the detector log after the
producer finishes, then run the finalizer with the producer summary,
detector-counter deltas, and DLQ count from that replay:

```powershell
$evalLog = "results/external_run/$runId/detector_eval.jsonl"
docker cp cybersec-ai-detector-1:/app/data/state/detector_eval.jsonl $evalLog
python scripts/replay_cicids2017_demo.py finalize --run-id $runId `
  --eval-log $evalLog --producer-sent <sent> --producer-failed <failed> `
  --detector-received <received_delta> --dlq-count <dlq_delta>
```

Replace the bracketed values with the observed counters; do not assume all
events were sent or scored.

## Local live-data demo (Windows, no Docker)

Run the services with `.\scripts\run_local.ps1` and stop the processes it
started with `.\scripts\stop_local.ps1`. The local launcher reads `.env` if
present; existing PowerShell environment variables take precedence. The local
Spring profile stores data in a file-based H2 database under
`%LOCALAPPDATA%\AegisMesh\db` and applies
Flyway migrations; the bootstrap admin and analyst users are inserted only
when absent. Set `ADMIN_PASSWORD` and `ANALYST_PASSWORD` in the environment
before starting; the launcher refuses to start if either is missing and has
no built-in password defaults.

The local launcher enables the Kafka investigation consumer and starts local
Qdrant from `%LOCALAPPDATA%\AegisMesh\tools\qdrant` when it is not already
healthy (override with `AEGISMESH_QDRANT_HOME` or configure a remote
`RAG_QDRANT_URL`). It requires an explicitly configured real LLM provider and
refuses to start with the mock provider. To use OpenRouter, set
`LLM_PROVIDER=openrouter` and `OPENROUTER_API_KEY`; the default main model is
`nvidia/nemotron-3-ultra-550b-a55b:free`. The explicit fallback is
`google/gemma-4-31b-it:free` (override with `OPENROUTER_MODEL` and
`OPENROUTER_FALLBACK_MODEL`); `OPENROUTER_FALLBACK_MODELS` adds up to four more
explicit model choices. A free-model daily-quota response stops OpenRouter
model retries because the quota is shared across its free models. To continue
through independent providers, set `LLM_FALLBACK_PROVIDERS` to an ordered list
of aliases and configure each alias's `LLM_FALLBACK_<ALIAS>_API_KEY` and
`LLM_FALLBACK_<ALIAS>_MODEL`; built-in OpenAI-compatible endpoints are
available for `gemini`, `groq`, and `cerebras`, and custom aliases also require
`LLM_FALLBACK_<ALIAS>_BASE_URL`. The app only uses these providers when
explicitly configured. Each configured endpoint receives incident and log
content; use only providers approved for that data. Free-tier limits and model
availability are set by each provider and can change. `openrouter/free` is not
used. Keep provider keys in local environment variables or `.env`, never in
source control. The Models page shows the active detector
artifact and whether its evaluation metrics match that artifact. The AI
service container mounts `models/` and `config/` read-only so detector
metadata and ATT&CK rule coverage are available without training inside the
container.

For a detector-free fallback scenario, run `python scripts/demo_attack.py`
while Kafka is available.

Train on supplied CICIDS CSV files:

```powershell
python -m pip install -r ai-service/requirements.txt
$env:PYTHONPATH = "ai-service"
python -m detector.train --smoke
python -m detector.train
```

The smoke run validates the pipeline on a deterministic 2% sample. The full nested leave-one-day-out evaluation caches cleaned data, resumes completed outer days by default, and writes per-day checkpoints under `results/` and final metrics to `models/metrics.json`. Use `--days Wednesday Friday` to select days or `--force` to rerun them. Cross-day results are reported per day; incomplete runs are not averaged.
Headline result (TrafficLabelling, 50k/100k caps, past-only 60-second per-source window features shared between training and `detector_service.py`): controlled ablation gives 62.61% mean cross-day recall at 0.22% FPR with window features vs 26.90% / 4.39% without; a ratios-only variant bounds the absolute-count shortcut at 55.85% recall. Flow rules are calibrated to ≤1% training-fold FPR and hybrid-OR is excluded from the headline (7.68% mean FPR); unseen families route to `UNKNOWN_ANOMALY` via a leave-one-family-out calibrated confidence threshold. Details in [docs/evaluation.md](docs/evaluation.md).
Evaluation reports keep three questions separate ([full results](docs/evaluation.md)): A1 is seen-family cross-day detection (Wednesday-to-Friday and Friday-to-Wednesday), A2 measures cross-day detection and `UNKNOWN_ANOMALY` routing for families absent from training, and B is burst-grouped within-day detection with a five-minute time gap, explicitly labeled “in-distribution detection, not cross-day generalisation.” B is not evidence of cross-day generalization, and A1/A2 results are not pooled with it.
The running API supports `POST /predict` with a JSON event whose `features` object contains CICIDS column names and numeric values; incomplete feature vectors are rejected.

## Safety

All response actions are simulated. The platform has no real firewall, host isolation, or shell execution adapter.

## Demo API

With the AI service running:

- `GET /health`
- `POST /investigate?threat_class=brute_force&seed=42`
- `GET /metrics`

## Security considerations

- **Secrets and service identity:** Docker Compose requires unique random values for `JWT_SECRET` and `INVESTIGATION_SERVICE_TOKEN`, plus non-default database and administrator passwords. Keep `.env` out of source control. The backend and AI service both reject service tokens shorter than 32 characters and compare them without timing-sensitive string equality.
- **Authentication:** Access tokens expire after 15 minutes by default; no refresh-token endpoint is provided. The backend checks that each token still matches an enabled account and its current role, so disabling or changing a role revokes the existing token. Login uses a per-IP rolling rate limit and persisted account lockout after repeated failures. The per-IP limiter is process-local, so deployments with multiple backend replicas should add a shared limiter before scaling out.
- **Input and browser protections:** Backend mutation DTOs are validated, user-management endpoints require the ADMIN role, and Spring Security sets CSP, HSTS, and frame/content protections. `/actuator/health` is public for probes; other API routes require a role or the service token.
- **Prompt injection:** Logs and alert fields are passed to the model as delimited untrusted data. Model responses are schema-validated, and MITRE IDs must match retrieved knowledge-base candidates. These controls reduce prompt-injection risk but do not make model output trusted.
- **Response safety:** Proposed response types are restricted to the configured whitelist; private/internal and configured protected assets are refused. Actions remain simulated only. A human analyst or administrator must approve/reject each proposal, and decisions are audited before the investigation resumes.
- **Availability:** Provider failures are retried with bounded timeouts. Exhausted investigation requests leave the incident OPEN with `analysisPending=true`; authorized analysts can retry from the incident detail page. Kafka listeners retry a bounded number of times, then publish poison or exhausted messages to the corresponding `.dlq` topic; monitor those topics and alert on growth.
