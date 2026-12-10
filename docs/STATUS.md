# AegisMesh — Phase 0 Audit Status

Audit date: 2026-12-08. Environment: Windows 11, no Docker. Stack run via
`scripts/run_local.ps1` (H2 file DB in `local` profile, local Kafka 4.x,
local Redis, local Qdrant v1.20.3 binary, Vite dev server).

The audit commands and observations below are historical. Since 2026-12-09,
the launcher starts/health-checks local Qdrant and refuses `LLM_PROVIDER=mock`;
current live-provider runs require explicitly configured real credentials.

## How the stack was brought up (reproduction steps)

Prereqs: Java 21, Maven, Python 3.12, Node 22, `redis-server` and a Kafka
`server.properties` under `%LOCALAPPDATA%\AegisMesh` (the launcher locates
them automatically; Kafka/Redis were already provisioned on this machine).

1. Qdrant (at audit time it was started manually; the current launcher starts
   it when needed — see Bug B2):

   ```powershell
   # one-time: download https://github.com/qdrant/qdrant/releases/download/v1.20.3/qdrant-x86_64-pc-windows-msvc.zip
   # into %LOCALAPPDATA%\AegisMesh\tools\qdrant\ and run qdrant.exe (listens on 6333)
   cd ai-service; $env:PYTHONPATH='.'; python -m rag.ingest   # -> collection security_kb, 47 chunks
   ```

2. Start everything (LLM provider note below):

   ```powershell
   $env:LLM_PROVIDER='openrouter'
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_local.ps1 -SkipProducer
   ```

3. End-to-end flow (all verified live on 2026-12-08):

   ```powershell
   # a) streaming path (already running): producer -> network.events -> detector -> alerts.detected
   #    confirmed by persisted alerts with modelVersion 4b38d6b55a4e3eb1

   # b) simulated attack burst -> alerts.detected (use a GLOBAL src ip!)
   $env:PYTHONPATH='ai-service'; python scripts/demo_attack.py --bootstrap 127.0.0.1:9092 --source-ip 45.155.204.99 --destination-ip 10.0.0.5

   # c) backend consumes -> dedup/grouping -> incidents.created -> ai-service investigates
   #    poll until status=PENDING_APPROVAL:
   curl http://127.0.0.1:8080/api/incidents?size=5 -H "Authorization: Bearer <jwt>"

   # d) approve (admin JWT from POST /api/auth/login):
   curl -X POST http://127.0.0.1:8080/api/approvals/<id>/decision `
     -H "Authorization: Bearer <jwt>" -H "Content-Type: application/json" `
     -d '{"decision":"APPROVED","comment":"verified in audit"}'

   # e) verify simulated block + report:
   curl http://127.0.0.1:8080/api/blocked-ips -H "Authorization: Bearer <jwt>"
   curl http://127.0.0.1:8080/api/reports -H "Authorization: Bearer <jwt>"
   curl -o report.pdf http://127.0.0.1:8080/api/reports/1/pdf -H "Authorization: Bearer <jwt>"   # -> 200 application/pdf, %PDF-1.5
   ```

   WebSocket: STOMP `v12.stomp` to `ws://127.0.0.1:8080/ws`, subscribe
   `/topic/alerts` — verified live (2 MESSAGE frames received on alert ingest).

## Module status

| Module (per docs/) | Implemented | Runs | Tested | Production-ready | Evidence |
|---|---|---|---|---|---|
| Streaming producer (`streaming/producer.py`) | yes | yes | yes (19 tests per docs/streaming.md; suite green) | no | producer process live, publishing to `network.events` |
| Streaming detector (`streaming/detector_service.py` + `detector/`) | yes | yes | yes | no | `/health` on :8000 shows `artifact_verified:true`, model `4b38d6b55a4e3eb1`; live alerts persisted with that modelVersion |
| Event contract (`contracts/normalized-event.schema.json`) | yes | yes | partial | no | consumed by detector path; only CICIDS flow features |
| Backend alert pipeline (Kafka→MySQL, dedup, severity) | yes | yes | yes | no | 49/49 Maven tests pass; live alerts persisted (ids up to ~385) |
| Redis incident grouping/dedup | yes | yes | yes | no | `docs/redis-keys.md`; grouping observed live (INC-0161/0162 — see Bug B5) |
| STOMP WebSocket `/topic/alerts` | yes | yes | yes (AlertBroadcastListenerTest) | no | live SUBSCRIBE + MESSAGE frames verified |
| JWT auth + lockout + roles (ADMIN/ANALYST) | yes | yes | yes (AdminUserIntegrationTest etc.) | no | login returns JWT; 503 path when ADMIN_PASSWORD unset |
| Actions/approvals/audit (`/api/actions`, `/api/approvals`, `/api/audit-logs`) | yes | yes | yes | no | ACT-0033/0034 approved live; audit endpoints exist |
| Simulated response (`blocked_ips`, `SIMULATED` mode) | yes | yes | yes | no | `GET /api/blocked-ips` shows `mode:"SIMULATED"` record after approval |
| AI investigation graph (LangGraph, 11 nodes) | yes | yes | yes (138 pytest) | no | incidents reached PENDING_APPROVAL with analysis + MITRE (T1046/T1110) |
| Human-approval interrupt + `/resume` | yes | yes | partial | no | resume verified via direct call (incident 221 → ACTIONED); see Bug B4 |
| SQLite checkpoints | yes | yes | yes | no | `data/state/investigations.sqlite3` exists; `checkpoint_configured:true` |
| Qdrant RAG / MITRE retrieval | yes | yes | yes | no | `security_kb` collection, 47 chunks; T1046 mapped live; fails hard when Qdrant down (B3) |
| LLM providers (mock/OpenAI/OpenRouter) | yes | partial | yes | no | OpenRouter uses Nemotron as main and explicit Gemma fallback; random `openrouter/free` is prohibited |
| Deterministic incident report + PDF | yes | yes | yes (ReportApiIntegrationTest) | no | `/api/reports` JSON + `/api/reports/1/pdf` → valid PDF (2911 bytes) |
| Protected assets / whitelist / prompt-injection delimiters | yes | yes | yes | no | `protected_assets.yaml`, `safety.py`, `<untrusted_logs>` delimiters observed refusing TEST-NET/private targets |
| Detector evaluation scripts (`scripts/eval*`, `docs/evaluation.md`) | yes | n/a | partial | no | numbers exist; Phase 4 will re-verify reproducibility |
| Controlled response adapters (`SimulatedAdapter`, `DryRunCommandAdapter`, real skeleton) | yes | yes | yes | no | Phase 5 adapters and approval-gated dry-run/simulated tests pass; no real provider execution |
| React dashboard | yes | yes | lint+build only | no | `npm run lint` (warnings only), `npm run build` OK; no unit tests exist |
| Docker Compose (`--profile demo`) | defined | NO | n/a | no | Docker unavailable in this environment; compose file not exercised |
| Phase 6 observability (`/metrics`, `/actuator/prometheus`, Grafana JSON) | yes | yes | yes | no | AI/backend metrics and Grafana provisioning added; live Windows HTTP benchmark captured |
| Phase 6 startup secret enforcement | yes | yes | yes | no | Unit tests prove weak and short secrets are refused outside local/test |

## Test results (commands actually run)

- `PYTHONPATH=ai-service python -m pytest ai-service/tests -q` → **176 passed** (17.72s)
- backend Maven suite → **71 tests, 0 failures, 0 errors**, BUILD SUCCESS
- `cd frontend && npm run lint` → passes with warnings only; `npm run build` → `tsc -b && vite build` OK (324 kB bundle)
- Frontend has **no unit test script** — gap.

## LLM provider note (important for reproduction)

.env uses OpenRouter with `nvidia/nemotron-3-ultra-550b-a55b:free` as main and
`google/gemma-4-31b-it:free` as explicit fallback. `openrouter/free` is never
selected. If the main model is rate-limited or unavailable, only the configured
Gemma fallback is attempted. The 2026-12-08 audit used the mock provider for
some checks; the current launcher rejects that mode. With the real provider,
when both models fail, the incident remains OPEN with `analysisPending=true`
and the bounded provider error is now persisted for the UI; the historical
audit observed pending incidents without that diagnostic.

## Bugs found

| # | Severity | Bug | Evidence |
|---|---|---|---|
| B1 | blocking (demo) | `scripts/demo_attack.py` defaults used TEST-NET IPs (203.0.113.10/198.51.100.20). `is_protected_target` requires `is_global`, so the documented demo ALWAYS fails at `propose_response` → ValueError → DLQ. **Fixed**: defaults changed to global IPs (45.155.204.10 → 10.0.0.20). Verified: global IP produced PENDING_APPROVAL. | ai-service.stdout.log traceback `Refusing response against protected target 198.51.100.77` |
| B2 | high | Qdrant was not started by `run_local.ps1` and `map_mitre` has no degradation path: connection refused → whole investigation fails 4× → `incidents.created.dlq`. **Partially fixed 2026-12-09**: the launcher starts and health-checks the local Qdrant binary; the AI retrieval path still requires Qdrant to be available. | ai-service.stdout.log `ResponseHandlingException ... WinError 10061` at `map_mitre` |
| B3 | medium | `run_local.ps1` `Restart-ManagedAegisAiService` only inspects the FIRST `ai-service` entry in `processes.json`; the file accumulates stale duplicate entries across runs, so the live AI service was not restarted on two consecutive runs (backend/ai token+provider drift). | processes.json had 3 ai-service/backend entries; observed "AI service already responds" while old provider still ran |
| B4 | medium | `POST /api/approvals/{id}/decision` → backend→ai `/resume` returned **422 Unprocessable Entity** twice (14:40 UTC), decision recorded, retry advised. Could NOT be reproduced afterwards: identical-shape payloads (all `decided_at` encodings tested) return 200, and a manual `/resume` drove incident 221 to ACTIONED + report. Suspect an intermittent payload edge (possibly `decided_at` serialization); needs a captured body to confirm. | ai-service.stderr.log `POST /resume 422`; later `POST /resume 200` |
| B5 | medium | Incident grouping race: two incidents (INC-0161 + INC-0162) created ~0.3s apart for the same srcIp burst — the second alert commit ran before the first incident's Redis open-incident key was visible. Same pattern seen for INC-0092/0093, INC-0157. | backend.stdout.log "Created incident INC-0161" / "INC-0162" 269ms apart |
| B6 | low | `GET /api/incidents/INC-0093` (public ID) → 500 instead of 400/404; endpoint only accepts numeric PK. Frontend uses numeric IDs so impact is API-only. | curl → `{"status":500,..."path":"/api/incidents/INC-0093"}` |
| B7 | low | `processes.json` never pruned — grows stale PID entries every run (observed 30+ entries). Contributes to B3. | file contents |
| B8 | low | During backend startup, Redis health contributor took ~23s and Hikari logged "thread starvation or clock leap" — startup is slow but recovers. | backend.stdout.log WARN lines |
| B9 | info | Kafka consumer groups re-join and fetch-session timeouts observed during restarts; consumers recover. Transient, expected on single-broker local Kafka. | backend.stdout.log |
| B10 | info | Failed investigations leave `analysisPending=true` indefinitely (e.g. INC-0091/0092); manual retry exists (`retryAnalysis`) but nothing re-queues automatically. | incident JSON |

## Acceptance check

- End-to-end demo reproducible from written steps above: **yes** (with the
  Qdrant prerequisite and global source IPs; mock LLM until OpenRouter cap resets).
- All existing tests pass: **yes** (49 backend + 138 ai-service; frontend has no tests).
- Nothing committed yet except docs + the B1 default-IP fix.
