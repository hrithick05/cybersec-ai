# AegisMesh Measured Results

This document contains only values captured by repository scripts or test runs.
It does not contain projections or benchmark targets.

## Detector serving benchmark

Captured in `results/serving_benchmark.json` on Windows 11 with 12 logical CPU
cores.

| Metric | Measured |
|---|---:|
| Single-event p50 | 62.022 ms |
| Single-event p95 | 67.645 ms |
| Single-event p99 | 77.054 ms |
| Single-event throughput | 16.348 events/sec |
| Batch p50 | 291.928 ms |
| Batch p95 | 353.613 ms |
| Batch p99 | 1725.266 ms |
| Batch throughput | 710.414 events/sec |

Reproduce:

```powershell
$env:PYTHONPATH='ai-service'
python scripts/benchmark_serving.py --events 10000 --batch 256
```

## HTTP evidence

Captured in `results/phase6_benchmark.json` on Windows 11 with 12 logical CPU
cores, 20 requests per endpoint.

| Endpoint | Successful | p50 | p95 | max |
|---|---:|---:|---:|---:|
| Backend health | 20/20 | 23.520 ms | 43.525 ms | 131.623 ms |
| AI health | 20/20 | 12.392 ms | 27.503 ms | 28.001 ms |
| AI metrics | 20/20 | 3.741 ms | 26.113 ms | 26.866 ms |

Reproduce:

```powershell
python scripts/phase6_benchmark.py --requests 20 --timeout 5
```

## Test evidence

| Suite | Measured |
|---|---:|
| AI service | 182 tests passed |
| Backend | 77 tests passed |
| Frontend | lint/build succeeded |

These values were measured after the Phase 6 provider fix and Phase 5 close-out.

## Phase 6 workload evidence

The measurements below are new, captured on 2026-12-09. Machine metadata was
collected by the benchmark scripts: Windows 11 build 26200, 12th Gen Intel
Core i5-12450H, 12 logical CPUs, 16,831,893,504 bytes RAM (15.68 GiB).
Python prerequisites are `ai-service/requirements.txt` and
`scripts/phase6-benchmark-requirements.txt` (the latter pins the tokenizer used
for estimates). Install with:

```powershell
python -m pip install -r ai-service/requirements.txt
python -m pip install -r scripts/phase6-benchmark-requirements.txt
```

### Mock investigation run

Command:

```powershell
python scripts/phase6_agent_benchmark.py --provider mock --incidents 50 --seed 20261209 --output results/phase6_agents_mock.json
```

The run completed 50/50 synthetic incidents (seed `20261209`; no external
dataset). Each incident used one synthetic authentication alert and ran the
real investigation graph with the deterministic `MockProvider` and a local
in-memory backend/checkpointer. The measured wall time covers
`InvestigationRunner.run`, through analysis persistence and the approval
interrupt; it does not include Kafka, network, or database-service latency.

| Metric | Result |
|---|---:|
| Mean investigation time | 15.814 ms |
| p50 / p95 / p99 | 15.522 / 18.776 / 23.317 ms |
| Completed / requested | 50 / 50 |

Capture time: `2026-12-09T06:18:28.511167+00:00`.

Per-agent call latency and locally encoded token units:

| Agent | Mean / p50 / p95 latency (ms) | Prompt tokens | Completion tokens | Calls |
|---|---:|---:|---:|---:|
| Investigation | 1.292 / 1.200 / 1.810 | 27,900 | 1,750 | 50 |
| Risk | 1.504 / 1.350 / 2.200 | 25,400 | 1,200 | 50 |
| Threat intel | 1.438 / 1.300 / 2.100 | 16,800 | 1,250 | 50 |
| Response | 2.792 / 2.700 / 4.110 | 40,150 | 3,450 | 50 |
| **All stages** | — | **110,250** | **7,650** | **200** |

Tokens are counts from the pinned local `cl100k_base` tokenizer over the full
system+user prompt and returned JSON. They are useful for consistent comparison
but are not provider-reported or billed token counts. The mock provider does
not make external LLM requests.

### Real LLM sample

Command:

```powershell
python scripts/phase6_agent_benchmark.py --provider openrouter --incidents 5 --seed 20261209 --dotenv .env --output results/phase6_agents_openrouter.json
```

The separate five-incident OpenRouter sample is recorded in
[`results/phase6_agents_openrouter.json`](../results/phase6_agents_openrouter.json).
It uses the same synthetic incident fixture and local `cl100k_base` token
counting; see that artifact for sample completion, errors, model configuration,
latency, and token totals. This is a standalone graph run, not the running
Kafka/API stack. It completed 5/5 incidents with the configured main model
`nvidia/nemotron-3-ultra-550b-a55b:free`; the provider wrapper does not expose
per-call fallback selection or vendor usage, so those are not claimed. The
explicit configured fallback is `google/gemma-4-31b-it:free`.

| Metric | Result |
|---|---:|
| Mean investigation time | 74,348.550 ms |
| p50 / p95 / p99 | 69,359.663 / 104,206.705 / 108,060.629 ms |
| Completed / requested | 5 / 5 |

| Agent | Mean / p50 / p95 latency (ms) | Prompt tokens | Completion tokens | Calls |
|---|---:|---:|---:|---:|
| Investigation | 20,539.660 / 16,324.600 / 35,177.160 | 2,790 | 1,133 | 5 |
| Risk | 10,570.120 / 11,509.800 / 11,621.680 | 3,962 | 452 | 5 |
| Threat intel | 20,530.920 / 11,214.000 / 55,329.440 | 3,302 | 534 | 6 |
| Response | 22,691.660 / 21,505.300 / 30,692.820 | 6,214 | 1,432 | 5 |
| **All stages** | — | **16,268** | **3,551** | **21** |

Capture time: `2026-12-09T06:24:51.863482+00:00`; same Windows 11 / CPU /
RAM configuration stated above; seed `20261209`; sample size five; dataset is
synthetic and no external incident data was sent. The token figures use the
same local tokenizer estimate as the mock sample, not billed counts.
Percentiles for this five-incident sample are descriptive only and should not
be treated as stable tail estimates. The trace records six threat-intel calls
for five incidents; the benchmark does not identify why that agent had an
additional call.

### Kafka consumer throughput and ordering

The runnable measurement uses a unique temporary input topic and output topic,
the production `streaming.detector_service.DetectionConsumer`, the actual
Kafka consumer loop, detector, offset commits, and alert producer:

```powershell
python scripts/phase6_consumer_benchmark.py --events 500 --seed 20261209 --output results/phase6_consumer.json
```

No throughput figure was obtained: Kafka was unavailable before the consumer
could receive a record. The first attempt exposed and fixed a benchmark-harness
thread-affinity error; the corrected run then returned `NoBrokersAvailable`.
The command requested 500 records from the first valid rows of
`Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (seed `20261209`), but
the broker failure happened before data was loaded or published; actual sample
size was zero.
The local broker process disappeared during measurement. A restart attempt
exited before becoming ready: Kafka logged an `AccessDeniedException` while
renaming the benchmark topic directory
`phase6-alerts-bce533c97b56-0` to a `.stray` directory, then marked the log
directory offline. The script requested deletion of its two temporary topics,
but cleanup state cannot be verified after broker failure; no Kafka data files
were manually deleted or edited. Thus the measured sample is zero and
consumer throughput is **not available**.

Code inspection of `DetectionConsumer.run` shows serial processing: it calls
`handle_value` and commits each record before moving to the next. Kafka may
fetch multiple records in a poll, but the consumer does not process them
concurrently. The producer keys records by source IP, preserving each source's
partition order. Proposed (not implemented) micro-batching: poll a bounded
batch; preserve the order of records for each source while computing its
past-only window state; batch only the independent model-inference work; await
alert publication; and commit only each partition's highest contiguous
successfully handled offset. A failure must prevent committing later offsets
for that partition.

### Flow-to-incident latency

The live probe is reproducible with:

```powershell
python scripts/phase6_pipeline_latency.py --events 20 --dotenv .env --output results/phase6_pipeline_latency.json
```

This attempt ran on `2026-12-09` on the same Windows/CPU/RAM configuration above.
The requested dataset was
`Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`, seed `20261209`,
requested sample size 20. The script checks backend health before reading the
CSV or publishing any flow. The observed backend
`/actuator/health` request timed out after five seconds, so the probe correctly
stopped before loading the dataset or writing to `network.events`: published
sample size **0**,
alert-to-incident sample size **0**, and flow-to-incident sample size **0**.
Both p50 and p95 are **not available**; no latency values are inferred from
the earlier HTTP-health benchmark. Observed command output ended with
`TimeoutError: timed out`; no success-shaped JSON result was written.
For a healthy local stack, provide `AEGISMESH_BENCH_USER` and
`AEGISMESH_BENCH_PASSWORD` in the process environment; the script never prints
the credential values.

The current preflight failures are also persisted in
[`results/phase6_stack_health_probe.json`](../results/phase6_stack_health_probe.json).
Command (rerun after adding elapsed-time reporting for failed requests):

```powershell
python scripts/phase6_benchmark.py --requests 1 --timeout 2 --output results/phase6_stack_health_probe.json
```

Capture time `2026-12-09T06:23:35.444800+00:00`; same CPU/RAM/platform stated
above; one request per endpoint; no dataset or seed applies. Results:

| Endpoint | Result | p50 / p95 (ms) | Successful responses |
|---|---|---:|---:|
| Backend `/actuator/health` | TimeoutError | 2104.488 / 2104.488 | 0/1 |
| AI `/health` | URLError | 2005.220 / 2005.220 | 0/1 |
| AI `/metrics` | URLError | 2014.491 / 2014.491 | 0/1 |

These are endpoint probes, not recovery or workload latency. Since each
endpoint has one observation, p50 and p95 both equal that observation.

### Recovery attempts

These are observed outcomes, not simulated success claims. All observations
were on `2026-12-09` on the same machine and CPU/RAM configuration above.
There was one Kafka restart/readiness attempt, one availability probe each for
Qdrant and the AI service, and one five-incident provider sample; no dataset or
seed applies to service-state probes. These measurements cover readiness,
process/port state, and startup logs only; no intentional service stop was
performed.

| Component | State/attempt | Actual result |
|---|---|---|
| Kafka | The broker was initially listening; its process and port 9092 were later absent during the benchmark attempt (not an intentional stop test). We attempted to restore it using the existing local configuration and a 60-second readiness wait. | It exited before becoming ready. At `2026-12-09T06:05:38Z`, Kafka logged `AccessDeniedException` renaming the benchmark topic directory; at `06:06:06Z`, it marked the log directory offline. No alert consumer was running, so loss, DLQ routing, and offset recovery could not be measured. |
| Qdrant | Port 6333 did not respond and no listener was present. | No running service was available to stop or recover; analysis/data-loss behavior is unmeasured. |
| LLM provider | OpenRouter handled the separate five-incident synthetic sample at `2026-12-09T06:12:09Z`; the sample had no failed incidents. | A controlled provider outage/recovery was not run. An external provider cannot be stopped locally; its outage path remains unverified by this run. |
| AI service | Port 8000 refused connections and no AI-service process was present. | There was no running service to stop/restart. `analysisPending`, DLQ, and recovery-time behavior were not observed in a live outage. |

The backend itself was unresponsive at the start of the live probe. These
preconditions prevent valid end-to-end recovery claims; the failures are left
visible rather than replaced with test-only estimates.

### Batch p99 interpretation and historical metadata

The serving artifact reports p99 **1,725.266 ms** and maximum **2,581.632 ms**
for 40 batch calls of 256 events (10,000 synthetic events total). This is a
batch-call percentile, not per-event latency. With only 40 observations, the
empirical p99 is dominated by one or two high-duration batches; the artifact
contains no per-batch trace or system-load data that can identify the cause.
The measured shape is consistent with a small number of outliers, but a
specific cause (scheduler contention, garbage collection, or model behavior)
cannot be proven from the saved evidence.

The earlier results artifacts did not record every requested metadata field:

| Artifact | Recorded | Not recorded in that capture |
|---|---|---|
| [`results/serving_benchmark.json`](../results/serving_benchmark.json) | Windows build, 12 CPUs, 10,000 synthetic events, batch size 256. The script's synthetic-data seed is `20261204`; command: `python scripts/benchmark_serving.py --events 10000 --batch 256`. | Capture date, CPU model, and RAM. Dataset is generated synthetic flow features, not a CICIDS file. |
| [`results/phase6_benchmark.json`](../results/phase6_benchmark.json) | UTC capture time `2026-12-09T05:25:25.146677+00:00`, Windows build, 12 CPUs, 20 requests per endpoint. Command: `python scripts/phase6_benchmark.py --requests 20 --timeout 5`. | CPU model and RAM. Dataset and seed do not apply to HTTP health/metrics requests. |

The two benchmark scripts now add the missing capture-time and machine fields
to future outputs. Existing historical artifacts have not been backfilled
with guessed values.

## Phase 6 hardening and CI evidence

The agent timing precision regression is covered by
`test_agent_runtime_uses_high_resolution_duration_measurement` in
[`test_agent_orchestration.py`](../ai-service/tests/test_agent_orchestration.py).
Validation command:

```powershell
$env:PYTHONPATH='ai-service'
python -m pytest ai-service/tests/test_agent_orchestration.py ai-service/tests/test_llm_providers.py -q
```

Result: **15 passed**. The test deliberately waits 10 ms and asserts the
recorded trace duration is at least 5 ms.

| Evidence | Exact test/file | Result |
|---|---|---|
| Weak startup secrets rejected | `StartupSecretsValidatorTest.rejectsWeakSecretsOutsideLocalProfiles` in [`StartupSecretsValidatorTest.java`](../backend/src/test/java/com/aegismesh/backend/security/StartupSecretsValidatorTest.java) | Existing test asserts startup fails and names `JWT_SECRET`. |
| Independent strong secrets accepted | `StartupSecretsValidatorTest.acceptsStrongIndependentSecrets` in the same file | Existing test asserts no exception. |
| Short service token rejected | `StartupSecretsValidatorTest.rejectsShortServiceToken` in the same file | Existing test asserts startup fails and names `INVESTIGATION_SERVICE_TOKEN`. |
| Audit survives expired-block purge | `ActionApprovalIntegrationTest.expiredBlockPurgePreservesAuditHistory` in [`ActionApprovalIntegrationTest.java`](../backend/src/test/java/com/aegismesh/backend/action/ActionApprovalIntegrationTest.java) | Targeted integration run: 5 tests, 0 failures, 0 errors. It approves an action, records a simulated block, expires and purges the block, then verifies the audit row is still returned by `/api/audit-logs`. |
| CI workflow | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | Defines AI, backend, frontend, and container-build jobs on push/pull request. GitHub Actions itself was not run as part of this local measurement. |

The new purge integration test exposed that Spring Data rejects a modifying
query returning `long`; `BlockedIpRepository.deleteByExpiresAtBefore` now
returns the supported `int` count. The scheduled purge had been throwing at
runtime before this correction.

The relevant local test command was run from `backend`:

```powershell
mvn -q '-Dtest=ActionApprovalIntegrationTest,StartupSecretsValidatorTest' test
```
