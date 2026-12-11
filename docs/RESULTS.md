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

The historical Kafka baseline is captured in
[`results/phase6_consumer.json`](../results/phase6_consumer.json). It measured
500 records from the first valid rows of
`Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`, in source-file order,
through the production Kafka consumer, at **7.4176 records/sec** (67.407 s
consumer processing; 7.4143 records/sec end-to-end including publish; 15
alerts). It predates the batching change.

```powershell
python scripts/phase6_consumer_benchmark.py --events 500 --seed 20261209 --output results/phase6_consumer.json
```

After the change, `DetectionConsumer.run` processes records in poll batches.
Window preparation and side effects remain ordered; only model inference is
batched. Source-IP keys preserve per-source Kafka partition order. Alert sends
are acknowledged before their offsets are committed, and the commit advances
only through the highest contiguous successfully handled offset per partition.
An inference or publish failure blocks advancement past that failed record.
Tests in `test_streaming.py` verify ordered inference/results, no commit past a
failed record, independent contiguous commits per partition, and no commit
when publishing fails; the targeted detector and streaming suite passed
**50 tests**.

An apples-to-apples post-change Kafka throughput number is **not available**:
the post-change 500-record attempt failed at Kafka API-version discovery with
`NoBrokersAvailable` before topic creation or data loading (post-change Kafka
sample size **0**). The local broker was absent on port 9092. The full-file
in-process `DetectionConsumer` replay below reports its own rate, but it does
not include Kafka poll/commit/network overhead and must not be compared as a
measured Kafka before/after. The prior broker restart attempt failed after
Kafka logged an `AccessDeniedException` while renaming a benchmark topic
directory and marking its log directory offline.

Benchmark runs now use unique input/output topic names and intentionally leave
them in place. No benchmark script deletes topics; the baseline JSON above is
historical and still records that its older harness deleted its temporary
topics.

### Deployed detector and Phase 4 reconciliation

The active registry resolves to LightGBM version `4b38d6b55a4e3eb1`,
[`models/detector.joblib`](../models/detector.joblib), SHA-256
`afc7d573477e186169606a5c4435318ae53913e6e942063f53038d8d0a28ee76`.
Its deployed `high_precision` operating point is threshold
`0.5070710521897297` (target FPR 1%). The live consumer has no threshold
override (`detection_threshold=None`), so the effective decision threshold is
the artifact's `0.5070710521897297`, not “no threshold.”

| Evidence | Model / threshold | Support (benign / attack) | Recall | FPR |
|---|---|---:|---:|---:|
| Deployed artifact inner day-grouped OOF | LightGBM / 0.5070710522 | 500,000 / 318,015 | 92.1186% | 0.5900% |
| Phase 4 Friday outer nested fold | Random Forest / 0.0227432952 | 413,928 / 288,785 | 99.3428% | 7.5735% |

The same deployed artifact has an offline `high_recall` option at threshold
`0.3260734344`: inner-OOF recall **93.8415%** and FPR **4.3448%** on the
same 500,000 benign / 318,015 attack support. This is a measured alternative,
not applied to the serving path or full-file replay.

These are different models and thresholds: Phase 4 Friday is an outer
held-out-day result from a nested fold; the deployed model was trained on all
five capture days (including Friday) and selects its threshold from inner OOF
scores. The full-file replay is therefore a serving-path diagnostic, not an
independent generalization estimate. The two results are not interchangeable
estimates for this PortScan file.

The earlier partial probe processed 3,000 events (7 attacks, 2,993 benign):
42 alerts (7 true positives, 35 false positives), 100% recall and 1.1694% FPR.
The separate 50-row PortScan smoke replay was **zero alerts**: all 50 rows were benign,
so recall was undefined and FPR was 0/50. Neither sample is the full-file
capture-order result below.

The full capture-order replay used the real `DetectionConsumer.handle_values`
path, the deployed artifact and threshold, batch size 64, and 5,000 initial
events to warm stateful windows. It read all **286,467 source rows** in order
in 5,467.4 seconds (**52.4 events/sec**). Consumer statistics recorded 286,467
processed, 159,551 alerts, 126,880 benign, 36 skipped, 0 malformed, and 0
errors. At the deployed cutoff, full-file metrics were **recall 100.000%**
(158,930/158,930 PortScan), **FPR 0.4869%** (621/127,537 benign), and
precision 99.6108%. After excluding the first 5,000 warmup rows, support was
158,923 PortScan and 122,544 benign; recall remained **100.000%**, FPR was
**0.4611%** (565/122,544), and precision was 99.6457%. This explicitly reports
the zero-alert smoke result separately from the full-file result; the latter
generated **159,551 alerts**, not zero.

| Full Friday PortScan result | Support (benign / PortScan) | Recall | FPR | Alerts |
|---|---:|---:|---:|---:|
| Deployed threshold, all capture rows | 127,537 / 158,930 | 100.000% | 0.4869% | 159,551 |
| Deployed threshold, after 5,000-row warmup | 122,544 / 158,923 | 100.000% | 0.4611% | 159,488 |
| Phase 4 Friday outer nested fold (different Random Forest) | 413,928 / 288,785 | 99.3428% | 7.5735% | Not comparable from summary |

Relative to the deployed artifact's inner-OOF result (92.1186% recall,
0.5900% FPR; 500,000 benign / 318,015 attack), the full Friday replay is
**7.8814 percentage points higher in recall** and **0.1031 points lower in
FPR**. Relative to the Phase 4 Friday fold it is **0.6572 points higher in
recall** and **7.0866 points lower in FPR**. These are not controlled
like-for-like comparisons: Phase 4 used Random Forest at 0.0227432952, while
deployment is LightGBM at 0.5070710522; Phase 4 trained/evaluated with an
outer held-out day and different support, while the deployed artifact was fit
using all five days including Friday. The 5,000-row window warmup changed FPR
by only 0.0258 percentage points and did not change recall on this replay;
cold-window effects therefore do not explain the large Phase 4 FPR gap.
Thirty-six events were skipped by the consumer, while the replay's confusion
matrix covers the full CSV labels; those counts should not be read as a
zero-skip serving run.

Measured threshold alternatives on the capture are diagnostic only. At the
same deployed cutoff, full-file recall/FPR are 100.000% / 0.4869%. The script
also calibrated candidate cutoffs on the even-row benign half (63,750 benign
calibration rows), then evaluated on odd-row benign holdout (63,767 rows) and
all 158,930 PortScan attacks. For a 0.1% calibration FPR target, threshold
0.9998937579 yielded holdout recall 99.8817% and FPR 0.0204% (188 missed
attacks, 13 false positives); the corresponding whole-capture diagnostic was
99.8817% recall and 0.0188% FPR (188 misses, 24 false positives). For a 1%
target, threshold 0.0070119541 yielded holdout recall 100% and FPR 0.9942%
(634 false positives); the whole-capture diagnostic was 100% / 0.9966%
(1,271 false positives). For a 5% target, threshold 0.0032445829 yielded
holdout recall 100% and FPR 4.7956% (3,058 false positives); whole-capture
results were 100% / 4.7916% (6,111 false positives). These splits come from
one labeled capture, not a tenant's independently collected benign baseline;
they are not production tenant thresholds. A real per-tenant option would
calibrate on that tenant's representative benign traffic and validate on a
separate holdout, with attack recall measured on an independent labeled
attack set. No artifact or threshold was changed in this round.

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

### Recovery tests and observed recovery

The repository contains component tests and readiness probes, but not a
controlled multi-service outage test. “Not measured” is intentional; a probe
failure is not presented as a recovery result.

| Component / test | Outage duration | Events lost | Events duplicated | DLQ entries | Time to recover | In-flight investigation |
|---|---|---|---|---|---|---|
| Detector Kafka consumer — `test_consumer_does_not_commit_past_failed_record`, `test_consumer_does_not_commit_when_alert_publish_fails`, and `test_consumer_run_reconnects_after_broker_failure` | Not simulated in the unit tests. The earlier broker readiness attempt waited 60 s and failed. | End-to-end count not measured; tests assert the failed offset is not committed past. | Not measured; at-least-once redelivery can duplicate an acknowledged alert if its offset commit fails. | Not measured; processing/publish failures are retried, not counted as DLQ entries. | Not measured. | N/A |
| Backend `AlertKafkaConsumer` — schema/tenant rejection tests | Not simulated. | Not measured; malformed/tenantless messages are rejected before persistence. | Not measured. | Not measured against a broker; the test only verifies poison-message exception routing. | Not measured. | N/A |
| Investigation runner — `test_persistent_interrupt_resumes_once_and_stale_decision_is_rejected` | SQLite connection is closed and reopened by the test; outage duration not measured. | 0 checkpoint state lost in the test. | 0 repeated simulated actions: the second resume returns the first execution result. | N/A. | Not measured. | **Yes** — it resumed from its persisted SQLite approval checkpoint after reopening the connection. |
| AI service | No controlled outage; port 8000 was unavailable in the 2026-12-09 probe. | Not measured. | Not measured. | Not measured. | Not measured. | Not measured in an outage. |
| Qdrant | No controlled outage; port 6333 was unavailable in the 2026-12-09 probe. | Not measured. | Not measured. | N/A. | Not measured. | Not measured. |
| LLM provider | No controlled outage; the separate OpenRouter sample completed 5/5 synthetic incidents. | Not measured. | Not measured. | N/A. | Not measured. | Not measured. |

On `2026-12-09`, Kafka was initially listening but later absent during the
benchmark. Restart/readiness failed within the 60-second wait: Kafka logged
`AccessDeniedException` while renaming a benchmark topic directory at
`06:05:38Z` and marked its log directory offline at `06:06:06Z`. No alert
consumer was running, so that attempt measured no event loss, duplicates,
DLQ routing, or offset recovery. The backend was also unresponsive during the
live flow-to-incident probe. These outcomes remain distinct from the
checkpoint-resume unit test above.

### Detector/backend alert contract

The shared contract is
[`contracts/detection-alert.schema.json`](../contracts/detection-alert.schema.json).
It requires `tenant_id`; the Python detector alert model enforces the same
requirement, and the backend `DetectionAlertMessage` rejects blank tenant IDs
before persistence. Python and Java tests both read/assert the shared contract
and cover missing/null/blank tenant cases. CI runs the Python verification
suite and `mvn test` from `backend`, so both sides are wired into CI. The
targeted local Python suite passed **50 tests**; the backend test could not be
run locally because Maven and a Maven wrapper are unavailable.

### Repository hygiene

Measured before any push: **1,055 tracked files**, **85 reachable commits**,
and **227.56 MiB** of loose Git objects. The workspace walk measured **15.348
GiB** including `.git`, ignored files, and generated data/cache files (it
excludes `node_modules` if present). The ten largest tracked files were:

| Bytes | Tracked file |
|---:|---|
| 103,725,209 | `models/classifier.joblib` |
| 68,311,433 | `models/binary_detector.joblib` |
| 55,345,102 | `results/inner_oof/inner_oof_Friday.npz` |
| 20,036,033 | `models/versions/54efdb6a3614cc31/detector.joblib` |
| 16,518,115 | `models/versions/4b38d6b55a4e3eb1/detector.joblib` |
| 16,518,115 | `models/detector.joblib` |
| 6,774,301 | `results/external_run/cic2018-testbuild/comparison.json` |
| 5,419,620 | `results/outer_scores/outer_scores_Monday.npz` |
| 5,017,980 | `results/outer_scores/outer_scores_Wednesday.npz` |
| 4,299,240 | `results/window_ablation/scores/full_Monday.npz` |

`.gitignore` now excludes Python/Ruff/MyPy/Hypothesis caches, tox state,
coverage files, and generated `results/*/cache` directories. Existing tracked
cache content was not untracked and no history was rewritten.

The filename-only `detect-secrets` 1.5.0 scan covered **1,062 current
tracked/non-ignored untracked files** and all **2,114 unique objects** reachable
from the repository's 85 commits. It flagged **72 candidate filenames**;
matched values were not emitted. Treat candidates as requiring review before a
push rather than as confirmed credentials:

`ai-service/agents/llm.py`, `backend/src/main/resources/application-local.yml`,
`backend/src/main/resources/application.yml`,
`backend/src/test/java/com/aegismesh/backend/alert/AlertRepositoryTest.java`,
`backend/src/test/java/com/aegismesh/backend/alert/kafka/AlertKafkaConsumerTest.java`,
`backend/src/test/java/com/aegismesh/backend/evaluation/EvaluationApiIntegrationTest.java`,
`backend/src/test/java/com/aegismesh/backend/security/AdminUserIntegrationTest.java`,
`backend/src/test/resources/application.yml`, `docker-compose.yml`,
`docs/backend.md`, `docs/streaming.md`, `frontend/package-lock.json`,
`models/detector.manifest.json`, `models/detector_config.json`,
`models/flow_rules.manifest.json`, `models/metrics.json`,
`models/registry.json`, `models/registry/index.json`,
`models/versions/4b38d6b55a4e3eb1/detector.manifest.json`,
`models/versions/4b38d6b55a4e3eb1/flow_rules.manifest.json`,
`models/versions/4b38d6b55a4e3eb1/metrics.json`,
`models/versions/54efdb6a3614cc31/detector.manifest.json`,
`models/versions/54efdb6a3614cc31/flow_rules.manifest.json`,
`results/adversarial_evasion.json`, `results/deployment_model.json`,
`results/diagnose_Friday.json`, `results/diagnose_Monday.json`,
`results/diagnose_Thursday.json`, `results/diagnose_Tuesday.json`,
`results/diagnose_Wednesday.json`, `results/diagnose_a1_friday_to_wednesday.json`,
`results/diagnose_a1_wednesday_to_friday.json`, `results/diagnose_protocol_b.json`,
`results/diagnose_summary.json`, `results/diagnostics/cross_day_diagnostic.json`,
`results/external_run/cic2018-testbuild/comparison.json`,
`results/external_run/cic2018-testbuild/manifest.json`,
`results/external_run/cic2018-testbuild/smoke/comparison.json`,
`results/outer_Friday.json`, `results/outer_Monday.json`,
`results/outer_Thursday.json`, `results/outer_Tuesday.json`,
`results/outer_Wednesday.json`, `results/phase4_eval.json`,
`results/phase6_detector_probe.json`, `results/phase6_detector_replay.json`,
`results/phase6_detector_replay_smoke.json`, `results/serving_benchmark.json`,
`results/smoke/cache/4aceb490b3810d408b6b/manifest.json`,
`results/smoke/cache/81497d5bf32e862c6c57/manifest.json`,
`results/smoke/cache/d66120b19e1abd74a276/manifest.json`,
`results/smoke/deployment_model.json`, `results/smoke/diagnose_Friday.json`,
`results/smoke/diagnose_Monday.json`, `results/smoke/diagnose_Thursday.json`,
`results/smoke/diagnose_Tuesday.json`, `results/smoke/diagnose_Wednesday.json`,
`results/smoke/diagnose_a1_friday_to_wednesday.json`,
`results/smoke/diagnose_a1_wednesday_to_friday.json`,
`results/smoke/diagnose_protocol_b.json`, `results/smoke/diagnose_summary.json`,
`results/smoke/outer_Friday.json`, `results/smoke/outer_Monday.json`,
`results/smoke/outer_Thursday.json`, `results/smoke/outer_Tuesday.json`,
`results/smoke/outer_Wednesday.json`, `results/smoke/smoke_metrics.json`,
`results/smoke/smoke_models/detector.manifest.json`,
`results/smoke/smoke_models/flow_rules.manifest.json`,
`results/window_ablation/summary.json`,
`scripts/phase6_measurement_utils.py`, and `scripts/run_local.ps1`.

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
