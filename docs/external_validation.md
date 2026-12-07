# External Validation — CSE-CIC-IDS2018 Slice

Status: IN PROGRESS — pass rule recorded before any results were computed.

## Scope and honesty notes

- Data: a small, **non-random** slice of the CSE-CIC-IDS2018 "Processed
  Traffic Data for ML Algorithms" bucket (`s3://cse-cic-ids2018`, region
  `ca-central-1`, anonymous access). Up to 3 CSV files were selected by
  sampling ranged byte ranges and reading the `Label` column — not by file
  name alone. From each chosen file, 4 ranged chunks of ~40 MB were taken
  (start, 1/3, 2/3, near end). Exact byte ranges are recorded in
  `results/external_cic2018.json` (`byte_ranges`) so the slice is
  reproducible.
- Because the slice is a non-random sample from a few files, all numbers
  below are **indicative, not a full-dataset benchmark**.
- The deployed artifact (`models/detector.joblib`) was verified through
  `detector.artifacts.load_verified_bundle` (SHA-256 manifest check) and was
  not modified. No threshold, calibration, or model parameter was tuned on
  this data; both named operating points are applied frozen.

## Pass rule (stated before computing any result)

The external-validation gate is **PASS** only if, on attack files with at
least 500 attack rows and **excluding** the label-quality-risk attacks
(`FTP-BruteForce`, `DoS-SlowHTTPTest`, and any label with fewer than 500
rows in the slice):

1. mean binary recall at 1% FPR (from raw scores) >= 70%,
2. worst-file recall at 1% FPR >= 50%, and
3. benign FPR at the `high_precision` threshold <= 5% on every file.

Otherwise it is **FAIL**. This rule was written before results were
computed and is not changed afterwards.

## Label-quality risks (reported separately, excluded from the gate)

- `FTP-BruteForce` and `DoS-SlowHTTPTest` have been reported to contain
  mostly SYN/RST traffic in this dataset.
- Any label with fewer than 500 rows in the slice.

## Schema mapping (2018 -> canonical)

The mapping table lives in `ai-service/detector/external/cic2018.py`
(`CIC2018_TO_CANONICAL`) and is reproduced here. `Label` is handled
separately as the target column; `Src IP`/`Dst IP`/`Flow ID`/`Timestamp`
are metadata, not model features.

| 2018 column | canonical feature |
|---|---|
| `Dst Port` | `destination_port` |
| `Protocol` | `protocol` |
| `Timestamp` | `timestamp` |
| `Flow ID` | `flow_id` |
| `Src IP` | `source_ip` |
| `Src Port` | `source_port` |
| `Dst IP` | `destination_ip` |
| `Tot Fwd Pkts` | `total_fwd_packets` |
| `Tot Bwd Pkts` | `total_backward_packets` |
| `TotLen Fwd Pkts` | `total_length_of_fwd_packets` |
| `TotLen Bwd Pkts` | `total_length_of_bwd_packets` |
| `Fwd Pkt Len Max` | `fwd_packet_length_max` |
| `Fwd Pkt Len Min` | `fwd_packet_length_min` |
| `Fwd Pkt Len Mean` | `fwd_packet_length_mean` |
| `Fwd Pkt Len Std` | `fwd_packet_length_std` |
| `Bwd Pkt Len Max` | `bwd_packet_length_max` |
| `Bwd Pkt Len Min` | `bwd_packet_length_min` |
| `Bwd Pkt Len Mean` | `bwd_packet_length_mean` |
| `Bwd Pkt Len Std` | `bwd_packet_length_std` |
| `Flow Byts/s` | `flow_bytes_s` |
| `Flow Pkts/s` | `flow_packets_s` |
| `Flow IAT Mean` | `flow_iat_mean` |
| `Flow IAT Std` | `flow_iat_std` |
| `Flow IAT Max` | `flow_iat_max` |
| `Flow IAT Min` | `flow_iat_min` |
| `Fwd IAT Tot` | `fwd_iat_total` |
| `Fwd IAT Mean` | `fwd_iat_mean` |
| `Fwd IAT Std` | `fwd_iat_std` |
| `Fwd IAT Max` | `fwd_iat_max` |
| `Fwd IAT Min` | `fwd_iat_min` |
| `Bwd IAT Tot` | `bwd_iat_total` |
| `Bwd IAT Mean` | `bwd_iat_mean` |
| `Bwd IAT Std` | `bwd_iat_std` |
| `Bwd IAT Max` | `bwd_iat_max` |
| `Bwd IAT Min` | `bwd_iat_min` |
| `Fwd PSH Flags` | `fwd_psh_flags` |
| `Bwd PSH Flags` | `bwd_psh_flags` |
| `Fwd URG Flags` | `fwd_urg_flags` |
| `Bwd URG Flags` | `bwd_urg_flags` |
| `FIN Flag Cnt` | `fin_flag_count` |
| `SYN Flag Cnt` | `syn_flag_count` |
| `RST Flag Cnt` | `rst_flag_count` |
| `PSH Flag Cnt` | `psh_flag_count` |
| `ACK Flag Cnt` | `ack_flag_count` |
| `URG Flag Cnt` | `urg_flag_count` |
| `CWE Flag Count` | `cwe_flag_count` |
| `ECE Flag Cnt` | `ece_flag_count` |
| `Fwd Header Len` | `fwd_header_length` |
| `Bwd Header Len` | `bwd_header_length` |
| `Fwd Pkts/s` | `fwd_packets_s` |
| `Bwd Pkts/s` | `bwd_packets_s` |
| `Pkt Len Min` | `min_packet_length` |
| `Pkt Len Max` | `max_packet_length` |
| `Pkt Len Mean` | `packet_length_mean` |
| `Pkt Len Std` | `packet_length_std` |
| `Pkt Len Var` | `packet_length_variance` |
| `Down/Up Ratio` | `down_up_ratio` |
| `Pkt Size Avg` | `average_packet_size` |
| `Fwd Seg Size Avg` | `avg_fwd_segment_size` |
| `Bwd Seg Size Avg` | `avg_bwd_segment_size` |
| `Fwd Byts/b Avg` | `fwd_avg_bytes_bulk` |
| `Fwd Pkts/b Avg` | `fwd_avg_packets_bulk` |
| `Fwd Blk Rate Avg` | `fwd_avg_bulk_rate` |
| `Bwd Byts/b Avg` | `bwd_avg_bytes_bulk` |
| `Bwd Pkts/b Avg` | `bwd_avg_packets_bulk` |
| `Bwd Blk Rate Avg` | `bwd_avg_bulk_rate` |
| `Subflow Fwd Pkts` | `subflow_fwd_packets` |
| `Subflow Fwd Byts` | `subflow_fwd_bytes` |
| `Subflow Bwd Pkts` | `subflow_bwd_packets` |
| `Subflow Bwd Byts` | `subflow_bwd_bytes` |
| `Init Fwd Win Byts` | `init_win_bytes_forward` |
| `Init Bwd Win Byts` | `init_win_bytes_backward` |
| `Fwd Act Data Pkts` | `act_data_pkt_fwd` |
| `Fwd Seg Size Min` | `min_seg_size_forward` |
| `Active Mean` | `active_mean` |
| `Active Std` | `active_std` |
| `Active Max` | `active_max` |
| `Active Min` | `active_min` |
| `Idle Mean` | `idle_mean` |
| `Idle Std` | `idle_std` |
| `Idle Max` | `idle_max` |
| `Idle Min` | `idle_min` |
| `Flow Duration` | `flow_duration` |

Columns present in the 80-column 2018 files but **not** mapped to any model
feature: none beyond `Label` (every other column maps or is metadata).
Model features that cannot be computed from the slice: all past-only window
features (`window_*`, `dest_window_*`) — the slice files have no Src/Dst IP
columns, so the deployed artifact's window inputs are unavailable. Missing
features are never zero-filled; they stay absent and the preprocessor's
median imputation handles them exactly as in serving. Per-file availability
counts are in `results/external_cic2018.json` (`availability`,
`selected_availability`).

## Label mapping

Explicit table (`CIC2018_LABEL_FAMILIES` in `cic2018.py`; matching is
case/whitespace-insensitive via `normalize_name`):

| 2018 label | model family |
|---|---|
| `Benign` | Benign |
| `DoS attacks-Hulk`, `DoS attacks-GoldenEye`, `DoS attacks-slowloris`, `DoS attacks-Slowhttptest`, `DDoS attacks-LOIC-HTTP`, `DDoS attacks-LOIC-UDP`, `DDoS attacks-HOIC`, `DDOS attack-HOIC`, `DDOS attack-LOIC-UDP`, `DDOS attack-LOIC-HTTP` | DoS/DDoS |
| `FTP-BruteForce`, `SSH-Bruteforce` | BruteForce |
| `Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - Sql Injection` | WebAttack |
| `Bot` | Botnet |
| `Infilteration` (sic — dataset spelling) | Infiltration |

Any other label falls back to `detector.features.map_family` and is marked
`explicit: false` in the JSON (`label_mapping` per file lists every label
seen, its family, and whether it mapped explicitly or via fallback).

## Results — live application replay (run `cic2018-testbuild`)

The 15,000-event stratified sample (10,000 Benign + 1,000 per attack label,
seeded shuffle) was replayed as live input through the running stack:
`network.events` (Kafka) -> detector consumer -> `alerts.detected` ->
backend -> REST API, with the detector's opt-in evaluation log capturing
one record per scored event. Full machine-readable report:
`results/external_run/cic2018-testbuild/comparison.json`.

**Input mode: no-history.** The 2018 slice files have no Src/Dst IP or
Timestamp columns, so every event was given a unique synthetic source and
destination IP (10.250/10.251.x.x counter, label-independent). The deployed
model was trained with per-source and per-destination window history; here
every flow is a first-time source *and* first-time destination, so all
window aggregates collapse to single-flow constants. **The window-feature
path is NOT externally validated by this run**, and the numbers below are
not the model at its best — they measure the deployed artifact exactly as
served, under this input mode.

### Reconciliation

- Sent 15,000 / scored 14,559 / skipped 441 / missing 0 / unexplained gap 0.
- The 441 skips are `malformed_event` (detector validation, e.g. unknown
  protocol value `0.0` present in some 2018 rows); they are counted, not
  silently dropped.
- Parity: offline scorer (same artifact, same feature code) vs live
  serving — decision agreement **1.0000** (0/14,559 disagreements,
  max |Δp| = 0.023). No serving bug.
- Backend: 0 alerts expected, 0 found, 0 missing (see below). Consumer
  caught up; DLQ count 0 (health endpoint).

### Headline numbers (both operating points, frozen thresholds)

- Alerts at `high_precision`: **0**. Alerts at `high_recall`: **0**.
- Pooled recall @1% FPR (raw scores): **0.53%** (Wilson 95% [0.36%, 0.78%]).
- ROC-AUC **0.361**, PR-AUC 0.301, ECE 0.252.
- Score distributions are essentially degenerate: benign p05/p50/p95 =
  0.083357/0.083357/0.083512; attack = 0.083357/0.083357/0.083380. The
  model emits ~the same score for every event — the window features that
  dominate the selected set are constant under no-history input, leaving
  almost no separating signal.
- Benign FPR @ `high_precision`: **0.00%** on every file (vacuous — the
  model flags nothing at all).

### Gate (pre-registered rule, unchanged)

| file | eligible attack rows | recall@1%FPR | benign FPR@HP |
|---|---|---|---|
| Thursday-01-03-2018 | 982 | 1.53% | 0.00% |
| Wednesday-14-02-2018 | 968 (966 risk-excluded) | 0.10% | 0.00% |
| Wednesday-21-02-2018 | 1,972 | 0.05% | 0.00% |

- mean recall@1%FPR = **0.56%** (rule: >= 70%)
- worst-file recall@1%FPR = **0.05%** (rule: >= 50%)
- max benign FPR@high_precision = **0.00%** (rule: <= 5%)

**Gate result: FAIL.** Two of three criteria fail by orders of magnitude;
the third passes only because the detector never fires.

### Interpretation (honest)

- This is a **mode failure, not a threshold failure**: parity is perfect,
  the artifact is SHA-verified, and no tuning was performed — the deployed
  model simply has no usable signal when every flow looks first-seen.
- Per-label recall is 0.0% for all five sampled attack labels
  (DDOS attack-HOIC, DDOS attack-LOIC-UDP, FTP-BruteForce,
  Infilteration, SSH-Bruteforce); the 2018 files contain no WebAttack,
  Bot, or Recon rows in this sample.
- Feature drift vs the 2017 reference: 33 of 64 selected features have
  PSI > 0.25, dominated by `window_*` aggregates (PSI up to ~11.6) —
  direct evidence the no-history inputs are out of the trained
  distribution.
- Largest risks to trust: (1) no-history mode removes exactly the
  features the model relies on, so this says little about performance on
  traffic with real history; (2) the sample is stratified, not the
  natural mix; (3) 441 malformed rows were excluded from scoring;
  (4) the smoke run and ~500 duplicate eval-log rows from a consumer
  restart were deduplicated by `event_id` keeping the latest record.

### Application metrics

- Replay throughput 49.3 events/s (rate-limited producer), elapsed
  304 s; detector processing p50 63 ms, p95 100 ms per event.
- End-to-end send->alert latency: not measurable (0 alerts produced).
- Investigation agents: not exercised — 0 incidents were created, so no
  `POST /investigate` targets existed.

_The earlier offline-slice scoring path (`scripts/evaluate_external_cic2018.py`)
remains in the repo but was superseded by this live replay; its
base-features-only variant was discarded per instructions and was never
trained._

## Results — offline slice scoring (superseded)

_Pending — the offline scorer was not run to completion; the live replay
above is the authoritative external-validation result._
