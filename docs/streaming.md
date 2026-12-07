# Phase 4 — Real-Time Kafka Threat Detection Pipeline

Streams CICIDS2017 flow records through Kafka and scores them with the
trained detector (`models/detector.joblib`, version `54efdb6a3614cc31`).
Suspicious events are republished to `alerts.detected`.

## Components

| Component | Path | Role |
|---|---|---|
| Schemas | `ai-service/streaming/schemas.py` | Pydantic `NetworkEvent` / `DetectionAlert` contracts |
| Producer | `ai-service/streaming/producer.py` | CSV → `network.events`, rate-limited, keyed by `src_ip` |
| Consumer | `ai-service/streaming/detector_service.py` | `network.events` → detector → `alerts.detected` |
| Tests | `ai-service/tests/test_streaming.py` | 19 unit tests, mocked Kafka clients |

The consumer reuses the existing `DetectorService` wrapper
(`ai-service/detector_service.py`), so serving gets the same verified
artifact loading, past-only 60-second window features, operating-point
thresholds, unknown-family routing, DLQ and degraded-mode rules fallback
used everywhere else. **No model retraining or schema changes were made.**

## Event contracts

`network.events` — one JSON object per flow:

```json
{
  "event_id": "25505aec-0e77-4041-be8f-dc215a64149f",
  "timestamp": "2017-07-07T03:30:00+00:00",
  "src_ip": "104.16.207.165",
  "dst_ip": "192.168.10.5",
  "src_port": 443,
  "dst_port": 54865,
  "protocol": 6,
  "features": {"Flow Duration": 3.0, "Total Fwd Packets": 2.0, "...": "..."},
  "capture_file": "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
}
```

`alerts.detected` — emitted only for suspicious events:

```json
{
  "alert_id": "655acc2d-ee9b-4a3b-ad5c-58d261e81a1d",
  "event_id": "e72ce7ef-1a39-4aa5-9e29-68e1f2f7a63c",
  "timestamp": "2026-12-04T14:43:43Z",
  "src_ip": "192.168.10.15",
  "dst_ip": "205.174.165.73",
  "attack_type": "Botnet",
  "confidence": 0.9181,
  "model_version": "54efdb6a3614cc31"
}
```

`attack_type` is the routed attack family (`DoS/DDoS`, `BruteForce`,
`WebAttack`, `Recon`, `Botnet`, `Infiltration`, `Heartbleed`,
`UNKNOWN_ANOMALY`), or `SUSPICIOUS_THRESHOLD` when a `--threshold` override
fires below the model's own operating point. `confidence` is the calibrated
`attack_probability`.

The ground-truth `Label` column is **never** published — the model must
predict from flow features alone.

## Running Kafka

Docker (repo compose file, `core`/`demo`/`full` profiles):

```powershell
docker compose --profile core up -d kafka
```

Local KRaft single node (verified with Apache Kafka 4.1.1 on this machine):

```powershell
# one-time: format storage, then start
<kafka>/bin/kafka-storage.sh format -t <cluster-uuid> -c <server.properties> --standalone
<kafka>/bin/kafka-server-start.sh <server.properties>
```

The broker used for verification listens on `localhost:9092` (combined
broker+controller, `PLAINTEXT`).

## Running the pipeline

All commands run from `ai-service/` with `PYTHONPATH=.` (or repo root with
`PYTHONPATH=ai-service`). `KAFKA_BOOTSTRAP` overrides `--bootstrap`.

Producer (bounded smoke run):

```powershell
$env:PYTHONPATH = "."
python -m streaming.producer --bootstrap localhost:9092 `
  --max-events 30000 --events-per-second 5000 `
  --files "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
```

Useful flags: `--loop` (replay captures forever), `--files <globs>` (subset
of captures), `--chunk-size`, `--stats-interval`, `--flush-every`.
Rate limiting is a *cap*: sustained throughput is bounded by CSV parsing
(~390 events/s observed on this dataset) and Kafka delivery.

Detector:

```powershell
python -m streaming.detector_service --bootstrap localhost:9092 `
  --group-id aegismesh-detector
```

Useful flags: `--threshold <0..1>` (alert when `attack_probability` ≥ value,
in addition to the model's own operating points), `--auto-offset-reset
latest`, `--shadow-mode`, `--dlq <path>`, `--model-path`.

Monitor topics:

```powershell
<kafka>/bin/kafka-topics.sh --bootstrap-server localhost:9092 --list
<kafka>/bin/kafka-topics.sh --bootstrap-server localhost:9092 --describe --topic network.events
<kafka>/bin/kafka-console-consumer.sh --bootstrap-server localhost:9092 `
  --topic network.events --from-beginning --max-messages 5
<kafka>/bin/kafka-console-consumer.sh --bootstrap-server localhost:9092 `
  --topic alerts.detected --from-beginning
```

Both services handle `SIGINT`/`SIGTERM` gracefully: the producer flushes and
exits, the consumer closes after the in-flight record.

## Reliability notes

- Messages are validated with Pydantic before scoring; malformed JSON,
  schema violations, detector errors and unavailable results are counted,
  logged and skipped — the consumer never crashes on a poison message.
- Offsets are committed synchronously after every processed record
  (at-least-once). Malformed records are committed too, so a poison pill
  cannot stall a partition.
- Producer sends are keyed by `src_ip`, keeping each source's events on one
  partition in CSV order — required because the window features are
  past-only and reject out-of-order timestamps per source.
- If the model artifact cannot be verified/loaded, the detector automatically
  degrades to the calibrated flow-rule fallback (`degraded: true` in results)
  instead of going silent.

## Verification results (2026-12-04)

- Unit tests: `19 passed` (`pytest ai-service/tests/test_streaming.py`).
- Live run: local Kafka 4.1.1 KRaft broker; producer replayed 30,000 events
  from `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` in ~76 s
  (`sent: 30000, failed: 0`).
- Consumer processed the backlog at ~30–40 events/s (per-record commits plus
  model inference), published 22 alerts in the first ~3,800 events — mostly
  `UNKNOWN_ANOMALY`/`Botnet` on the held-out Friday capture, consistent with
  the documented cross-day generalisation gap in `docs/evaluation.md`.
- Sample alert and event payloads above were captured from the live topics.
