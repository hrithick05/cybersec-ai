"""In-process evaluation runner (fallback when Kafka/backend cannot start).

Feeds ``events.jsonl`` through the SAME ``DetectionConsumer.handle_value``
code path the Kafka consumer uses — no copied scoring logic — while writing:

* ``<sub>/sends.jsonl``      send timestamps (same shape as the replay
  producer writes in Kafka mode, for latency/reconciliation joins)
* ``<sub>/alerts.jsonl``     every ``DetectionAlert`` the consumer would
  have published to ``alerts.detected``
* ``<run_dir>/eval_log.jsonl``  the opt-in per-event evaluation log

Results are labelled "in-process mode: Kafka, backend and live dashboard
path not exercised". The deployed artifact, thresholds and scoring code
are untouched.

Usage::

    PYTHONPATH=ai-service python scripts/run_inprocess_eval.py \
        --run-dir results/external_run/<run_id> [--smoke] [--rate 50]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector_service import DetectorService  # noqa: E402
from streaming.detector_service import DetectionConsumer  # noqa: E402


class CollectingAlertProducer:
    """Stands in for the Kafka alert producer; appends alerts to JSONL."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a", encoding="utf-8")
        self.count = 0

    def send(self, topic: str, key: bytes | None = None,
             value: bytes | None = None, **_kwargs) -> None:
        if value is None:
            return
        alert = json.loads(value.decode("utf-8"))
        alert["_topic"] = topic
        self._fh.write(json.dumps(alert, separators=(",", ":")) + "\n")
        self.count += 1

    def flush(self) -> None:
        self._fh.flush()

    def close(self) -> None:
        self.flush()
        self._fh.close()


def read_events(path: Path) -> list[dict]:
    events = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def run_set(
    events_path: Path,
    sends_path: Path,
    alerts_path: Path,
    consumer: DetectionConsumer,
    producer: CollectingAlertProducer,
    rate: float,
) -> dict:
    events = read_events(events_path)
    interval = 1.0 / rate if rate > 0 else 0.0
    started = time.monotonic()
    with sends_path.open("w", encoding="utf-8") as sends_fh:
        for index, payload in enumerate(events):
            event_id = str(payload.get("event_id", ""))
            send_unix = time.time()
            sends_fh.write(json.dumps({
                "event_id": event_id,
                "send_unix": send_unix,
                "send_monotonic": time.monotonic(),
            }, separators=(",", ":")) + "\n")
            if interval:
                consumer.handle_value(json.dumps(payload))
                elapsed = time.monotonic() - started
                target = (index + 1) * interval
                if elapsed < target:
                    time.sleep(target - elapsed)
            else:
                consumer.handle_value(json.dumps(payload))
            if (index + 1) % 1000 == 0:
                sends_fh.flush()
                producer.flush()
                print(f"  {index + 1}/{len(events)} processed", flush=True)
    sends_fh.flush()
    producer.flush()
    elapsed = time.monotonic() - started
    stats = dict(consumer._stats)
    stats["events"] = len(events)
    stats["elapsed_seconds"] = round(elapsed, 3)
    stats["events_per_second"] = round(len(events) / elapsed, 2) if elapsed else None
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--rate", type=float, default=0.0,
                        help="events/sec throttle (0 = as fast as possible)")
    parser.add_argument("--eval-log", type=Path, default=None)
    parser.add_argument("--model-path", type=Path, default=None)
    args = parser.parse_args(argv)

    run_dir = args.run_dir
    sub = run_dir / "smoke" if args.smoke else run_dir
    eval_log_path = args.eval_log or (run_dir / "eval_log.jsonl")

    kwargs = {}
    if args.model_path is not None:
        kwargs["model_path"] = args.model_path
    detector = DetectorService(**kwargs)
    producer = CollectingAlertProducer(sub / "alerts.jsonl")
    consumer = DetectionConsumer(
        detector,
        alert_producer=producer,
        eval_log_path=eval_log_path,
    )
    try:
        stats = run_set(
            sub / "events.jsonl",
            sub / "sends.jsonl",
            sub / "alerts.jsonl",
            consumer,
            producer,
            rate=args.rate,
        )
    finally:
        consumer.close()
        producer.close()
    print(json.dumps({"mode": "in-process", **stats}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
