"""Replay a built eval set onto Kafka ``network.events``.

Reads ``events.jsonl`` produced by ``scripts/build_eval_set.py`` (payloads
are already valid ``NetworkEvent`` dicts in seeded-shuffle order — labels are
never present), publishes each event keyed by its synthetic source IP, waits
for the broker acknowledgement of every message, and records per-event send
timestamps for the end-to-end latency join in ``scripts/compare_external.py``.

Progress is mirrored into ``<run_dir>/status.json`` so the frontend can show
replay state. Any send/ack failure aborts loudly (non-zero exit).

Usage::

    PYTHONPATH=ai-service python scripts/replay_external.py \
        --run-dir results/external_run/<run_id> [--smoke] [--rate 50]
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from pydantic import ValidationError  # noqa: E402

from streaming.producer import kafka_producer_client  # noqa: E402
from streaming.schemas import NetworkEvent  # noqa: E402

log = logging.getLogger("replay_external")
DEFAULT_TOPIC = "network.events"
DEFAULT_BOOTSTRAP = "127.0.0.1:9092"


def _status_path(run_dir: Path, smoke: bool) -> Path:
    return run_dir / "smoke" / "status.json" if smoke else run_dir / "status.json"


def _write_status(run_dir: Path, smoke: bool, **fields: Any) -> None:
    path = _status_path(run_dir, smoke)
    state: dict[str, Any] = {}
    if path.is_file():
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            state = {}
    state.update(fields)
    state["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    path.write_text(json.dumps(state, indent=2), encoding="utf-8")


def iter_events(path: Path):
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)


def replay(
    run_dir: Path,
    *,
    smoke: bool = False,
    rate: float = 50.0,
    max_rate: float = 0.0,
    topic: str = DEFAULT_TOPIC,
    bootstrap: str = DEFAULT_BOOTSTRAP,
    limit: int | None = None,
) -> dict[str, Any]:
    if rate <= 0:
        raise ValueError("rate must be positive")
    if max_rate and rate > max_rate:
        raise ValueError(f"rate {rate} exceeds --max-rate {max_rate}")

    events_path = run_dir / ("smoke/events.jsonl" if smoke else "events.jsonl")
    sends_path = run_dir / ("smoke/sends.jsonl" if smoke else "sends.jsonl")
    sends_path.parent.mkdir(parents=True, exist_ok=True)

    total = sum(1 for _ in iter_events(events_path))
    if limit is not None:
        total = min(total, limit)
    log.info(
        "replaying %d events from %s at %.1f ev/s",
        total, events_path, rate,
    )
    _write_status(
        run_dir, smoke, state="running", total_events=total, sent=0,
        finished=False,
    )

    client = kafka_producer_client(bootstrap)
    interval = 1.0 / rate
    sent = 0
    failed = 0
    started = time.monotonic()
    deadline = started
    sends_fh = sends_path.open("w", encoding="utf-8")
    try:
        for payload in iter_events(events_path):
            if limit is not None and sent >= limit:
                break
            try:
                event = NetworkEvent.model_validate(payload)
            except ValidationError as exc:
                failed += 1
                log.error("Invalid event payload %s: %s",
                          payload.get("event_id"), exc.errors()[:2])
                continue
            send_ts = time.time()
            try:
                future = client.send(
                    topic,
                    key=event.src_ip.encode("utf-8"),
                    value=event.model_dump_json().encode("utf-8"),
                )
            except Exception as exc:  # noqa: BLE001
                failed += 1
                log.error("Kafka send failed for %s: %s",
                          event.event_id, exc)
                raise
            sends_fh.write(json.dumps({
                "event_id": event.event_id,
                "send_unix": send_ts,
            }) + "\n")
            sent += 1
            if sent % 500 == 0:
                sends_fh.flush()
                client.flush()
                _write_status(
                    run_dir, smoke, state="running", total_events=total,
                    sent=sent, finished=False,
                )
                elapsed = time.monotonic() - started
                log.info("sent %d/%d (%.1f ev/s)", sent, total,
                         sent / max(elapsed, 1e-9))
            # acknowledge every message before continuing — eval integrity
            # beats throughput; futures are collected in order below.
            try:
                future.get(timeout=60)
            except Exception as exc:  # noqa: BLE001
                failed += 1
                log.error("Kafka ack failed for %s: %s",
                          event.event_id, exc)
                raise
            deadline += interval
            delay = deadline - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            else:
                deadline = time.monotonic()
        client.flush()
    finally:
        sends_fh.close()
        try:
            client.close(timeout=10)
        except Exception:
            log.debug("producer close failed", exc_info=True)

    elapsed = time.monotonic() - started
    state = "complete" if failed == 0 else "failed"
    _write_status(
        run_dir, smoke, state=state, total_events=total, sent=sent,
        failed=failed, finished=True,
        elapsed_seconds=round(elapsed, 2),
    )
    log.info("replay %s: sent=%d failed=%d elapsed=%.1fs",
             state, sent, failed, elapsed)
    return {
        "state": state, "sent": sent, "failed": failed,
        "elapsed_seconds": round(elapsed, 2),
        "events_per_second": round(sent / max(elapsed, 1e-9), 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True,
                        help="results/external_run/<run_id>")
    parser.add_argument("--smoke", action="store_true",
                        help="Replay the 500-row smoke set instead")
    parser.add_argument("--rate", type=float, default=50.0,
                        help="Target events/second (default 50)")
    parser.add_argument("--max-rate", type=float, default=0.0,
                        help="Hard cap; reject --rate above this")
    parser.add_argument("--topic", default=DEFAULT_TOPIC)
    parser.add_argument("--bootstrap", default=DEFAULT_BOOTSTRAP)
    parser.add_argument("--limit", type=int, default=None,
                        help="Send at most N events (debugging)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    bootstrap = os.environ.get("KAFKA_BOOTSTRAP", args.bootstrap)
    try:
        stats = replay(
            args.run_dir,
            smoke=args.smoke,
            rate=args.rate,
            max_rate=args.max_rate,
            topic=args.topic,
            bootstrap=bootstrap,
            limit=args.limit,
        )
    except Exception as exc:  # noqa: BLE001
        log.error("Replay failed: %s", exc)
        _write_status(args.run_dir, args.smoke, state="failed",
                      error=str(exc), finished=True)
        return 2
    return 0 if stats["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
