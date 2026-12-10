"""Phase 3 performance benchmark for the hardened Detector.

Measures single-event and batched inference latency (p50/p95/p99),
throughput (events/sec), and peak Python-allocated memory on this machine.
Writes results/serving_benchmark.json for docs/evaluation.md.

Usage:
    PYTHONPATH=ai-service python scripts/benchmark_serving.py \
        [--model models/detector.joblib] [--events 20000] [--batch 256]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np

from phase6_measurement_utils import machine_metadata

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector.features import normalize_name
from detector.predict import Detector

WINDOW_METADATA = {
    "source_ip": "10.1.2.3",
    "destination_ip": "93.184.216.34",
    "destination_port": 443,
    "timestamp": "2020-01-01 00:00:00",
    "duration_us": 500_000,
    "forward_packets": 6,
    "backward_packets": 4,
    "forward_bytes": 1200,
    "backward_bytes": 800,
    "rst_flag_count": 0,
    "syn_flag_count": 1,
    "ack_flag_count": 1,
}
SYNTHETIC_SEED = 20261204


def _synthetic_events(detector: Detector, count: int) -> list[dict[str, Any]]:
    bundle = detector.bundle or {}
    feature_names = [
        name for name in bundle.get("feature_names", [])
        if not normalize_name(name).startswith(("window", "ratio"))
    ]
    rng = np.random.default_rng(SYNTHETIC_SEED)
    events = []
    base_time = 1_577_836_800  # 2020-01-01T00:00:00Z
    for index in range(count):
        features = dict(WINDOW_METADATA)
        features["timestamp"] = time.strftime(
            "%Y-%m-%d %H:%M:%S",
            time.gmtime(base_time + index % 86_400),
        )
        # Exactly 200 distinct sources so per-source window state is
        # exercised without evictions.
        features["source_ip"] = f"10.0.{index % 200}.1"
        for position, name in enumerate(feature_names):
            key = normalize_name(name)
            if key in {
                normalize_name(k) for k in WINDOW_METADATA
            }:
                continue
            if key in {"protocol", "ipproto"}:
                features[name] = 6  # TCP; must be a known protocol value
                continue
            # Deterministic pseudo-realistic magnitudes.
            features[name] = float(rng.uniform(0.0, 100.0)) + position * 0.01
        events.append({"features": features})
    return events


def _percentiles(values: list[float]) -> dict[str, float]:
    arr = np.asarray(values, dtype=float) * 1000.0  # ms
    return {
        "p50_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
        "mean_ms": float(arr.mean()),
        "max_ms": float(arr.max()),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=ROOT / "models" / "detector.joblib")
    parser.add_argument("--events", type=int, default=20_000)
    parser.add_argument("--batch", type=int, default=256)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "results" / "serving_benchmark.json")
    args = parser.parse_args(argv)

    detector = Detector(args.model)
    if detector.bundle is None:
        raise SystemExit(f"Model failed to load: {detector.degraded_reason}")

    events = _synthetic_events(detector, args.events)

    # Warmup: fill window store paths and JIT-ish caches.
    for event in events[:512]:
        detector.predict(event)

    tracemalloc.start()
    single_latencies: list[float] = []
    single_start = time.perf_counter()
    for event in events:
        start = time.perf_counter()
        detector.predict(event)
        single_latencies.append(time.perf_counter() - start)
    single_elapsed = time.perf_counter() - single_start
    _, peak_python = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    batch_latencies: list[float] = []
    batch_events = 0
    batch_start = time.perf_counter()
    offset = 0
    while offset < len(events):
        chunk = events[offset:offset + args.batch]
        start = time.perf_counter()
        detector.predict_batch(chunk)
        batch_latencies.append(time.perf_counter() - start)
        batch_events += len(chunk)
        offset += len(chunk)
    batch_elapsed = time.perf_counter() - batch_start

    result = {
        "model_version": detector.bundle.get("model_version"),
        "artifact_verified": detector.artifact_verified,
        "machine": machine_metadata(),
        "measured_at_utc": datetime.now(UTC).isoformat(),
        "dataset": "synthetic detector flow features; no external dataset",
        "seed": SYNTHETIC_SEED,
        "events": args.events,
        "single_event": {
            **_percentiles(single_latencies),
            "events_per_second": args.events / single_elapsed,
            "elapsed_seconds": single_elapsed,
        },
        "batch": {
            "batch_size": args.batch,
            "batches": len(batch_latencies),
            "events_per_second": batch_events / batch_elapsed if batch_elapsed else None,
            "batch_latency_ms": _percentiles(batch_latencies),
            "elapsed_seconds": batch_elapsed,
        },
        "memory": {
            "peak_python_traced_bytes": int(peak_python),
            "note": "tracemalloc peak; RSS unavailable without psutil",
        },
        "window_store": detector.health(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
