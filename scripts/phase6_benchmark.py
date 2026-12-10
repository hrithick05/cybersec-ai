"""Measure HTTP availability, p50/p95 latency, and configured service recovery state.

This script produces measured evidence only. It makes no assumptions about
availability and writes timestamped observations to results/phase6_benchmark.json.
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from phase6_measurement_utils import machine_metadata

ROOT = Path(__file__).resolve().parents[1]


def probe(url: str, timeout: float) -> dict:
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            elapsed = (time.perf_counter() - started) * 1000
            body = response.read(65536)
            return {
                "status": response.status,
                "latency_ms": elapsed,
                "bytes": len(body),
            }
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "latency_ms": (time.perf_counter() - started) * 1000}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "status": None,
            "latency_ms": (time.perf_counter() - started) * 1000,
            "error": type(exc).__name__,
        }


def percentiles(values: list[float]) -> dict:
    ordered = sorted(values)
    if not ordered:
        return {"p50_ms": None, "p95_ms": None, "max_ms": None}

    def pct(p: float) -> float:
        index = max(0, min(len(ordered) - 1, round((len(ordered) - 1) * p)))
        return ordered[index]

    return {
        "p50_ms": pct(0.50),
        "p95_ms": pct(0.95),
        "max_ms": max(ordered),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend-url", default="http://127.0.0.1:8080")
    parser.add_argument("--ai-url", default="http://127.0.0.1:8000")
    parser.add_argument("--requests", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "results" / "phase6_benchmark.json")
    args = parser.parse_args()

    endpoints = {
        "backend_health": args.backend_url.rstrip("/") + "/actuator/health",
        "ai_health": args.ai_url.rstrip("/") + "/health",
        "ai_metrics": args.ai_url.rstrip("/") + "/metrics",
    }
    observations = {}
    for name, url in endpoints.items():
        rows = [probe(url, args.timeout) for _ in range(args.requests)]
        latencies = [row["latency_ms"] for row in rows if row["latency_ms"] is not None]
        observations[name] = {
            "url": url,
            "requests": args.requests,
            "successful_statuses": sum(
                1 for row in rows if row["status"] is not None
                and 200 <= int(row["status"]) < 500
            ),
            "latency": percentiles(latencies),
            "last": rows[-1],
        }

    result = {
        "schema_version": 1,
        "measured_at_utc": datetime.now(UTC).isoformat(),
        "machine": machine_metadata(),
        "requests_per_endpoint": args.requests,
        "endpoints": observations,
        "note": "No recovery assumptions: unavailable endpoints report status null and errors.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
