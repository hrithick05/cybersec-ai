"""Streaming detector service.

Serving path for live flow events. Window features are computed by the same
past-only 60-second implementation used during training — per-source
(`detector.features.StreamingSourceWindowFeatures` /
`compute_past_source_window_features`) and per-destination
(`StreamingDestinationWindowFeatures` /
`compute_past_destination_window_features`) — inside
`detector.predict.Detector`. State is kept in memory per Detector instance;
callers that need durability should swap the store, the feature logic is
identical either way.

This wrapper adds the production concerns around the model:

* shadow mode — the candidate model scores traffic and records alerts but
  never raises incidents (``ingest`` returns ``incident_raised=False``);
* metrics — alerts/minute, unknown rate, score quantiles, inference latency,
  DLQ count, model version (``metrics()`` / ``health()``);
* JSON logs with a correlation id for every alert, skip and degraded event.
"""

from __future__ import annotations

import json
import logging
import statistics
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any

from detector.dlq import JsonlDeadLetterQueue, NullDeadLetterQueue
from detector.predict import MODEL_PATH, Detector, predict_event

__all__ = [
    "MODEL_PATH",
    "Detector",
    "DetectorService",
    "MetricsRegistry",
    "predict_event",
]

logger = logging.getLogger("detector.service")


class MetricsRegistry:
    """In-process serving metrics. No labels, no broker required."""

    def __init__(self, reservoir_size: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._events = 0
        self._alerts = 0
        self._unknown = 0
        self._skipped = 0
        self._poison = 0
        self._degraded = 0
        self._latencies: deque[float] = deque(maxlen=reservoir_size)
        self._scores: deque[float] = deque(maxlen=reservoir_size)
        self._alerts_per_minute: Counter[int] = Counter()

    def record(self, result: dict[str, Any], latency_seconds: float) -> None:
        minute = int(time.time() // 60)
        with self._lock:
            self._events += 1
            self._latencies.append(latency_seconds)
            if not result.get("available"):
                self._skipped += 1
                if result.get("poison"):
                    self._poison += 1
                return
            if result.get("degraded"):
                self._degraded += 1
            score = result.get("attack_probability")
            if score is not None:
                self._scores.append(float(score))
            if result.get("is_attack") or result.get("is_attack_high_recall"):
                self._alerts += 1
                self._alerts_per_minute[minute] += 1
            if result.get("attack_family") == "UNKNOWN_ANOMALY":
                self._unknown += 1

    @staticmethod
    def _quantiles(values: list[float]) -> dict[str, float | None]:
        if not values:
            return {"p50": None, "p95": None, "p99": None}
        ordered = sorted(values)

        def _q(q: float) -> float:
            index = min(len(ordered) - 1, int(q * (len(ordered) - 1)))
            return float(ordered[index])

        return {"p50": _q(0.50), "p95": _q(0.95), "p99": _q(0.99)}

    def snapshot(self, detector_health: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            events = self._events
            alerts = self._alerts
            unknown = self._unknown
            latencies = list(self._latencies)
            scores = list(self._scores)
            alerts_this_minute = self._alerts_per_minute.get(
                int(time.time() // 60), 0
            )
            recent_minutes = [
                self._alerts_per_minute.get(int(time.time() // 60) - i, 0)
                for i in range(5)
            ]
        return {
            "events_total": events,
            "alerts_total": alerts,
            "alerts_last_minute": alerts_this_minute,
            "alerts_last_5_minutes": recent_minutes,
            "unknown_family_alerts_total": unknown,
            "unknown_rate": (unknown / alerts) if alerts else 0.0,
            "skipped_events_total": self._skipped,
            "poison_events_total": self._poison,
            "degraded_events_total": self._degraded,
            "dlq_count": detector_health.get("dlq_count", 0),
            "latency_seconds": self._quantiles(latencies),
            "mean_latency_seconds": (
                float(statistics.fmean(latencies)) if latencies else None
            ),
            "attack_probability_quantiles": self._quantiles(scores),
            "consumer_lag": None,  # no broker consumer in this deployment
            "model_version": detector_health.get("model_version"),
            "artifact_verified": detector_health.get("artifact_verified"),
            "degraded": detector_health.get("degraded"),
            "degraded_reason": detector_health.get("degraded_reason"),
            "window_store_sources": detector_health.get("window_store_sources"),
        }


class DetectorService:
    """Streaming wrapper around the two-stage Detector."""

    def __init__(
        self,
        model_path: Path = MODEL_PATH,
        *,
        shadow_mode: bool = False,
        dlq_path: Path | None = None,
        window_store: Any | None = None,
        drift_monitor: Any | None = None,
    ):
        self.shadow_mode = shadow_mode
        self.drift_monitor = drift_monitor
        self.detector = Detector(
            model_path,
            dlq=(
                JsonlDeadLetterQueue(dlq_path)
                if dlq_path is not None
                else NullDeadLetterQueue()
            ),
            window_store=window_store,
            drift_observer=drift_monitor,
        )
        self.metrics = MetricsRegistry()

    def ingest(self, event: dict) -> dict:
        """Score one event. In shadow mode alerts are recorded, never raised."""
        started = time.perf_counter()
        result = self.detector.predict(event)
        latency = time.perf_counter() - started
        return self._finish_ingest(result, latency)

    def ingest_batch(self, events: list[dict]) -> list[dict]:
        """Score an ordered group while recording each result in service metrics."""
        if not events:
            return []
        started = time.perf_counter()
        results = self.detector.predict_batch(events)
        per_event_latency = (time.perf_counter() - started) / len(events)
        return [
            self._finish_ingest(result, per_event_latency)
            for result in results
        ]

    def _finish_ingest(
        self, result: dict[str, Any], latency: float
    ) -> dict[str, Any]:
        self.metrics.record(result, latency)
        correlation_id = result.get("correlation_id")
        if result.get("is_attack") or result.get("is_attack_high_recall"):
            logger.info(
                json.dumps({
                    "event": "alert",
                    "correlation_id": correlation_id,
                    "shadow_mode": self.shadow_mode,
                    "incident_raised": not self.shadow_mode,
                    "threat_class": result.get("threat_class"),
                    "attack_family": result.get("attack_family"),
                    "attack_probability": result.get("attack_probability"),
                    "model_version": result.get("model_version"),
                    "degraded": result.get("degraded"),
                })
            )
        elif not result.get("available"):
            logger.warning(
                json.dumps({
                    "event": "event_skipped",
                    "correlation_id": correlation_id,
                    "reason": result.get("reason"),
                    "errors": result.get("errors"),
                    "poison": result.get("poison", False),
                })
            )
        result["shadow_mode"] = self.shadow_mode
        result["incident_raised"] = bool(
            not self.shadow_mode
            and (result.get("is_attack") or result.get("is_attack_high_recall"))
            and result.get("available")
        )
        return result

    def predict(self, event: dict) -> dict:
        return self.ingest(event)

    def predict_batch(self, events: list[dict]) -> list[dict]:
        return self.ingest_batch(events)

    def health(self) -> dict[str, Any]:
        detector_health = self.detector.health()
        drift_status = (
            self.drift_monitor.evaluate()
            if self.drift_monitor is not None
            else {"status": "not_configured"}
        )
        return {
            "status": (
                "degraded" if detector_health.get("degraded") else "healthy"
            ),
            "shadow_mode": self.shadow_mode,
            "detector": detector_health,
            "drift": drift_status,
            "metrics": self.metrics.snapshot(detector_health),
        }

    def metrics_snapshot(self) -> dict[str, Any]:
        return self.metrics.snapshot(self.detector.health())
