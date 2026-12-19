"""Kafka consumer that scores ``network.events`` with the trained detector.

Subscribes to ``network.events``, validates each message against the
:class:`~streaming.schemas.NetworkEvent` schema, runs it through the existing
``DetectorService`` (which loads ``models/detector.joblib`` and applies the
identical preprocessing used at training time), and publishes suspicious
events to ``alerts.detected``.

Malformed messages are counted, logged and skipped — they never crash the
consumer and their offsets are still committed so poison pills cannot stall
the partition. Offsets are committed synchronously after each processed
record (at-least-once delivery).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from detector.predict import MODEL_PATH
from detector_service import DetectorService
from pydantic import ValidationError

from streaming.eval_log import EvalLogWriter, eval_record
from streaming.schemas import (
    DetectionAlert,
    NetworkEvent,
    event_to_detector_input,
)

logger = logging.getLogger("streaming.detector")

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TOPIC = "network.events"
DEFAULT_ALERT_TOPIC = "alerts.detected"
DEFAULT_BOOTSTRAP = "localhost:9092"
DEFAULT_GROUP_ID = "aegismesh-detector"


class _RecordHandlingError(RuntimeError):
    """A partition record failed and must be retried from its last commit."""


class DetectionConsumer:
    """Consumes flow events, scores them, and publishes detection alerts.

    ``detector`` must expose ``predict(event: dict) -> dict`` (the existing
    ``DetectorService`` satisfies this). ``alert_producer`` must expose
    ``send(topic, key=..., value=...)`` and ``flush()``; tests inject fakes.
    """

    def __init__(
        self,
        detector: Any,
        alert_producer: Any | None = None,
        *,
        topic: str = DEFAULT_TOPIC,
        alert_topic: str = DEFAULT_ALERT_TOPIC,
        bootstrap: str = DEFAULT_BOOTSTRAP,
        group_id: str = DEFAULT_GROUP_ID,
        auto_offset_reset: str = "earliest",
        detection_threshold: float | None = None,
        stats_interval_seconds: float = 10.0,
        batch_size: int = 32,
        stop_event: threading.Event | None = None,
        eval_log_path: Path | None = None,
        reconnect_backoff_seconds: float = 5.0,
        status_path: Path | None = None,
        status_interval_seconds: float = 5.0,
    ) -> None:
        if detection_threshold is not None and not 0.0 <= detection_threshold <= 1.0:
            raise ValueError("detection_threshold must be within [0, 1]")
        if stats_interval_seconds <= 0:
            raise ValueError("stats_interval_seconds must be positive")
        if batch_size < 1:
            raise ValueError("batch_size must be positive")
        if reconnect_backoff_seconds < 0:
            raise ValueError("reconnect_backoff_seconds must be non-negative")
        self.detector = detector
        self.alert_producer = alert_producer
        self.topic = topic
        self.alert_topic = alert_topic
        self.bootstrap = bootstrap
        self.group_id = group_id
        self.auto_offset_reset = auto_offset_reset
        self.detection_threshold = detection_threshold
        self.stats_interval_seconds = float(stats_interval_seconds)
        self.batch_size = int(batch_size)
        self._stop_event = stop_event or threading.Event()
        self._stats = {
            "received": 0,
            "processed": 0,
            "scored": 0,
            "alerts": 0,
            "benign": 0,
            "malformed": 0,
            "errors": 0,
            "skipped": 0,
        }
        self._last_stats = time.monotonic()
        self._last_reported_stats = dict(self._stats)
        self._eval_log = (
            EvalLogWriter(eval_log_path) if eval_log_path is not None else None
        )
        self.reconnect_backoff_seconds = float(reconnect_backoff_seconds)
        if status_interval_seconds <= 0:
            raise ValueError("status_interval_seconds must be positive")
        self.status_interval_seconds = float(status_interval_seconds)
        self.status_path = status_path
        self._state = "idle"

    def _stats_snapshot(self) -> dict[str, int]:
        stats = dict(self._stats)
        model = getattr(self.detector, "detector", None)
        dlq = getattr(model, "dlq", None)
        stats["dlq_count"] = int(getattr(dlq, "count", 0))
        return stats

    @property
    def state(self) -> str:
        return self._state

    @property
    def running(self) -> bool:
        return self._state in {"polling", "reconnecting"}

    def _set_state(self, state: str) -> None:
        self._state = state
        self._write_status()

    def _write_status(self) -> None:
        if self.status_path is None:
            return
        try:
            self.status_path.parent.mkdir(parents=True, exist_ok=True)
            self.status_path.write_text(json.dumps({
                "pid": os.getpid(),
                "state": self._state,
                "stats": self._stats_snapshot(),
                "updated_at": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }), encoding="utf-8")
        except Exception:
            logger.debug("Consumer status write failed", exc_info=True)

    def close(self) -> None:
        if self._eval_log is not None:
            self._eval_log.close()

    def _log_eval(
        self,
        event_id: str | None,
        status: str,
        result: dict[str, Any] | None,
        started: float,
    ) -> None:
        if self._eval_log is None:
            return
        self._eval_log.write(eval_record(
            event_id=event_id or "",
            status=status,
            result=result,
            processing_time_ms=(time.perf_counter() - started) * 1000.0,
        ))

    @property
    def stop_requested(self) -> bool:
        return self._stop_event.is_set()

    def request_stop(self) -> None:
        self._stop_event.set()

    # -- per-message handling (unit-testable without a broker) --------------

    def _is_suspicious(self, result: dict[str, Any]) -> bool:
        if not result.get("available"):
            return False
        if result.get("is_attack"):
            return True
        if self.detection_threshold is not None:
            probability = result.get("attack_probability")
            if (
                probability is not None
                and float(probability) >= self.detection_threshold
            ):
                return True
        return False

    def handle_value(self, value: bytes | str) -> dict[str, Any]:
        """Process one raw Kafka message value. Never raises on bad input."""
        return self.handle_values([value])[0]

    def _decode_value(
        self, value: bytes | str
    ) -> tuple[NetworkEvent | None, dict[str, Any] | None]:
        try:
            payload = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
            self._stats["malformed"] += 1
            logger.warning("Malformed JSON message skipped: %s", exc)
            self._log_eval(None, "malformed", None, time.perf_counter())
            return None, {"status": "malformed", "reason": "invalid_json"}

        try:
            event = NetworkEvent.model_validate(payload)
        except ValidationError as exc:
            self._stats["malformed"] += 1
            logger.warning("Schema-invalid event skipped: %s", exc.errors()[:3])
            event_id = (
                str(payload.get("event_id"))
                if isinstance(payload, dict) and payload.get("event_id")
                else None
            )
            self._log_eval(event_id, "malformed", None, time.perf_counter())
            return None, {
                "status": "malformed",
                "reason": "schema_validation",
            }
        return event, None

    def handle_values(self, values: list[bytes | str]) -> list[dict[str, Any]]:
        """Handle an ordered group, batching model inference only."""
        if not values:
            return []

        self._stats["received"] += len(values)
        outcomes: list[dict[str, Any] | None] = [None] * len(values)
        decoded: list[tuple[int, NetworkEvent, float]] = []
        for index, value in enumerate(values):
            event, outcome = self._decode_value(value)
            if outcome is not None:
                outcomes[index] = outcome
            elif event is not None:
                decoded.append((index, event, time.perf_counter()))

        if not decoded:
            return [
                outcome or {"status": "error", "reason": "missing_outcome"}
                for outcome in outcomes
            ]

        detector_inputs = [
            event_to_detector_input(event) for _, event, _ in decoded
        ]
        predict_batch = getattr(self.detector, "predict_batch", None)
        prediction_errors: list[str | None] = [None] * len(decoded)
        if callable(predict_batch):
            try:
                results = predict_batch(detector_inputs)
                if len(results) != len(decoded):
                    raise RuntimeError(
                        "Detector returned a different number of batch results"
                    )
            except Exception as exc:
                logger.exception("Detector batch failed")
                results = [None] * len(decoded)
                prediction_errors = [str(exc)] * len(decoded)
        else:
            results = []
            for position, detector_input in enumerate(detector_inputs):
                try:
                    results.append(self.detector.predict(detector_input))
                except Exception as exc:
                    logger.exception("Detector failed during ordered batch")
                    results.append(None)
                    prediction_errors[position] = str(exc)

        failed = False
        for position, ((index, event, started), result) in enumerate(
            zip(decoded, results)
        ):
            if failed:
                outcomes[index] = {
                    "status": "blocked",
                    "event_id": event.event_id,
                    "reason": "earlier_event_failed",
                }
                self._log_eval(event.event_id, "blocked", None, started)
                continue
            if not isinstance(result, dict):
                self._stats["errors"] += 1
                self._log_eval(event.event_id, "error", None, started)
                outcomes[index] = {
                    "status": "error",
                    "event_id": event.event_id,
                    "reason": (
                        prediction_errors[position] or "detector_failed"
                    ),
                }
                failed = True
                continue
            outcome = self._handle_result(event, result, started)
            outcomes[index] = outcome
            failed = outcome["status"] == "error"

        return [
            outcome or {"status": "error", "reason": "missing_outcome"}
            for outcome in outcomes
        ]

    def _handle_result(
        self, event: NetworkEvent, result: dict[str, Any], started: float
    ) -> dict[str, Any]:
        self._stats["processed"] += 1
        if not result.get("available"):
            self._stats["skipped"] += 1
            logger.warning(
                "Event skipped by detector event_id=%s reason=%s",
                event.event_id, result.get("reason"),
            )
            self._log_eval(event.event_id, "skipped", result, started)
            return {
                "status": "skipped",
                "event_id": event.event_id,
                "reason": result.get("reason"),
            }

        self._stats["scored"] += 1
        if not self._is_suspicious(result):
            self._stats["benign"] += 1
            self._log_eval(event.event_id, "benign", result, started)
            return {"status": "benign", "event_id": event.event_id}

        model_flagged = bool(result.get("is_attack"))
        attack_type = (
            str(
                result.get("attack_family")
                or result.get("threat_class")
                or "UNKNOWN_ANOMALY"
            )
            if model_flagged
            else "SUSPICIOUS_THRESHOLD"
        )
        tenant_id = self._event_tenant(event)
        alert = DetectionAlert(
            alert_id=str(uuid.uuid4()),
            event_id=event.event_id,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            attack_type=attack_type,
            tenant_id=tenant_id,
            confidence=float(
                result.get("attack_probability")
                if result.get("attack_probability") is not None
                else result.get("confidence", 0.0)
            ),
            model_version=result.get("model_version"),
        )
        try:
            self._publish_alert(alert)
        except Exception as exc:
            self._stats["errors"] += 1
            logger.exception("Alert publish failed for event %s", event.event_id)
            self._log_eval(event.event_id, "error", result, started)
            return {
                "status": "error",
                "event_id": event.event_id,
                "reason": str(exc),
            }
        self._stats["alerts"] += 1
        self._log_eval(event.event_id, "alert", result, started)
        logger.info(
            json.dumps({
                "event": "alert_published",
                "alert_id": alert.alert_id,
                "event_id": event.event_id,
                "attack_type": alert.attack_type,
                "confidence": alert.confidence,
                "model_version": alert.model_version,
            })
        )
        return {"status": "alert", "alert": alert.model_dump()}

    @staticmethod
    def _event_tenant(event: NetworkEvent) -> str:
        from agents.tenancy import DEFAULT_TENANT, normalize_tenant

        raw = getattr(event, "tenant_id", None) or getattr(
            event, "tenantId", None)
        if raw is None:
            return DEFAULT_TENANT
        try:
            return normalize_tenant(str(raw)) or DEFAULT_TENANT
        except ValueError:
            return DEFAULT_TENANT

    def _publish_alert(self, alert: DetectionAlert) -> None:
        if self.alert_producer is None:
            raise RuntimeError("No alert producer configured")
        future = self.alert_producer.send(
            self.alert_topic,
            key=alert.src_ip.encode("utf-8"),
            value=alert.model_dump_json().encode("utf-8"),
        )
        if future is not None and hasattr(future, "get"):
            future.get(timeout=30)

    # -- broker loop ---------------------------------------------------------

    def kafka_consumer(self) -> Any:
        from kafka import KafkaConsumer
        from streaming.producer import kafka_client_options

        return KafkaConsumer(
            self.topic,
            bootstrap_servers=self.bootstrap,
            group_id=self.group_id,
            enable_auto_commit=False,
            auto_offset_reset=self.auto_offset_reset,
            value_deserializer=lambda raw: raw,
            key_deserializer=lambda raw: raw,
            **kafka_client_options(),
        )

    def kafka_alert_producer(self) -> Any:
        from streaming.producer import kafka_producer_client

        return kafka_producer_client(self.bootstrap)

    def _consume_records(self, consumer: Any) -> None:
        """Process ordered partition batches and commit contiguous prefixes."""
        self._set_state("polling")
        while not self.stop_requested:
            polled = consumer.poll(
                timeout_ms=1000, max_records=self.batch_size
            )
            if not polled:
                self._maybe_log_stats()
                continue
            for topic_partition, records in polled.items():
                for start in range(0, len(records), self.batch_size):
                    batch = records[start:start + self.batch_size]
                    outcomes = self.handle_values(
                        [record.value for record in batch]
                    )
                    commit_offset = None
                    failed_record = None
                    for record, outcome in zip(batch, outcomes):
                        if outcome.get("status") in {"error", "blocked"}:
                            failed_record = record
                            break
                        commit_offset = record.offset + 1
                    if commit_offset is not None:
                        from kafka.structs import OffsetAndMetadata

                        consumer.commit(offsets={
                            topic_partition: OffsetAndMetadata(
                                commit_offset, ""
                            )
                        })
                    self._maybe_log_stats()
                    if failed_record is not None:
                        raise _RecordHandlingError(
                            f"Partition {topic_partition} failed at offset "
                            f"{failed_record.offset}; retrying from last commit"
                        )

    def run(self, consumer: Any | None = None) -> dict[str, int]:
        """Consume until stopped, reconnecting on broker/selector failures.

        An injected ``consumer`` keeps the legacy single-pass semantics (used
        by tests and the Phase 6 benchmark); the owned path recreates the
        Kafka consumer after errors such as the kafka-python group-join
        ``Invalid file descriptor`` race.
        """
        if consumer is not None:
            try:
                self._consume_records(consumer)
            finally:
                try:
                    consumer.close()
                except Exception:
                    logger.debug("Consumer close failed", exc_info=True)
            return self._stats_snapshot()

        owns_producer = self.alert_producer is None
        heartbeat_stop = threading.Event()

        def _heartbeat() -> None:
            while not heartbeat_stop.wait(self.status_interval_seconds):
                self._write_status()

        heartbeat = threading.Thread(
            target=_heartbeat, name="detector-consumer-heartbeat", daemon=True)
        heartbeat.start()
        try:
            while not self.stop_requested:
                owned = None
                try:
                    if self.alert_producer is None:
                        self.alert_producer = self.kafka_alert_producer()
                    owned = self.kafka_consumer()
                    self._consume_records(owned)
                except Exception:
                    if self.stop_requested:
                        break
                    logger.exception(
                        "Detection consumer lost its Kafka connection; "
                        "reconnecting in %.1fs",
                        self.reconnect_backoff_seconds,
                    )
                    self._set_state("reconnecting")
                    self._stop_event.wait(self.reconnect_backoff_seconds)
                finally:
                    if owned is not None:
                        try:
                            owned.close()
                        except Exception:
                            logger.debug("Consumer close failed", exc_info=True)
            self._set_state("stopped")
        finally:
            heartbeat_stop.set()
            heartbeat.join(timeout=5)
        if owns_producer and self.alert_producer is not None:
            try:
                self.alert_producer.flush()
                self.alert_producer.close()
            except Exception:
                logger.debug("Alert producer close failed", exc_info=True)
        return dict(self._stats)

    def _maybe_log_stats(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_stats
        if elapsed < self.stats_interval_seconds:
            return
        current = self._stats_snapshot()
        logger.info(
            json.dumps({
                "event": "consumer_throughput",
                "topic": self.topic,
                "operating_point": (
                    "custom_threshold"
                    if self.detection_threshold is not None
                    else "high_precision"
                ),
                **current,
                "processed_per_second": round(
                    (current["processed"]
                     - self._last_reported_stats["processed"])
                    / elapsed,
                    2,
                ),
                "alerts_per_second": round(
                    (current["alerts"]
                     - self._last_reported_stats["alerts"])
                    / elapsed,
                    2,
                ),
            })
        )
        self._last_stats = now
        self._last_reported_stats = current
        self._write_status()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Consume network.events and publish alerts.detected"
    )
    parser.add_argument("--bootstrap", default=DEFAULT_BOOTSTRAP)
    parser.add_argument("--topic", default=DEFAULT_TOPIC)
    parser.add_argument("--alert-topic", default=DEFAULT_ALERT_TOPIC)
    parser.add_argument("--group-id", default=DEFAULT_GROUP_ID)
    parser.add_argument(
        "--auto-offset-reset", choices=["earliest", "latest"],
        default="earliest",
    )
    parser.add_argument("--model-path", type=Path, default=MODEL_PATH)
    parser.add_argument(
        "--threshold",
        type=float,
        default=None,
        help="Optional override: alert when attack_probability >= value",
    )
    parser.add_argument(
        "--batch-size", type=int, default=32,
        help="Maximum records per ordered inference batch",
    )
    parser.add_argument("--shadow-mode", action="store_true",
                        help="Score and log alerts without raising incidents")
    parser.add_argument("--dlq", type=Path, default=None,
                        help="Optional JSONL dead-letter queue path")
    parser.add_argument("--eval-log", type=Path, default=None,
                        help="Optional JSONL per-event evaluation log (opt-in; "
                             "no effect on scoring or alert decisions)")
    args = parser.parse_args(argv)

    import os

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    bootstrap = os.environ.get("KAFKA_BOOTSTRAP", args.bootstrap)
    detector = DetectorService(
        args.model_path,
        shadow_mode=args.shadow_mode,
        dlq_path=args.dlq,
    )
    consumer = DetectionConsumer(
        detector,
        topic=args.topic,
        alert_topic=args.alert_topic,
        bootstrap=bootstrap,
        group_id=args.group_id,
        auto_offset_reset=args.auto_offset_reset,
        detection_threshold=args.threshold,
        batch_size=args.batch_size,
        eval_log_path=args.eval_log,
        reconnect_backoff_seconds=float(os.environ.get(
            "DETECTOR_RECONNECT_BACKOFF_SECONDS", "5")),
        status_path=(
            Path(os.environ["DETECTOR_STATUS_PATH"])
            if os.environ.get("DETECTOR_STATUS_PATH")
            else ROOT / "data" / "state" / "detection_consumer.json"
        ),
    )

    def _handle(signum: int, _frame: Any) -> None:
        logger.info("Received signal %s; requesting graceful shutdown", signum)
        consumer.request_stop()

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)

    try:
        stats = consumer.run()
    except KeyboardInterrupt:
        stats = consumer._stats_snapshot()
    finally:
        consumer.close()
    logger.info("Consumer finished: %s", json.dumps(stats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
