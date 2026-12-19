"""Kafka consumer for Phase 3 connector topics (``events.<class>``).

Each message is the ingest envelope produced by the backend
(``{schema, event_class, tenant_id, received_at, raw}``). The consumer:

1. validates the envelope (malformed → DLQ),
2. parses ``raw`` into :class:`NormalizedEvent` objects (unparseable → DLQ),
3. routes each event through the mapping layer:
   - ``network_flow`` events carrying numeric ``features`` go to the ML
     flow detector; everything else — and any event lacking CICIDS
     features — goes to the stateful rule engine. The ML model is never
     fed fabricated features.
4. publishes :class:`DetectionAlert` records to ``alerts.detected`` with
   the tenant propagated from the envelope.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from connectors.normalized import NormalizedEvent
from connectors.parsers import ParseError, parse_event
from connectors.rules import AuthRuleEngine
from detector.dlq import JsonlDeadLetterQueue, NullDeadLetterQueue
from streaming.schemas import DetectionAlert

logger = logging.getLogger("connectors.service")

DEFAULT_TOPICS = (
    "events.network_flow",
    "events.auth_log",
    "events.firewall_alert",
    "events.endpoint_event",
    "events.server_log",
)
DEFAULT_ALERT_TOPIC = "alerts.detected"
DEFAULT_BOOTSTRAP = "localhost:9092"
DEFAULT_GROUP_ID = "aegismesh-connectors"

_TOPIC_TO_CLASS = {
    "events.network_flow": "network_flow",
    "events.auth_log": "auth_log",
    "events.firewall_alert": "firewall_alert",
    "events.endpoint_event": "endpoint_event",
    "events.server_log": "server_log",
}


class ConnectorConsumer:
    """Consumes ``events.*`` topics and emits ``alerts.detected``."""

    def __init__(
        self,
        *,
        flow_detector: Any | None = None,
        rule_engine: AuthRuleEngine | None = None,
        alert_producer: Any | None = None,
        topics: tuple[str, ...] | list[str] = DEFAULT_TOPICS,
        alert_topic: str = DEFAULT_ALERT_TOPIC,
        bootstrap: str = DEFAULT_BOOTSTRAP,
        group_id: str = DEFAULT_GROUP_ID,
        auto_offset_reset: str = "earliest",
        dlq_path: Path | None = None,
        stats_interval_seconds: float = 10.0,
        stop_event: threading.Event | None = None,
        reconnect_backoff_seconds: float = 5.0,
    ) -> None:
        if stats_interval_seconds <= 0:
            raise ValueError("stats_interval_seconds must be positive")
        if reconnect_backoff_seconds < 0:
            raise ValueError("reconnect_backoff_seconds must be non-negative")
        self.flow_detector = flow_detector
        self.rule_engine = rule_engine or AuthRuleEngine()
        self.alert_producer = alert_producer
        self.topics = list(topics)
        self.topic_to_class = {
            topic: _TOPIC_TO_CLASS.get(topic, topic.removeprefix("events."))
            for topic in self.topics
        }
        self.alert_topic = alert_topic
        self.bootstrap = bootstrap
        self.group_id = group_id
        self.auto_offset_reset = auto_offset_reset
        self.dlq = (
            JsonlDeadLetterQueue(dlq_path) if dlq_path is not None
            else NullDeadLetterQueue()
        )
        self.stats_interval_seconds = float(stats_interval_seconds)
        self.reconnect_backoff_seconds = float(reconnect_backoff_seconds)
        self._stop_event = stop_event or threading.Event()
        self._state = "idle"
        self._stats = {
            "processed": 0, "events": 0, "alerts": 0,
            "malformed": 0, "errors": 0, "skipped": 0,
        }
        self._last_stats = time.monotonic()

    # -- envelope handling -------------------------------------------------

    def _dlq(self, reason: str, value: Any, topic: str | None = None) -> None:
        try:
            self.dlq.publish({
                "reason": reason,
                "topic": topic,
                "value": value if isinstance(value, (dict, list, str)) else str(value),
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })
        except Exception:
            logger.exception("DLQ publish failed")

    def handle_value(
        self, value: bytes | str, *, topic: str | None = None
    ) -> dict[str, Any]:
        """Process one Kafka message. Never raises on bad input."""
        try:
            payload = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
            self._stats["malformed"] += 1
            self._dlq(f"invalid_json: {exc}", value, topic)
            return {"status": "malformed", "reason": "invalid_json"}
        if not isinstance(payload, dict):
            self._stats["malformed"] += 1
            self._dlq("envelope_not_object", payload, topic)
            return {"status": "malformed", "reason": "envelope_not_object"}

        event_class = payload.get("event_class")
        tenant_id = payload.get("tenant_id")
        raw = payload.get("raw")
        received_at = str(payload.get("received_at") or "")
        if (
            payload.get("schema") != "ingest.v1"
            or not isinstance(event_class, str)
            or not isinstance(tenant_id, str) or not tenant_id
            or raw is None
        ):
            self._stats["malformed"] += 1
            self._dlq("invalid_envelope", payload, topic)
            return {"status": "malformed", "reason": "invalid_envelope"}

        effective_class = (
            self.topic_to_class.get(topic, event_class)
            if topic else event_class
        )
        if effective_class != event_class:
            # Topic/class mismatch: trust the envelope class, log it.
            logger.warning(
                "event_class %s on topic %s; using envelope class",
                event_class, topic)

        try:
            events = parse_event(event_class, raw, fallback_ts=received_at)
        except ParseError as exc:
            self._stats["malformed"] += 1
            self._dlq(f"parse_error: {exc}", payload, topic)
            return {"status": "malformed", "reason": "parse_error",
                    "detail": str(exc)}

        self._stats["processed"] += 1
        self._stats["events"] += len(events)
        alerts_emitted = 0
        for event in events:
            event.tenant_id = tenant_id
            try:
                alerts_emitted += self._evaluate(event, tenant_id)
            except Exception:
                self._stats["errors"] += 1
                logger.exception(
                    "Rule evaluation failed tenant=%s event=%s",
                    tenant_id, event.event_id)
        return {
            "status": "ok",
            "events": len(events),
            "alerts": alerts_emitted,
        }

    # -- mapping layer ------------------------------------------------------

    def _evaluate(self, event: NormalizedEvent, tenant: str) -> int:
        """Route one normalized event to ML flow detector or rule engine."""
        emitted = 0
        features = event.data.get("features")
        has_cicids_features = (
            event.event_type == "network_flow"
            and isinstance(features, dict) and bool(features)
        )
        if has_cicids_features and self.flow_detector is not None:
            result = self.flow_detector.predict(self._flow_input(event))
            if result.get("available") and (
                result.get("is_attack")
                or result.get("is_attack_high_recall")
            ):
                self._emit_ml_alert(event, tenant, result)
                emitted += 1
        elif event.event_type == "network_flow" and self.flow_detector is not None:
            # Explicit mapping-layer guarantee: flow events without CICIDS
            # features are scored by rules only — never fabricated features.
            self._stats["skipped"] += 1
        # Rule engine sees every normalized event (it self-filters by class).
        for signal in self.rule_engine.evaluate(tenant, event):
            self._emit_rule_alert(event, tenant, signal)
            emitted += 1
        return emitted

    @staticmethod
    def _flow_input(event: NormalizedEvent) -> dict[str, Any]:
        return {
            "correlation_id": event.event_id,
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "src_ip": event.src.ip or "0.0.0.0",
            "dst_ip": event.dst.ip or "0.0.0.0",
            "src_port": event.src.port,
            "dst_port": event.dst.port,
            "protocol": event.protocol,
            "features": dict(event.data.get("features") or {}),
        }

    # -- alert emission -----------------------------------------------------

    def _base_alert(self, event: NormalizedEvent, tenant: str,
                    attack_type: str, confidence: float,
                    model_version: str | None) -> DetectionAlert:
        return DetectionAlert(
            alert_id=str(uuid.uuid4()),
            event_id=event.event_id,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            src_ip=event.src.ip or event.src.host or "0.0.0.0",
            dst_ip=event.dst.ip or event.dst.host or "0.0.0.0",
            attack_type=attack_type,
            confidence=confidence,
            model_version=model_version,
            tenant_id=tenant,
            event_class=event.event_type,
            detector="connector",
        )

    def _emit_ml_alert(self, event: NormalizedEvent, tenant: str,
                       result: dict[str, Any]) -> None:
        attack_type = str(
            result.get("attack_family")
            or result.get("threat_class")
            or "UNKNOWN_ANOMALY"
        )
        alert = self._base_alert(
            event, tenant, attack_type,
            float(result.get("attack_probability")
                  or result.get("confidence") or 0.0),
            result.get("model_version"))
        self._publish(alert)
        self._stats["alerts"] += 1

    def _emit_rule_alert(self, event: NormalizedEvent, tenant: str,
                         signal: dict[str, Any]) -> None:
        alert = self._base_alert(
            event, tenant,
            str(signal.get("alert_type") or signal.get("threat_class")
                or "SECURITY_RULE"),
            float(signal.get("confidence") or 0.7),
            f"rule:{signal.get('rule_id')}")
        # Extra context rides along via DetectionAlert's extra=allow.
        payload = alert.model_dump()
        payload["rule_id"] = signal.get("rule_id")
        payload["threat_class"] = signal.get("threat_class")
        payload["attack_ids"] = signal.get("attack_ids")
        payload["evidence"] = signal.get("evidence")
        payload["matched"] = signal.get("matched")
        if self.alert_producer is None:
            raise RuntimeError("No alert producer configured")
        self.alert_producer.send(
            self.alert_topic,
            key=alert.src_ip.encode("utf-8"),
            value=json.dumps(payload).encode("utf-8"),
        )
        self._stats["alerts"] += 1
        logger.info(json.dumps({
            "event": "connector_alert",
            "alert_id": alert.alert_id,
            "tenant_id": tenant,
            "rule_id": signal.get("rule_id"),
            "event_class": event.event_type,
            "attack_type": alert.attack_type,
        }))

    def _publish(self, alert: DetectionAlert) -> None:
        if self.alert_producer is None:
            raise RuntimeError("No alert producer configured")
        self.alert_producer.send(
            self.alert_topic,
            key=alert.src_ip.encode("utf-8"),
            value=alert.model_dump_json().encode("utf-8"),
        )
        logger.info(json.dumps({
            "event": "connector_alert",
            "alert_id": alert.alert_id,
            "tenant_id": alert.tenant_id,
            "event_class": alert.event_class,
            "attack_type": alert.attack_type,
        }))

    # -- broker loop ---------------------------------------------------------

    def kafka_consumer(self) -> Any:
        from kafka import KafkaConsumer
        from streaming.producer import kafka_client_options

        return KafkaConsumer(
            *self.topics,
            bootstrap_servers=self.bootstrap,
            group_id=self.group_id,
            enable_auto_commit=False,
            auto_offset_reset=self.auto_offset_reset,
            value_deserializer=lambda raw: raw,
            **kafka_client_options(),
        )

    def kafka_alert_producer(self) -> Any:
        from streaming.producer import kafka_producer_client

        return kafka_producer_client(self.bootstrap)

    @property
    def stop_requested(self) -> bool:
        return self._stop_event.is_set()

    @property
    def state(self) -> str:
        return self._state

    @property
    def running(self) -> bool:
        return self._state in {"polling", "reconnecting"}

    def request_stop(self) -> None:
        self._stop_event.set()

    def _consume_records(self, consumer: Any) -> None:
        """Poll and process records until stopped.

        Broker/selector errors (e.g. the kafka-python group-join
        ``Invalid file descriptor`` race) propagate so :meth:`run` can
        reconnect with a fresh consumer.
        """
        self._state = "polling"
        poll = getattr(consumer, "poll", None)
        if poll is not None:
            # Poll loop (rather than the record iterator) so request_stop
            # is honored within one poll timeout even when idle.
            while not self.stop_requested:
                records = poll(timeout_ms=1000) or {}
                fetched = False
                for _tp, messages in records.items():
                    for record in messages:
                        fetched = True
                        try:
                            self.handle_value(
                                record.value,
                                topic=getattr(record, "topic", None))
                        except Exception:
                            self._stats["errors"] += 1
                            logger.exception(
                                "Unhandled connector error")
                if fetched:
                    try:
                        consumer.commit()
                    except Exception:
                        logger.exception(
                            "Offset commit failed; will retry")
                self._maybe_log_stats()
        else:
            for record in consumer:
                if self.stop_requested:
                    break
                try:
                    topic = getattr(record, "topic", None)
                    self.handle_value(record.value, topic=topic)
                except Exception:
                    self._stats["errors"] += 1
                    logger.exception("Unhandled connector error")
                try:
                    consumer.commit()
                except Exception:
                    logger.exception("Offset commit failed; will retry")
                self._maybe_log_stats()

    def _close_quietly(self, client: Any, what: str) -> None:
        try:
            client.close()
        except Exception:
            logger.debug("%s close failed", what, exc_info=True)

    def run(self, consumer: Any | None = None) -> dict[str, int]:
        if consumer is not None:
            try:
                self._consume_records(consumer)
            finally:
                self._close_quietly(consumer, "Consumer")
            return dict(self._stats)

        owns_producer = self.alert_producer is None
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
                        "Connector consumer lost its Kafka connection; "
                        "reconnecting in %.1fs",
                        self.reconnect_backoff_seconds,
                    )
                    self._state = "reconnecting"
                    self._stop_event.wait(self.reconnect_backoff_seconds)
                finally:
                    if owned is not None:
                        self._close_quietly(owned, "Consumer")
            self._state = "stopped"
        finally:
            if owns_producer and self.alert_producer is not None:
                try:
                    self.alert_producer.flush()
                    self.alert_producer.close()
                except Exception:
                    logger.debug("Alert producer close failed", exc_info=True)
        return dict(self._stats)

    def _maybe_log_stats(self) -> None:
        now = time.monotonic()
        if now - self._last_stats < self.stats_interval_seconds:
            return
        logger.info(json.dumps({
            "event": "connector_throughput",
            "topics": self.topics,
            **self._stats,
        }))
        self._last_stats = now
