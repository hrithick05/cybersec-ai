from __future__ import annotations

import json
import logging
import os
import threading
from typing import Any

from agents.investigation import InvestigationRunner
from agents.logging_config import incident_log_context

logger = logging.getLogger(__name__)


class InvalidIncidentEvent(ValueError):
    pass


class IncidentInvestigationConsumer:
    def __init__(
        self,
        runner: InvestigationRunner,
        *,
        bootstrap: str,
        topic: str = "incidents.created",
        group_id: str = "aegismesh-investigator",
        max_retries: int | None = None,
        retry_backoff_seconds: float | None = None,
    ) -> None:
        self.runner = runner
        self.bootstrap = bootstrap
        self.topic = topic
        self.group_id = group_id
        self.max_retries = (
            int(os.getenv("AI_KAFKA_RETRY_ATTEMPTS", "3"))
            if max_retries is None
            else max_retries
        )
        self.retry_backoff_seconds = (
            float(os.getenv("AI_KAFKA_RETRY_BACKOFF_SECONDS", "1"))
            if retry_backoff_seconds is None
            else retry_backoff_seconds
        )
        if self.max_retries < 0 or self.retry_backoff_seconds < 0:
            raise ValueError("Kafka retry settings must be non-negative")

    def handle_value(self, value: bytes | str) -> dict[str, Any]:
        try:
            event = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as ex:
            raise InvalidIncidentEvent("Incident event is not valid JSON") from ex
        if not isinstance(event, dict):
            raise InvalidIncidentEvent("Incident event must be a JSON object")
        raw_id = event.get("id")
        if isinstance(raw_id, int) and not isinstance(raw_id, bool):
            incident_id = raw_id
        elif isinstance(raw_id, str) and raw_id.isdecimal():
            incident_id = int(raw_id)
        else:
            raise InvalidIncidentEvent(
                "Incident event must include a numeric id"
            )
        if incident_id <= 0:
            raise InvalidIncidentEvent("Incident event id must be positive")
        return self.runner.run(incident_id, tenant_id=self._event_tenant(event))

    @staticmethod
    def _event_tenant(event: dict[str, Any]) -> str:
        from agents.tenancy import DEFAULT_TENANT, normalize_tenant

        raw = event.get("tenant_id", event.get("tenantId"))
        if raw is None:
            return DEFAULT_TENANT
        try:
            return normalize_tenant(raw) or DEFAULT_TENANT
        except ValueError as ex:
            raise InvalidIncidentEvent(f"Incident event has invalid tenant: {ex}") from ex

    def process_record(self, record: Any, producer: Any, stop_event: threading.Event) -> bool:
        incident_id = self._peek_incident_id(record.value)
        with incident_log_context(incident_id):
            for attempt in range(self.max_retries + 1):
                try:
                    self.handle_value(record.value)
                    return True
                except InvalidIncidentEvent as ex:
                    self._send_to_dlq(producer, record, ex)
                    return True
                except Exception as ex:
                    logger.exception(
                        "Incident investigation attempt %s/%s failed for %s:%s offset %s",
                        attempt + 1,
                        self.max_retries + 1,
                        record.topic,
                        record.partition,
                        record.offset,
                    )
                    if attempt == self.max_retries:
                        self._send_to_dlq(producer, record, ex)
                        return True
                    if stop_event.wait(
                        min(self.retry_backoff_seconds * (2**attempt), 30.0)
                    ):
                        return False
        return False

    @staticmethod
    def _peek_incident_id(value: bytes | str) -> int | None:
        try:
            event = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
            return None
        raw_id = event.get("id") if isinstance(event, dict) else None
        if isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id > 0:
            return raw_id
        if isinstance(raw_id, str) and raw_id.isdecimal() and int(raw_id) > 0:
            return int(raw_id)
        return None

    @staticmethod
    def _send_to_dlq(producer: Any, record: Any, error: Exception) -> None:
        headers = list(record.headers or [])
        headers.append(("error_type", type(error).__name__.encode("utf-8")))
        producer.send(
            f"{record.topic}.dlq",
            key=record.key,
            value=record.value,
            headers=headers,
        ).get(timeout=10)
        logger.error(
            "Sent failed Kafka message to dead-letter topic %s.dlq at partition %s offset %s (%s)",
            record.topic,
            record.partition,
            record.offset,
            type(error).__name__,
        )

    def run(self, stop_event: threading.Event) -> None:
        from kafka import KafkaConsumer, KafkaProducer, TopicPartition
        from kafka.errors import KafkaError
        from streaming.producer import kafka_client_options

        client_options = kafka_client_options()
        while not stop_event.is_set():
            consumer = None
            producer = None
            try:
                consumer = KafkaConsumer(
                    self.topic,
                    bootstrap_servers=self.bootstrap,
                    group_id=self.group_id,
                    enable_auto_commit=False,
                    auto_offset_reset="earliest",
                    value_deserializer=lambda raw: raw,
                    max_poll_records=1,
                    **client_options,
                )
                producer = KafkaProducer(
                    bootstrap_servers=self.bootstrap,
                    **client_options,
                )
                while not stop_event.is_set():
                    records = consumer.poll(timeout_ms=1_000, max_records=1)
                    for batch in records.values():
                        for record in batch:
                            handled = self.process_record(record, producer, stop_event)
                            if handled:
                                consumer.commit()
                            else:
                                consumer.seek(
                                    TopicPartition(record.topic, record.partition),
                                    record.offset,
                                )
                                break
            except KafkaError:
                if not stop_event.is_set():
                    logger.exception(
                        "Could not consume %s from %s; retrying",
                        self.topic, self.bootstrap,
                    )
                    stop_event.wait(5)
            except Exception:
                if not stop_event.is_set():
                    logger.exception(
                        "Unexpected failure consuming %s from %s; reconnecting",
                        self.topic, self.bootstrap,
                    )
                    stop_event.wait(5)
            finally:
                if consumer is not None:
                    try:
                        consumer.close()
                    except KafkaError:
                        logger.exception("Kafka consumer close failed")
                if producer is not None:
                    try:
                        producer.close(timeout=10)
                    except KafkaError:
                        logger.exception("Kafka producer close failed")
