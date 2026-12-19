from __future__ import annotations

import json
import os
from typing import Any


def publish_action_proposal(event: dict[str, Any]) -> None:
    from kafka import KafkaProducer
    from streaming.producer import kafka_client_options

    bootstrap = os.getenv(
        "KAFKA_BOOTSTRAP_SERVERS",
        os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"),
    )
    topic = os.getenv("KAFKA_ACTION_PROPOSED_TOPIC", "actions.proposed")
    producer = KafkaProducer(
        bootstrap_servers=bootstrap,
        key_serializer=lambda value: value.encode("utf-8"),
        value_serializer=lambda value: json.dumps(value).encode("utf-8"),
        request_timeout_ms=10_000,
        max_block_ms=10_000,
        **kafka_client_options(),
    )
    try:
        proposal_id = event.get("proposalId")
        if not isinstance(proposal_id, str) or not proposal_id:
            raise ValueError("Action proposal requires a proposalId")
        producer.send(topic, key=proposal_id, value=event).get(timeout=10)
        producer.flush(timeout=10)
    finally:
        producer.close(timeout=10)
