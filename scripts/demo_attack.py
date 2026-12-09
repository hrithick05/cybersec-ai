"""Publish a small simulated port-scan then SSH brute-force alert sequence."""

from __future__ import annotations

import argparse
import json
import logging
import time
import uuid
from datetime import datetime, timezone

from kafka import KafkaProducer


def build_alert(src_ip: str, dst_ip: str, attack_type: str, confidence: float) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat()
    return {
        "alert_id": str(uuid.uuid4()),
        "event_id": str(uuid.uuid4()),
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "attack_type": attack_type,
        "confidence": confidence,
        "model_version": "demo-simulated",
        "tenant_id": "default",
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Send a simulated port scan followed by SSH brute force"
    )
    parser.add_argument("--bootstrap", default="127.0.0.1:9092")
    parser.add_argument("--topic", default="alerts.detected")
    parser.add_argument("--source-ip", default="45.155.204.10")
    parser.add_argument("--destination-ip", default="10.0.0.20")
    parser.add_argument("--burst-count", type=int, default=3)
    parser.add_argument("--delay-seconds", type=float, default=0.25)
    args = parser.parse_args()
    if args.burst_count < 1:
        parser.error("--burst-count must be at least 1")
    if args.delay_seconds < 0:
        parser.error("--delay-seconds cannot be negative")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    producer = KafkaProducer(
        bootstrap_servers=args.bootstrap,
        acks="all",
        key_serializer=lambda key: key.encode("utf-8"),
        value_serializer=lambda value: json.dumps(value).encode("utf-8"),
    )
    try:
        sequence = [
            ("PORT_SCAN", 0.96),
            ("SSH_BRUTE_FORCE", 0.98),
        ]
        for attack_type, confidence in sequence:
            for index in range(args.burst_count):
                alert = build_alert(
                    args.source_ip,
                    args.destination_ip,
                    attack_type,
                    confidence,
                )
                producer.send(args.topic, key=args.source_ip, value=alert)
                logging.info(
                    "published %s alert %s/%s from %s",
                    attack_type,
                    index + 1,
                    args.burst_count,
                    args.source_ip,
                )
                if args.delay_seconds:
                    time.sleep(args.delay_seconds)
        producer.flush()
    finally:
        producer.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
