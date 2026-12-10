"""Phase 3 live acceptance: connector consumer -> alerts.detected -> backend.

Run with the ai-service environment (kafka-python + repo on sys.path):

    python scripts/connector_e2e.py [--bootstrap localhost:9092] [--tenant default]

Produces ingest.v1 envelopes onto ``events.auth_log`` (a brute-force burst
that must alert, plus malformed payloads that must hit the DLQ), runs the
real ``ConnectorConsumer`` briefly, then prints the stats and DLQ tail.
Requires Kafka and the Spring backend (alerts.detected consumer) running.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import threading
import time
from pathlib import Path

AI_SERVICE = Path(__file__).resolve().parent.parent / "ai-service"
sys.path.insert(0, str(AI_SERVICE))

from kafka import KafkaProducer  # noqa: E402

from connectors.service import ConnectorConsumer  # noqa: E402

DLQ_PATH = AI_SERVICE / "data" / "dlq" / "connector_e2e.jsonl"


def envelope(event_class: str, raw: str, tenant: str) -> bytes:
    return json.dumps({
        "schema": "ingest.v1",
        "event_class": event_class,
        "tenant_id": tenant,
        "received_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "raw": raw,
    }).encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bootstrap", default="localhost:9092")
    parser.add_argument("--tenant", default="default")
    parser.add_argument("--src-ip", default="8.8.8.8")
    parser.add_argument("--dlq-path", type=Path, default=DLQ_PATH)
    parser.add_argument("--wait", type=float, default=300.0,
                        help="max seconds to wait for the consumer to process")
    args = parser.parse_args()

    src_ip = str(ipaddress.ip_address(args.src_ip))
    if not ipaddress.ip_address(src_ip).is_global:
        raise ValueError("--src-ip must be a public IP address")
    dlq_path = args.dlq_path.resolve()
    dlq_path.parent.mkdir(parents=True, exist_ok=True)
    if dlq_path.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing connector DLQ: {dlq_path}"
        )

    consumer = ConnectorConsumer(
        flow_detector=None,  # auth_log path never touches the ML detector
        dlq_path=dlq_path,
        stats_interval_seconds=2.0,
    )

    producer = KafkaProducer(
        bootstrap_servers=args.bootstrap,
        api_version=(3, 9, 1),
        api_version_auto_timeout_ms=15000,
        request_timeout_ms=30000,
        acks="all",
    )
    # The consumer's alert producer and broker consumer get the same explicit
    # api_version so slow metadata probes don't kill the run.
    from kafka import KafkaConsumer
    consumer.alert_producer = producer
    kafka_consumer = KafkaConsumer(
        *consumer.topics,
        bootstrap_servers=args.bootstrap,
        group_id=f"aegismesh-connectors-e2e-{int(time.time())}",
        enable_auto_commit=False,
        auto_offset_reset="earliest",
        api_version=(3, 9, 1),
        api_version_auto_timeout_ms=15000,
        request_timeout_ms=30000,
        value_deserializer=lambda raw: raw,
    )
    thread = threading.Thread(
        target=lambda: consumer.run(consumer=kafka_consumer),
        name="e2e-connector", daemon=True)
    thread.start()
    time.sleep(2.0)  # let the consumer start polling; group join is slow
    burst = "\n".join(
        f"Dec  9 01:00:0{i} web-01 sshd[100]: Failed password for invalid "
        f"user admin from {src_ip} port 4100{i} ssh2"
        for i in range(6)
    )
    producer.send(
        "events.auth_log", key=args.tenant.encode(),
        value=envelope("auth_log", burst, args.tenant))
    producer.send(
        "events.auth_log", key=args.tenant.encode(),
        value=b"this is not json")
    producer.send(
        "events.auth_log", key=args.tenant.encode(),
        value=envelope("auth_log", "### not a parseable log line ###",
                       args.tenant))
    producer.flush()
    print(f"produced: 1 brute-force burst + 2 malformed -> events.auth_log "
          f"(tenant={args.tenant}, src={src_ip})")

    # The local broker can take minutes to finish consumer-group coordination;
    # wait until the messages are processed (or --wait elapses).
    deadline = time.monotonic() + args.wait
    while time.monotonic() < deadline:
        stats = dict(consumer._stats)
        if stats["processed"] >= 3 and stats["malformed"] >= 2:
            break
        if not thread.is_alive():
            break
        time.sleep(5)
    consumer.request_stop()
    thread.join(timeout=15)
    producer.flush(timeout=10)
    stats = dict(consumer._stats)
    print("consumer stats:", json.dumps(stats, sort_keys=True))

    dlq_lines = dlq_path.read_text(encoding="utf-8").splitlines() \
        if dlq_path.exists() else []
    print(f"dlq entries: {len(dlq_lines)}")
    for line in dlq_lines:
        print("  dlq:", line[:200])

    ok = (
        stats["alerts"] >= 1
        and stats["malformed"] >= 2
        and len(dlq_lines) >= 2
    )
    print("E2E", "PASS" if ok else "FAIL",
          "- check backend /api/incidents for a new incident "
          f"with src_ip {src_ip}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
