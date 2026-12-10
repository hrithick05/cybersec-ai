from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector_service import DetectorService
from kafka import KafkaConsumer, KafkaProducer
from kafka.admin import KafkaAdminClient, NewTopic
from kafka.errors import TopicAlreadyExistsError
from streaming.detector_service import DetectionConsumer
from streaming.producer import iter_dataset_events

from phase6_measurement_utils import machine_metadata


class TimedDetectionConsumer(DetectionConsumer):
    def __init__(self, *args: Any, expected: int, input_producer: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.expected = expected
        self.input_producer = input_producer
        self.handler_started: list[float] = []
        self.handler_finished: list[float] = []
        self.results: list[dict[str, Any]] = []

    def handle_value(self, value: bytes | str) -> dict[str, Any]:
        started = time.perf_counter()
        result = super().handle_value(value)
        finished = time.perf_counter()
        self.handler_started.append(started)
        self.handler_finished.append(finished)
        self.results.append(result)
        if len(self.results) == self.expected:
            self.request_stop()
            self.input_producer.send(
                self.topic,
                key=b"phase6-stop",
                value=b"{}",
            ).get(timeout=10)
        return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Measure the production DetectionConsumer through Kafka."
    )
    parser.add_argument("--bootstrap", default="127.0.0.1:9092")
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data" / "TrafficLabelling")
    parser.add_argument(
        "--data-file",
        default="Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    )
    parser.add_argument("--events", type=int, default=500)
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--output", type=Path, default=ROOT / "results" / "phase6_consumer.json")
    args = parser.parse_args()
    if args.events < 2:
        parser.error("--events must be at least two")

    run_id = uuid.uuid4().hex[:12]
    input_topic = f"phase6-bench-{run_id}"
    output_topic = f"phase6-alerts-{run_id}"
    admin = KafkaAdminClient(
        bootstrap_servers=args.bootstrap,
        client_id=f"phase6-bench-{run_id}",
        request_timeout_ms=10_000,
    )
    topics_created = False
    consumers: list[Any] = []
    detector = None
    input_producer = None
    alert_producer = None
    worker_error: list[Exception] = []
    worker_done = threading.Event()
    worker_ready = threading.Event()
    bench: TimedDetectionConsumer | None = None
    worker: threading.Thread | None = None
    result: dict[str, Any] | None = None
    cleanup_errors: list[str] = []

    try:
        try:
            admin.create_topics([
                NewTopic(input_topic, num_partitions=1, replication_factor=1),
                NewTopic(output_topic, num_partitions=1, replication_factor=1),
            ])
        except TopicAlreadyExistsError:
            raise RuntimeError("Randomly generated benchmark topic already exists")
        topics_created = True
        detector = DetectorService()
        if not detector.health()["detector"].get("artifact_verified"):
            raise RuntimeError("Detector artifact failed verification")

        input_producer = KafkaProducer(
            bootstrap_servers=args.bootstrap,
            acks="all",
            key_serializer=None,
            value_serializer=None,
        )
        alert_producer = KafkaProducer(
            bootstrap_servers=args.bootstrap,
            acks="all",
            key_serializer=None,
            value_serializer=None,
        )
        bench = TimedDetectionConsumer(
            detector,
            alert_producer,
            topic=input_topic,
            alert_topic=output_topic,
            bootstrap=args.bootstrap,
            group_id=f"phase6-bench-{run_id}",
            expected=args.events,
            input_producer=input_producer,
        )

        def consume() -> None:
            local_consumer = None
            try:
                local_consumer = KafkaConsumer(
                    input_topic,
                    bootstrap_servers=args.bootstrap,
                    group_id=f"phase6-bench-{run_id}",
                    enable_auto_commit=False,
                    auto_offset_reset="earliest",
                    key_deserializer=lambda raw: raw,
                    value_deserializer=lambda raw: raw,
                )
                consumers.append(local_consumer)
                assignment_deadline = time.monotonic() + 15
                while (
                    not local_consumer.assignment()
                    and time.monotonic() < assignment_deadline
                ):
                    local_consumer.poll(timeout_ms=100)
                if not local_consumer.assignment():
                    raise TimeoutError(
                        "Kafka benchmark consumer did not get a partition assignment"
                    )
                worker_ready.set()
                bench.run(consumer=local_consumer)
            except Exception as exc:
                worker_error.append(exc)
            finally:
                worker_ready.set()
                worker_done.set()

        worker = threading.Thread(target=consume, name="phase6-kafka-consumer", daemon=True)
        worker.start()
        if not worker_ready.wait(15):
            raise TimeoutError("Kafka benchmark consumer initialization timed out")
        if worker_error:
            raise RuntimeError(f"Consumer thread failed: {type(worker_error[0]).__name__}")

        events = list(iter_dataset_events(
            args.data_dir,
            patterns=[args.data_file],
            max_events=args.events,
        ))
        if len(events) != args.events:
            raise RuntimeError(f"Dataset produced {len(events)} valid flows, expected {args.events}")
        for index, event in enumerate(events):
            event.event_id = str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"phase6:{args.seed}:{args.data_file}:{index}",
            ))

        publish_started = time.perf_counter()
        published_timestamps = []
        for event in events:
            metadata = input_producer.send(
                input_topic,
                key=event.src_ip.encode("utf-8"),
                value=event.model_dump_json().encode("utf-8"),
            ).get(timeout=15)
            published_timestamps.append(metadata.timestamp)
        input_producer.flush(timeout=15)

        deadline = time.monotonic() + args.timeout
        while not worker_done.wait(0.1) and time.monotonic() < deadline:
            if worker_error:
                break
        if not worker_done.is_set():
            bench.request_stop()
            input_producer.send(input_topic, key=b"phase6-stop", value=b"{}").get(timeout=10)
            worker.join(timeout=10)
            raise TimeoutError(
                f"Consumer handled {len(bench.results)}/{args.events} records before timeout"
            )
        if worker_error:
            raise RuntimeError(f"Consumer thread failed: {type(worker_error[0]).__name__}")
        if len(bench.results) != args.events:
            raise RuntimeError(f"Consumer handled {len(bench.results)}/{args.events} records")

        alert_producer.flush(timeout=15)
        handler_seconds = bench.handler_finished[-1] - bench.handler_started[0]
        total_seconds = time.perf_counter() - publish_started
        result = {
            "schema_version": 1,
            "machine": machine_metadata(),
            "dataset": args.data_file,
            "dataset_selection": f"first {args.events} valid CSV flows in source-file order",
            "seed": args.seed,
            "sample_size": args.events,
            "measurement": (
                "Same streaming.DetectionConsumer.run loop as production, including Kafka poll, "
                "schema validation, model scoring, per-record offset commit, and asynchronous "
                "Kafka alert publication; dedicated temporary input/output topics."
            ),
            "consumer_records_per_second": args.events / handler_seconds,
            "consumer_processing_seconds": handler_seconds,
            "publish_to_consumer_complete_seconds": total_seconds,
            "publish_to_complete_records_per_second": args.events / total_seconds,
            "per_record_handler_latency_ms": {
                "mean": sum(
                    (end - start) * 1000
                    for start, end in zip(bench.handler_started, bench.handler_finished)
                ) / args.events,
                "max": max(
                    (end - start) * 1000
                    for start, end in zip(bench.handler_started, bench.handler_finished)
                ),
            },
            "alerts_published": sum(row.get("status") == "alert" for row in bench.results),
            "detector_records_processed": len(bench.results),
            "record_concurrency": 1,
            "ordering": (
                "Consumer handles one record at a time; producer keys records by source IP, "
                "so Kafka partition order is preserved for each source."
            ),
            "topic_record_timestamps_present": all(value is not None for value in published_timestamps),
            "temporary_topics_deleted": False,
        }
    finally:
        if bench is not None:
            bench.request_stop()
        if worker is not None and worker.is_alive():
            if input_producer is not None and topics_created:
                try:
                    input_producer.send(input_topic, key=b"phase6-stop", value=b"{}").get(timeout=10)
                except Exception as exc:
                    cleanup_errors.append(
                        f"stop signal failed: {type(exc).__name__}: {exc}"
                    )
            worker.join(timeout=10)
        for client in (*consumers, input_producer, alert_producer):
            if client is not None:
                try:
                    client.close()
                except Exception as exc:
                    cleanup_errors.append(
                        f"{type(client).__name__}.close failed: {type(exc).__name__}: {exc}"
                    )
        if topics_created:
            try:
                admin.delete_topics([input_topic, output_topic], timeout_ms=10_000)
                if result is not None:
                    result["temporary_topics_deleted"] = True
            except Exception as exc:
                cleanup_errors.append(
                    f"temporary topic deletion failed: {type(exc).__name__}: {exc}"
                )
        try:
            admin.close()
        except Exception as exc:
            cleanup_errors.append(
                f"{type(admin).__name__}.close failed: {type(exc).__name__}: {exc}"
            )

    if cleanup_errors and result is not None:
        result["cleanup_errors"] = cleanup_errors
    elif cleanup_errors:
        print("Cleanup errors: " + "; ".join(cleanup_errors), file=sys.stderr)
    if result is None:
        raise RuntimeError("Benchmark did not produce a result")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
