"""Phase 4 streaming tests: schemas, producer conversion, and the Kafka
detection consumer with mocked broker clients (no live Kafka required)."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest
from kafka.structs import TopicPartition
from pydantic import ValidationError
from streaming.detector_service import DetectionConsumer
from streaming.producer import (
    EventProducer,
    iter_csv_events,
    row_to_event,
)
from streaming.schemas import (
    DetectionAlert,
    NetworkEvent,
    event_to_detector_input,
)

# -- helpers -----------------------------------------------------------------

CSV_HEADER = (
    "Flow ID, Source IP, Source Port, Destination IP, Destination Port, "
    "Protocol, Timestamp, Flow Duration, Total Fwd Packets, "
    "Total Backward Packets, Total Length of Fwd Packets, "
    "Total Length of Bwd Packets, SYN Flag Count, ACK Flag Count, "
    "RST Flag Count, Label"
)
CSV_ROW_BENIGN = (
    "flow-1,192.168.1.10,49188,93.184.216.34,80,6,"
    "03/07/2017 08:55:58,120000,4,2,800,300,1,1,0,BENIGN"
)
CSV_ROW_ATTACK = (
    "flow-2,10.0.0.5,4444,172.16.0.9,22,6,"
    "03/07/2017 08:56:01,5000,60,1,60000,40,1,0,2,DoS Hulk"
)


class FakeProducer:
    """Records send() calls; optionally fails on demand."""

    def __init__(self, fail_times: int = 0) -> None:
        self.sent: list[dict] = []
        self.flushed = 0
        self.closed = False
        self._fail_times = fail_times

    def send(self, topic, key=None, value=None):
        if self._fail_times > 0:
            self._fail_times -= 1
            raise ConnectionError("broker unavailable")
        self.sent.append({"topic": topic, "key": key, "value": value})

    def flush(self):
        self.flushed += 1

    def close(self):
        self.closed = True


class FakeDetector:
    """Returns a canned detector result and records its inputs."""

    def __init__(self, result: dict | None = None) -> None:
        self.result = result or {
            "available": True,
            "is_attack": False,
            "is_attack_high_recall": False,
            "attack_probability": 0.01,
            "attack_family": None,
            "threat_class": "benign",
            "confidence": 0.99,
            "model_version": "test-model",
        }
        self.seen: list[dict] = []

    def predict(self, event: dict) -> dict:
        self.seen.append(event)
        return dict(self.result)


class FakeConsumer:
    """Poll-based stand-in for kafka.KafkaConsumer."""

    def __init__(self, values: list[bytes]) -> None:
        self._records = [
            type("R", (), {"value": value, "key": None, "topic": "t",
                           "partition": 0, "offset": i})()
            for i, value in enumerate(values)
        ]
        self.commits: list[dict] = []
        self.closed = False
        self._polled = False
        self.on_empty = None

    def poll(self, timeout_ms=0, max_records=None):
        if self._polled:
            if self.on_empty is not None:
                self.on_empty()
            return {}
        self._polled = True
        records = self._records[:max_records]
        self._records = self._records[len(records):]
        return {TopicPartition("t", 0): records} if records else {}

    def commit(self, offsets=None):
        self.commits.append(offsets or {})

    def close(self):
        self.closed = True


def _valid_event_payload(**overrides) -> dict:
    payload = {
        "event_id": "evt-1",
        "timestamp": "2017-07-03T08:55:58+00:00",
        "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34",
        "src_port": 49188,
        "dst_port": 80,
        "protocol": 6,
        "features": {"Flow Duration": 120000.0, "Total Fwd Packets": 4.0},
    }
    payload.update(overrides)
    return payload


# -- schemas -----------------------------------------------------------------

def test_network_event_schema_accepts_valid_payload():
    event = NetworkEvent.model_validate(_valid_event_payload())
    assert event.event_id == "evt-1"
    assert event.features["Flow Duration"] == 120000.0


@pytest.mark.parametrize(("protocol", "expected"), [(0.0, 0), (6.0, 6), (17.0, 17)])
def test_network_event_normalizes_integer_valued_float_protocol(protocol, expected):
    event = NetworkEvent.model_validate(_valid_event_payload(protocol=protocol))
    assert event.protocol == expected


def test_network_event_rejects_non_integer_float_protocol():
    with pytest.raises(ValidationError):
        NetworkEvent.model_validate(_valid_event_payload(protocol=6.5))


def test_network_event_schema_rejects_missing_required_fields():
    payload = _valid_event_payload()
    del payload["src_ip"]
    with pytest.raises(ValidationError):
        NetworkEvent.model_validate(payload)


def test_detection_alert_schema():
    alert = DetectionAlert(
        alert_id="a1", event_id="e1", timestamp="2026-01-01T00:00:00Z",
        src_ip="10.0.0.1", dst_ip="10.0.0.2", attack_type="DoS/DDoS",
        confidence=0.87, model_version="abc", tenant_id="default",
    )
    assert alert.attack_type == "DoS/DDoS"


def test_detection_alert_tenant_contract_is_required():
    contract_path = Path(__file__).resolve().parents[2] / "contracts" / "detection-alert.schema.json"
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    alert_schema = DetectionAlert.model_json_schema()
    required = set(contract["required"])

    assert "tenant_id" in required
    assert required <= set(alert_schema["required"])
    assert contract["properties"]["tenant_id"]["type"] == "string"
    with pytest.raises(ValidationError):
        DetectionAlert.model_validate({
            "alert_id": "a1",
            "event_id": "e1",
            "timestamp": "2026-01-01T00:00:00Z",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "attack_type": "DoS/DDoS",
            "confidence": 0.87,
        })


def test_event_to_detector_input_maps_metadata_and_features():
    event = NetworkEvent.model_validate(_valid_event_payload())
    detector_input = event_to_detector_input(event)
    assert detector_input["correlation_id"] == "evt-1"
    assert detector_input["src_ip"] == "192.168.1.10"
    assert detector_input["dst_port"] == 80
    assert detector_input["features"]["Total Fwd Packets"] == 4.0


# -- producer ---------------------------------------------------------------

def _write_csv(path: Path, *rows: str) -> Path:
    path.write_text("\n".join([CSV_HEADER, *rows]) + "\n", encoding="utf-8")
    return path


def test_row_to_event_uses_real_ips_and_strips_label():
    row = dict(zip(CSV_HEADER.split(", "), CSV_ROW_BENIGN.split(",")))
    # zip keys have no spaces after split(", ") for first col only; rebuild
    # robustly from the header list instead.
    columns = [c.strip() for c in CSV_HEADER.split(",")]
    row = dict(zip(columns, CSV_ROW_BENIGN.split(",")))
    event = row_to_event(row, capture_file="test.csv", row_index=0)
    assert event is not None
    assert event.src_ip == "192.168.1.10"
    assert event.dst_ip == "93.184.216.34"
    assert event.dst_port == 80
    assert event.protocol == 6
    assert event.timestamp.startswith("2017-07-03")
    assert "Label" not in event.features
    assert "Source IP" not in event.features
    assert event.features["Flow Duration"] == 120000.0


def test_row_to_event_keeps_demo_label_out_of_detector_input():
    columns = [c.strip() for c in CSV_HEADER.split(",")]
    row = dict(zip(columns, CSV_ROW_BENIGN.split(",")))
    event = row_to_event(
        row,
        capture_file="test.csv",
        row_index=0,
        demo_label="demo: not evidence of performance",
    )
    assert event is not None
    assert event.demo_label == "demo: not evidence of performance"
    assert "demo_label" not in event_to_detector_input(event)


def test_row_to_event_synthetic_ip_when_missing():
    columns = [c.strip() for c in CSV_HEADER.split(",")]
    values = CSV_ROW_ATTACK.split(",")
    record = dict(zip(columns, values))
    record["Source IP"] = ""
    record["Destination IP"] = "nan"
    event = row_to_event(record, capture_file="t.csv", row_index=3)
    assert event is not None
    assert event.src_ip.startswith("10.")
    assert event.dst_ip.startswith("10.")


def test_row_to_event_returns_none_without_features():
    event = row_to_event({"Flow ID": "x", "Label": "BENIGN"})
    assert event is None


def test_iter_csv_events_reads_rows_in_order(tmp_path):
    csv_path = _write_csv(tmp_path / "capture.csv", CSV_ROW_BENIGN, CSV_ROW_ATTACK)
    events = list(iter_csv_events(csv_path, chunk_size=1))
    assert len(events) == 2
    assert events[0].src_ip == "192.168.1.10"
    assert events[1].src_ip == "10.0.0.5"
    for event in events:
        NetworkEvent.model_validate(event.model_dump())


def test_iter_csv_events_attack_ratio_samples_without_reordering(tmp_path):
    rows = [CSV_ROW_BENIGN] * 8 + [CSV_ROW_ATTACK] + [CSV_ROW_BENIGN]
    csv_path = _write_csv(tmp_path / "capture.csv", *rows)

    events = list(iter_csv_events(
        csv_path, chunk_size=3, attack_ratio=0.5
    ))

    assert len(events) == 2
    assert [event.src_ip for event in events] == [
        "192.168.1.10",
        "10.0.0.5",
    ]
    assert all("Label" not in event.features for event in events)


def test_iter_csv_events_rejects_invalid_attack_ratio(tmp_path):
    csv_path = _write_csv(tmp_path / "capture.csv", CSV_ROW_BENIGN)

    with pytest.raises(ValueError, match="attack_ratio"):
        list(iter_csv_events(csv_path, attack_ratio=0))


def test_event_producer_sends_keyed_json_and_counts(tmp_path):
    csv_path = _write_csv(tmp_path / "capture.csv", CSV_ROW_BENIGN, CSV_ROW_ATTACK)
    client = FakeProducer(fail_times=1)
    producer = EventProducer(
        client, topic="network.events", events_per_second=0,
        stats_interval_seconds=999.0, flush_every=1,
    )
    stats = producer.produce(iter_csv_events(csv_path, chunk_size=10))
    assert stats["sent"] == 1
    assert stats["failed"] == 1
    assert client.flushed >= 1
    sent = client.sent[0]
    assert sent["topic"] == "network.events"
    payload = json.loads(sent["value"])
    assert payload["event_id"]
    assert sent["key"] == payload["src_ip"].encode()


def test_event_producer_rate_limit_and_stop(tmp_path):
    csv_path = _write_csv(tmp_path / "capture.csv", *([CSV_ROW_BENIGN] * 5))
    client = FakeProducer()
    stop = threading.Event()
    producer = EventProducer(
        client, events_per_second=1000.0, stop_event=stop,
        stats_interval_seconds=999.0,
    )

    def _events():
        yield from iter_csv_events(csv_path, chunk_size=10)
        stop.set()

    stats = producer.produce(_events())
    assert stats["sent"] == 5
    assert producer.stop_requested


# -- consumer ---------------------------------------------------------------

def _consumer(result=None, **kwargs) -> tuple[DetectionConsumer, FakeProducer]:
    detector = FakeDetector(result)
    alerts = FakeProducer()
    consumer = DetectionConsumer(
        detector, alerts, alert_topic="alerts.detected", **kwargs
    )
    return consumer, alerts


def test_consumer_benign_event_no_alert():
    consumer, alerts = _consumer()
    outcome = consumer.handle_value(json.dumps(_valid_event_payload()))
    assert outcome["status"] == "benign"
    assert alerts.sent == []
    assert consumer._stats["received"] == 1
    assert consumer._stats["scored"] == 1


def test_consumer_attack_event_publishes_alert():
    result = {
        "available": True,
        "is_attack": True,
        "is_attack_high_recall": True,
        "attack_probability": 0.93,
        "attack_family": "DoS/DDoS",
        "threat_class": "DoS/DDoS",
        "confidence": 0.81,
        "model_version": "v1",
    }
    consumer, alerts = _consumer(result)
    outcome = consumer.handle_value(json.dumps(_valid_event_payload()))
    assert outcome["status"] == "alert"
    assert len(alerts.sent) == 1
    sent = alerts.sent[0]
    assert sent["topic"] == "alerts.detected"
    alert = json.loads(sent["value"])
    assert alert["event_id"] == "evt-1"
    assert alert["attack_type"] == "DoS/DDoS"
    assert alert["confidence"] == pytest.approx(0.93)
    assert alert["model_version"] == "v1"
    assert alert["src_ip"] == "192.168.1.10"
    assert alert["dst_ip"] == "93.184.216.34"
    assert alert["alert_id"]


def test_consumer_threshold_override_triggers_alert():
    result = {
        "available": True,
        "is_attack": False,
        "is_attack_high_recall": False,
        "attack_probability": 0.4,
        "attack_family": None,
        "threat_class": "benign",
        "confidence": 0.6,
        "model_version": "v1",
    }
    consumer, alerts = _consumer(result, detection_threshold=0.3)
    outcome = consumer.handle_value(json.dumps(_valid_event_payload()))
    assert outcome["status"] == "alert"
    assert json.loads(alerts.sent[0]["value"])["attack_type"] == "SUSPICIOUS_THRESHOLD"


def test_consumer_ignores_high_recall_only_result():
    result = {
        "available": True,
        "is_attack": False,
        "is_attack_high_recall": True,
        "attack_probability": 0.2,
        "attack_family": "PortScan",
        "model_version": "v1",
    }
    consumer, alerts = _consumer(result)

    outcome = consumer.handle_value(json.dumps(_valid_event_payload()))

    assert outcome["status"] == "benign"
    assert alerts.sent == []


def test_consumer_malformed_json_does_not_crash():
    consumer, alerts = _consumer()
    outcome = consumer.handle_value(b"{not json")
    assert outcome["status"] == "malformed"
    assert alerts.sent == []
    assert consumer._stats["malformed"] == 1


def test_consumer_schema_invalid_event_does_not_crash():
    consumer, _alerts = _consumer()
    outcome = consumer.handle_value(json.dumps({"event_id": "x"}))
    assert outcome["status"] == "malformed"
    assert consumer._stats["malformed"] == 1


def test_consumer_detector_error_is_isolated():
    class ExplodingDetector:
        def predict(self, event):
            raise RuntimeError("boom")

    alerts = FakeProducer()
    consumer = DetectionConsumer(ExplodingDetector(), alerts)
    outcome = consumer.handle_value(json.dumps(_valid_event_payload()))
    assert outcome["status"] == "error"
    assert consumer._stats["errors"] == 1


def test_consumer_passes_detector_input_with_metadata():
    consumer, _ = _consumer()
    consumer.handle_value(json.dumps(_valid_event_payload()))
    seen = consumer.detector.seen[0]
    assert seen["correlation_id"] == "evt-1"
    assert seen["src_ip"] == "192.168.1.10"
    assert "Label" not in json.dumps(seen["features"])


def test_consumer_run_commits_each_record_and_closes():
    consumer, _ = _consumer()
    values = [
        json.dumps(_valid_event_payload()).encode(),
        b"garbage{",
        json.dumps(_valid_event_payload(event_id="evt-2")).encode(),
    ]
    fake = FakeConsumer(values)
    fake.on_empty = consumer.request_stop
    stats = consumer.run(fake)
    assert len(fake.commits) == 1
    assert fake.commits[0][TopicPartition("t", 0)].offset == 3
    assert fake.closed
    assert stats["processed"] == 2
    assert stats["malformed"] == 1


def test_consumer_batches_inference_without_reordering_events():
    class BatchDetector(FakeDetector):
        def __init__(self):
            super().__init__(_ATTACK_RESULT)
            self.batches = []

        def predict_batch(self, events):
            self.batches.append([event["event_id"] for event in events])
            self.seen.extend(events)
            return [dict(self.result) for _event in events]

    detector = BatchDetector()
    alerts = FakeProducer()
    consumer = DetectionConsumer(detector, alerts, batch_size=3)
    values = [
        json.dumps(_valid_event_payload(event_id=f"evt-{index}"))
        for index in range(3)
    ]

    results = consumer.handle_values(values)

    assert detector.batches == [["evt-0", "evt-1", "evt-2"]]
    assert [event["correlation_id"] for event in detector.seen] == [
        "evt-0", "evt-1", "evt-2"
    ]
    assert [result["alert"]["event_id"] for result in results] == [
        "evt-0", "evt-1", "evt-2"
    ]
    assert [
        json.loads(message["value"])["event_id"] for message in alerts.sent
    ] == ["evt-0", "evt-1", "evt-2"]


def test_consumer_does_not_commit_past_failed_record():
    class FailingBatchDetector(FakeDetector):
        def predict_batch(self, events):
            return [
                dict(self.result),
                None,
                dict(self.result),
            ]

    values = [
        json.dumps(_valid_event_payload(event_id=f"evt-{index}")).encode()
        for index in range(3)
    ]
    fake = FakeConsumer(values)
    consumer = DetectionConsumer(
        FailingBatchDetector(), FakeProducer(), batch_size=3
    )

    with pytest.raises(RuntimeError, match="failed at offset 1"):
        consumer._consume_records(fake)

    assert len(fake.commits) == 1
    assert fake.commits[0][TopicPartition("t", 0)].offset == 1
    assert consumer._stats["errors"] == 1


def test_consumer_commits_contiguous_offsets_independently_per_partition():
    class PartitionAwareDetector(FakeDetector):
        def predict_batch(self, events):
            return [
                None if event["correlation_id"] == "p0-1"
                else dict(self.result)
                for event in events
            ]

    def record(partition, offset, event_id):
        value = json.dumps(_valid_event_payload(event_id=event_id)).encode()
        return type(
            "Record", (), {
                "value": value,
                "offset": offset,
                "partition": partition,
            }
        )()

    class MultiPartitionConsumer:
        def __init__(self):
            self.commits = []

        def poll(self, timeout_ms=0, max_records=None):
            return {
                TopicPartition("t", 1): [
                    record(1, 0, "p1-0"),
                    record(1, 1, "p1-1"),
                ],
                TopicPartition("t", 0): [
                    record(0, 0, "p0-0"),
                    record(0, 1, "p0-1"),
                    record(0, 2, "p0-2"),
                ],
            }

        def commit(self, offsets=None):
            self.commits.append(offsets or {})

    fake = MultiPartitionConsumer()
    consumer = DetectionConsumer(
        PartitionAwareDetector(), FakeProducer(), batch_size=3
    )

    with pytest.raises(RuntimeError, match="failed at offset 1"):
        consumer._consume_records(fake)

    assert [
        (partition, offsets[partition].offset)
        for offsets in fake.commits
        for partition in offsets
    ] == [
        (TopicPartition("t", 1), 2),
        (TopicPartition("t", 0), 1),
    ]


def test_consumer_does_not_commit_when_alert_publish_fails():
    value = json.dumps(_valid_event_payload()).encode()
    fake = FakeConsumer([value])
    consumer = DetectionConsumer(
        FakeDetector(_ATTACK_RESULT), FakeProducer(fail_times=1), batch_size=4
    )

    with pytest.raises(RuntimeError, match="failed at offset 0"):
        consumer._consume_records(fake)

    assert fake.commits == []
    assert consumer._stats["alerts"] == 0
    assert consumer._stats["errors"] == 1


def test_consumer_unavailable_result_is_skipped_not_alerted():
    result = {"available": False, "reason": "malformed_event",
              "errors": ["bad"], "poison": True}
    consumer, alerts = _consumer(result)
    outcome = consumer.handle_value(json.dumps(_valid_event_payload()))
    assert outcome["status"] == "skipped"
    assert alerts.sent == []
    assert consumer._stats["scored"] == 0
    assert consumer._stats_snapshot()["dlq_count"] == 0


def test_consumer_run_reconnects_after_broker_failure():
    detector = FakeDetector()
    alerts = FakeProducer()
    stop = threading.Event()

    class StopDetector(FakeDetector):
        def predict(self, event):
            result = super().predict(event)
            stop.set()
            return result

    consumer = DetectionConsumer(
        StopDetector(), alerts, stop_event=stop,
        reconnect_backoff_seconds=0.01,
    )

    class ExplodingIterator:
        def __init__(self) -> None:
            self.closed = False

        def __iter__(self):
            raise RuntimeError("Invalid file descriptor: -1")

        def commit(self):
            pass

        def close(self):
            self.closed = True

    exploding = ExplodingIterator()
    good = FakeConsumer([json.dumps(_valid_event_payload()).encode()])
    clients = [exploding, good]
    consumer.kafka_consumer = lambda: clients.pop(0)

    stats = consumer.run()

    assert exploding.closed and good.closed
    assert consumer.state == "stopped"
    assert stats["processed"] == 1
    assert not consumer.running


_ATTACK_RESULT = {
    "available": True,
    "is_attack": True,
    "is_attack_high_recall": True,
    "attack_probability": 0.93,
    "attack_family": "DoS/DDoS",
    "threat_class": "DoS/DDoS",
    "confidence": 0.81,
    "model_version": "v1",
}


def test_alert_carries_tenant_id_for_backend_routing():
    consumer, alerts = _consumer(_ATTACK_RESULT)
    outcome = consumer.handle_value(
        json.dumps(_valid_event_payload(tenant_id="acme")).encode()
    )
    assert outcome["status"] == "alert"
    sent = json.loads(alerts.sent[-1]["value"])
    assert sent["tenant_id"] == "acme"


def test_alert_defaults_to_default_tenant():
    consumer, alerts = _consumer(_ATTACK_RESULT)
    consumer.handle_value(json.dumps(_valid_event_payload()).encode())
    sent = json.loads(alerts.sent[-1]["value"])
    assert sent["tenant_id"] == "default"
