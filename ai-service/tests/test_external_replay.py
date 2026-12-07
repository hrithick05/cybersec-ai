"""Tests for the CIC-IDS-2018 live-replay evaluation pipeline.

Covers the ground rules from the task: the manifest is hashed before any
send, IP/timestamp assignment cannot see labels, no label field reaches the
detector/backend/agents path, reconciliation fails loudly, and the opt-in
eval log never changes alert decisions.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ai-service"))
sys.path.insert(0, str(ROOT / "scripts"))

from build_eval_set import (  # noqa: E402
    DST_BASE,
    SRC_BASE,
    assign_endpoints,
    row_to_event_payload,
    synthetic_ip,
)
from compare_external import reconcile_events  # noqa: E402
from streaming.schemas import DetectionAlert, NetworkEvent  # noqa: E402

RUN_DIR = ROOT / "results" / "external_run" / "cic2018-testbuild"


def test_assign_endpoints_takes_only_counters():
    params = list(inspect.signature(assign_endpoints).parameters)
    assert params == ["counters"], (
        "IP assignment must not receive labels, features or filenames"
    )


def test_synthetic_ips_are_counter_derived_and_unique():
    counters = np.arange(1000, dtype=np.int64)
    src, dst = assign_endpoints(counters)
    assert len(set(src)) == 1000 and len(set(dst)) == 1000
    assert all(ip.startswith("10.250.") for ip in src)
    assert all(ip.startswith("10.251.") for ip in dst)
    # same counter -> same IP regardless of anything else
    assert synthetic_ip(SRC_BASE, 7) == synthetic_ip(SRC_BASE, 7)
    assert synthetic_ip(SRC_BASE, 7) != synthetic_ip(SRC_BASE, 8)


def test_event_payload_has_no_label_fields():
    import pandas as pd

    row = pd.Series({
        "file": "f.csv",
        "row_index": 3,
        "raw_label": "DoS Hulk",          # present on the row, must not leak
        "mapped_family": "DoS/DDoS",
        "label_quality_risk": False,
        "chunk_index": 0,
        "byte_start": 0,
        "byte_end": 10,
        "_timestamp_raw": "21/02/2018 02:31:18",
        "src_ip": "10.250.0.0",
        "dst_ip": "10.251.0.0",
        "src_port": None,
        "dst_port": 80,
        "protocol": 6,
        "flow_duration": 1.0,
        "total_fwd_packets": 2.0,
    })
    payload = row_to_event_payload(
        row, file_name="f.csv", event_id="eval-x-1",
        timestamp_fallback="file-order",
        feature_columns=["flow_duration", "total_fwd_packets"],
    )
    # schema-level: payload must validate and carry no label-ish keys
    NetworkEvent.model_validate(payload)
    banned = {"label", "original_label", "mapped_family", "raw_label",
              "label_quality_risk", "attack", "is_attack"}
    assert not (set(payload) & banned)
    assert not (set(payload.get("features", {})) & banned)
    # alert contract has no label field either
    alert_fields = set(DetectionAlert.model_fields)
    assert not (alert_fields & banned)


def test_schemas_have_no_label_field():
    for model in (NetworkEvent, DetectionAlert):
        assert not any("label" in f for f in model.model_fields)


def test_reconciliation_reports_missing_and_gap():
    manifest_ids = {"e1", "e2", "e3"}
    eval_rows = {
        "e1": {"status": "benign"},
        "e2": {"status": "alert"},
        # e3 never scored
    }
    sends = [{"event_id": e} for e in ("e1", "e2", "e3")]
    result = reconcile_events(manifest_ids, eval_rows, sends, 3)
    assert result["missing_from_eval_log"] == 1
    assert result["missing_sample"] == ["e3"]
    assert result["reconciled"] is False
    assert result["consumer_caught_up"] is False


def test_reconciliation_clean_when_all_scored():
    manifest_ids = {"e1", "e2"}
    eval_rows = {"e1": {"status": "benign"}, "e2": {"status": "skipped"}}
    sends = [{"event_id": "e1"}, {"event_id": "e2"}]
    result = reconcile_events(manifest_ids, eval_rows, sends, 2)
    assert result["reconciled"] is True
    assert result["scored"] == 1
    assert result["by_status"]["skipped"] == 1


@pytest.mark.skipif(
    not (RUN_DIR / "manifest.json").is_file(),
    reason="eval run artifacts not built",
)
def test_manifest_hash_matches_and_covers_events():
    manifest_json = json.loads(
        (RUN_DIR / "manifest.json").read_text(encoding="utf-8"))
    manifest_csv = RUN_DIR / "manifest.csv"
    digest = hashlib.sha256(manifest_csv.read_bytes()).hexdigest()
    assert digest == manifest_json["manifest_csv_sha256"]

    import csv
    with manifest_csv.open(newline="", encoding="utf-8") as fh:
        manifest_ids = {row["event_id"] for row in csv.DictReader(fh)}
    event_ids = set()
    with (RUN_DIR / "events.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                event_ids.add(json.loads(line)["event_id"])
    assert event_ids == manifest_ids
    # smoke manifest hashed too
    smoke_manifest = RUN_DIR / "smoke" / "manifest.csv"
    if smoke_manifest.is_file():
        smoke_sha = hashlib.sha256(
            smoke_manifest.read_bytes()).hexdigest()
        assert smoke_sha == manifest_json["smoke_manifest_csv_sha256"]


def test_eval_log_flag_does_not_change_decisions(tmp_path):
    """DetectionConsumer produces identical alerts with eval log on/off."""
    from streaming.detector_service import DetectionConsumer

    class FakeDetector:
        def predict(self, event):
            return {
                "available": True,
                "is_attack": event["features"].get("attack_flag") is True,
                "is_attack_high_recall": False,
                "attack_probability": 0.9 if event["features"].get(
                    "attack_flag") else 0.01,
                "attack_family": "DoS/DDoS" if event["features"].get(
                    "attack_flag") else None,
                "threat_class": "attack" if event["features"].get(
                    "attack_flag") else "benign",
                "model_version": "test",
            }

    class FakeProducer:
        def __init__(self):
            self.sent = []

        def send(self, topic, key=None, value=None, **kw):
            self.sent.append(json.loads(value))

        def flush(self):
            pass

    def payload(eid, attack):
        return json.dumps({
            "event_id": eid,
            "timestamp": "2024-01-01T00:00:00Z",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 1234,
            "dst_port": 80,
            "protocol": 6,
            "features": {"attack_flag": attack, "flow_duration": 1.0},
        })

    events = [payload("e-b", False), payload("e-a", True),
              payload("e-b2", False), payload("e-a2", True)]
    outputs = []
    for use_log in (False, True):
        producer = FakeProducer()
        kwargs = {"eval_log_path": tmp_path / f"log{use_log}.jsonl"} \
            if use_log else {}
        consumer = DetectionConsumer(
            FakeDetector(), alert_producer=producer, **kwargs)
        results = [consumer.handle_value(raw) for raw in events]
        consumer.close()
        outputs.append((results, producer.sent))
    assert outputs[0] == outputs[1]
    # and the eval log really recorded per-event rows
    log_rows = [
        json.loads(line)
        for line in (tmp_path / "logTrue.jsonl").read_text().splitlines()
    ]
    assert len(log_rows) == len(events)
    assert {r["event_id"] for r in log_rows} == {
        "e-b", "e-a", "e-b2", "e-a2"}
