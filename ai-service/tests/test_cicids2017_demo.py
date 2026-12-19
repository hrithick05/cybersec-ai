"""Tests for the label-isolated CICIDS2017 demo replay."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "ai-service"))

from replay_cicids2017_demo import (
    DEMO_LABEL,
    build_comparison,
    canonical_stratum,
    prepare_run,
)
from streaming.producer import iter_event_jsonl


def test_canonical_strata_cover_requested_attack_families():
    assert canonical_stratum("DoS Hulk") == "DOS_HULK"
    assert canonical_stratum("PortScan") == "PORTSCAN"
    assert canonical_stratum("FTP-Patator") == "FTP_PATATOR"
    assert canonical_stratum("Web Attack \ufffd Sql Injection") == "WEB_SQL_INJECTION"


def test_prepare_writes_manifest_before_label_free_event_payload(tmp_path):
    data_dir = tmp_path / "captures"
    data_dir.mkdir()
    csv_path = data_dir / "small.csv"
    columns = [
        " Source IP",
        " Destination IP",
        " Timestamp",
        " Protocol",
        " Flow Duration",
        " Label",
    ]
    rows = [
        ["192.0.2.1", "198.51.100.1", "04/07/2017 00:00:00", "6", "1", "BENIGN"],
        ["192.0.2.2", "198.51.100.2", "04/07/2017 00:00:01", "6", "2", "PortScan"],
        ["192.0.2.3", "198.51.100.3", "04/07/2017 00:00:02", "6", "3", "DoS Hulk"],
        ["192.0.2.4", "198.51.100.4", "04/07/2017 00:00:03", "6", "4", "BENIGN"],
        ["192.0.2.5", "198.51.100.5", "04/07/2017 00:00:04", "6", "5", "PortScan"],
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        writer.writerows(rows)

    run_id = "cicids2017-demo-test"
    results_root = tmp_path / "results"
    staging_file = tmp_path / "staging" / "events.jsonl"
    manifest = prepare_run(
        run_id,
        data_dir=data_dir,
        results_root=results_root,
        staging_file=staging_file,
        chunk_size=2,
        sample_plan={"small.csv": {
            "BENIGN": 1,
            "PORTSCAN": 1,
            "DOS_HULK": 1,
        }},
    )

    manifest_path = results_root / run_id / "manifest.json"
    assert manifest_path.is_file()
    assert len(manifest["events"]) == 3
    assert manifest["demo_label"] == DEMO_LABEL

    payloads = [json.loads(line) for line in staging_file.read_text().splitlines()]
    assert [event["timestamp"] for event in payloads] == sorted(
        event["timestamp"] for event in payloads
    )
    assert {event["event_id"] for event in payloads} == {
        event["event_id"] for event in manifest["events"]
    }
    for event in payloads:
        assert event["demo_label"] == DEMO_LABEL
        assert "original_label" not in event
        assert "Label" not in event
        assert not {"label", "family", "original_label"} & set(event["features"])
        assert event["src_ip"].startswith("192.0.2.")


def test_event_jsonl_rejects_ground_truth_fields(tmp_path):
    event_path = tmp_path / "events.jsonl"
    event_path.write_text(json.dumps({
        "event_id": "eval-demo-1",
        "timestamp": "2017-07-04T00:00:00+00:00",
        "src_ip": "192.0.2.1",
        "dst_ip": "198.51.100.1",
        "features": {"flow_duration": 1.0},
        "original_label": "PortScan",
    }))
    with pytest.raises(ValueError, match="Ground-truth fields"):
        list(iter_event_jsonl(event_path))


def test_comparison_joins_truth_and_model_decisions():
    manifest = {
        "run_id": "cicids2017-demo-test",
        "demo_label": DEMO_LABEL,
        "mode": "stratified-live-cicids2017",
        "mode_note": DEMO_LABEL,
        "sampling_note": "test",
        "label_counts": {"PortScan": 2, "BENIGN": 1, "DoS Hulk": 1},
        "family_counts": {"Benign": 1, "DoS": 1, "PortScan": 2},
        "events": [
            {"event_id": "a", "file": "x.csv", "original_label": "PortScan", "family": "PortScan"},
            {"event_id": "b", "file": "x.csv", "original_label": "PortScan", "family": "PortScan"},
            {"event_id": "c", "file": "x.csv", "original_label": "BENIGN", "family": "Benign"},
            {"event_id": "d", "file": "x.csv", "original_label": "DoS Hulk", "family": "DoS"},
        ],
    }
    eval_rows = {
        "a": {
            "status": "alert",
            "attack_probability": 0.9,
            "decision_high_precision": True,
            "decision_high_recall": True,
            "predicted_family": "Botnet",
        },
        "b": {
            "status": "benign",
            "attack_probability": 0.1,
            "decision_high_precision": False,
            "decision_high_recall": False,
        },
        "c": {
            "status": "alert",
            "attack_probability": 0.8,
            "decision_high_precision": True,
            "decision_high_recall": True,
            "predicted_family": "UNKNOWN_ANOMALY",
        },
        "d": {"status": "skipped", "available": False},
    }

    result = build_comparison(
        manifest,
        eval_rows,
        producer_sent=4,
        producer_failed=0,
        detector_received=4,
        dlq_count=0,
    )
    comparison = result["comparison"]
    assert comparison["events"][0]["alert_link"] == {}
    assert comparison["evaluation"] == "cicids2017_stratified_demo_replay"
    assert comparison["reconciliation"]["reconciled"] is True
    assert comparison["counts"]["missed_attacks"] == 1
    assert comparison["counts"]["false_alarms"] == 1
    assert comparison["confusion_matrix"]["high_precision"] == {
        "tp": 1,
        "fp": 1,
        "fn": 1,
        "tn": 0,
        "recall": 0.5,
        "precision": 0.5,
        "false_alarm_rate": 1.0,
    }
    assert comparison["per_label"]["PortScan"]["detected"] == 1
    assert comparison["per_label"]["PortScan"]["missed"] == 1
    assert comparison["per_label"]["PortScan"]["by_threshold"] == {
        "high_precision": {
            "detected": 1,
            "missed": 1,
            "false_alarms": 0,
            "correctly_benign": 0,
            "not_scored": 0,
            "recall": 0.5,
            "false_alarm_rate": None,
        },
        "high_recall": {
            "detected": 1,
            "missed": 1,
            "false_alarms": 0,
            "correctly_benign": 0,
            "not_scored": 0,
            "recall": 0.5,
            "false_alarm_rate": None,
        },
    }
    assert comparison["per_label"]["DoS Hulk"]["by_threshold"][
        "high_precision"
    ]["not_scored"] == 1
    assert comparison["per_label"]["DoS Hulk"]["missed"] == 0
    assert comparison["per_label"]["DoS Hulk"]["by_threshold"][
        "high_precision"
    ]["missed"] == 0
    assert comparison["per_label"]["BENIGN"]["by_threshold"][
        "high_recall"
    ]["false_alarms"] == 1
    assert comparison["family_results"]["alert_predictions_by_true_family"][
        "PortScan"
    ]["predicted_family_counts"] == {"Botnet": 1}

    manifest["mode"] = "contiguous-full-flow-block"
    contiguous = build_comparison(
        manifest,
        eval_rows,
        producer_sent=4,
        producer_failed=0,
        detector_received=4,
        dlq_count=0,
    )
    assert contiguous["comparison"]["evaluation"] == (
        "cicids2017_contiguous_demo_replay"
    )
