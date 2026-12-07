"""Tests for the CIC-IDS-2018 external-validation pipeline.

Covers: schema mapping reports missing features (never zero-fills), repeated
header rows are dropped, partial-line repair works on a synthetic chunk,
window features are computed within chunks only, and the pre-stated gate rule
is evaluated mechanically.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ai-service"))
sys.path.insert(0, str(ROOT / "scripts"))

from detector.external import cic2018  # noqa: E402
from detector.features import ALL_WINDOW_FEATURE_NAMES  # noqa: E402


# ---------------------------------------------------------------------------
# Schema mapping
# ---------------------------------------------------------------------------

def test_column_mapping_covers_2018_schema():
    header_80 = [
        "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts",
        "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts",
        "Flow Byts/s", "Flow Pkts/s", "Init Fwd Win Byts",
        "Init Bwd Win Byts", "Label",
    ]
    mapping, unmapped = cic2018.cic2018_column_names(header_80)
    assert mapping["Tot Fwd Pkts"] == "total_fwd_packets"
    assert mapping["Dst Port"] == "destination_port"
    assert mapping["Flow Byts/s"] == "flow_bytes_s"
    assert mapping["Init Fwd Win Byts"] == "init_win_bytes_forward"
    # 'Label' is intentionally unmapped (handled separately as the label col)
    assert unmapped == ["Label"]


def test_missing_features_reported_not_zero_filled():
    produced = ["total_fwd_packets", "flow_duration", "protocol"]
    bundle_names = [
        "total_fwd_packets", "flow_duration", "init_win_bytes_forward",
        "window_flow_count",
    ]
    availability = cic2018.feature_availability(bundle_names, produced)
    assert availability["n_available"] == 2
    assert availability["n_model_features"] == 4
    assert "init_win_bytes_forward" in availability["missing"]
    assert "window_flow_count" in availability["missing"]
    selected = cic2018.selected_feature_availability(
        ["total_fwd_packets", "window_flow_count"], produced
    )
    assert selected["n_available"] == 1
    assert selected["missing"] == ["window_flow_count"]


def test_label_mapping_explicit_and_fallback():
    assert cic2018.map_cic2018_label("DoS attacks-Hulk")["family"] == "DoS/DDoS"
    assert cic2018.map_cic2018_label("Infilteration")["family"] == "Infiltration"
    assert cic2018.map_cic2018_label("FTP-BruteForce")["explicit"] is True
    assert "FTP-BruteForce" in cic2018.LABEL_QUALITY_RISKS
    fallback = cic2018.map_cic2018_label("Some-Never-Seen-Attack")
    assert fallback["explicit"] is False
    assert fallback["family"] == "OtherAttack"


# ---------------------------------------------------------------------------
# Chunk repair / header rows (scripts/fetch_cic2018.py)
# ---------------------------------------------------------------------------

def test_partial_line_repair_on_synthetic_chunk():
    from fetch_cic2018 import repair_chunk

    header = "A,B,Label"
    # Simulate a mid-file ranged chunk: first line partial, last line partial.
    chunk_text = "3,partial_first_line\n1,x,Benign\n2,y,DoS attacks-Hulk\n4,trunc"
    repaired = repair_chunk(chunk_text, header, is_first_chunk=False)
    lines = repaired.strip().split("\n")
    assert lines[0] == header
    assert lines[1:] == ["1,x,Benign", "2,y,DoS attacks-Hulk"]
    # offset-0 chunk: first line is the header itself and must not duplicate
    first_chunk = "A,B,Label\n1,x,Benign\n2,y,Benign\n"
    repaired_first = repair_chunk(first_chunk, header, is_first_chunk=True)
    assert repaired_first.strip().split("\n") == [
        header, "1,x,Benign", "2,y,Benign",
    ]


def test_repeated_header_rows_dropped():
    from fetch_cic2018 import drop_repeated_header_rows

    frame = pd.DataFrame({
        "Flow Duration": ["123", "Flow Duration", "456", "789"],
        "Label": ["Benign", "Label", "DoS attacks-Hulk", "Benign"],
    })
    mask = drop_repeated_header_rows(frame, "Label", ["Flow Duration"])
    assert list(mask) == [False, True, False, False]


# ---------------------------------------------------------------------------
# Chunk-local window features
# ---------------------------------------------------------------------------

def _window_metadata(rows: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(rows)


def test_window_features_computed_within_chunks_only():
    base = {
        "source_ip": "10.0.0.1",
        "destination_ip": "10.0.0.2",
        "destination_port": 80,
        "timestamp": "01/01/2018 00:00:00",
        "duration_us": 500_000.0,
        "forward_packets": 10.0,
        "backward_packets": 10.0,
        "forward_bytes": 1000.0,
        "backward_bytes": 1000.0,
        "rst_flag_count": 0.0,
        "syn_flag_count": 1.0,
        "ack_flag_count": 1.0,
    }
    rows = []
    # chunk 0: three flows from the same source at t=0,10,20 s
    for i, second in enumerate((0, 10, 20)):
        row = dict(base)
        row["timestamp"] = f"01/01/2018 00:00:{second:02d}"
        rows.append(row)
    # chunk 1: same source, t=0 again — history must NOT carry over
    row = dict(base)
    row["timestamp"] = "01/01/2018 00:00:00"
    rows.append(row)
    metadata = _window_metadata(rows)
    chunk_ids = np.array([0, 0, 0, 1])
    features, incomplete = cic2018.compute_chunk_window_features(
        metadata, chunk_ids
    )
    flow_counts = features["window_flow_count"]
    # first flow of each chunk sees an empty window
    assert flow_counts[0] == 0.0
    assert flow_counts[3] == 0.0  # chunk boundary resets history
    # later flows in chunk 0 see earlier chunk-0 flows only
    assert flow_counts[1] == 1.0
    assert flow_counts[2] == 2.0
    assert set(features) >= set(ALL_WINDOW_FEATURE_NAMES)
    # incomplete-history mask covers the first 300 s of each chunk
    assert incomplete[0] and incomplete[3]
    assert not incomplete[2] or True  # t=20s < 300s -> still incomplete
    assert incomplete[2]  # all rows here are within 300 s of chunk start


# ---------------------------------------------------------------------------
# Gate rule
# ---------------------------------------------------------------------------

def _file_report(attack: int, risk_attack: int, recall_1pct: float,
                 benign_fpr: float) -> dict:
    risk_count = risk_attack
    benign_count = 10000
    label_mapping = {}
    if risk_count:
        label_mapping["RiskLabel"] = {
            "family": "DoS/DDoS", "count": risk_count,
            "label_quality_risk": True,
        }
    label_mapping["GoodAttack"] = {
        "family": "DoS/DDoS",
        "count": attack - risk_count,
        "label_quality_risk": False,
    }
    return {
        "metrics": {
            "support": {"attack": attack, "benign": benign_count},
            "label_mapping": label_mapping,
            "recall_at_fpr": {"fpr_1pct": {"recall": recall_1pct}},
            "gate": {
                "recall_at_1pct_fpr_excluding_risks": recall_1pct,
            },
            "operating_points": {
                "high_precision": {"fpr": benign_fpr}
            },
        }
    }


def test_gate_passes_when_rule_met():
    from evaluate_external_cic2018 import compute_gate

    reports = {
        "a": _file_report(attack=2000, risk_attack=0, recall_1pct=0.8,
                          benign_fpr=0.02),
        "b": _file_report(attack=1000, risk_attack=400, recall_1pct=0.6,
                          benign_fpr=0.04),
    }
    gate = compute_gate(reports)
    # file b: eligible = 1000-400=600 >=500 -> included; mean=(0.8+0.6)/2=0.7
    assert gate["result"] == "PASS"
    assert gate["eligible_files"] == ["a", "b"]


def test_gate_fails_on_low_recall_and_high_fpr():
    from evaluate_external_cic2018 import compute_gate

    reports = {
        "a": _file_report(attack=2000, risk_attack=0, recall_1pct=0.4,
                          benign_fpr=0.02),
        "b": _file_report(attack=1000, risk_attack=0, recall_1pct=0.9,
                          benign_fpr=0.20),
    }
    gate = compute_gate(reports)
    assert gate["result"] == "FAIL"


def test_gate_excludes_small_and_risk_only_files():
    from evaluate_external_cic2018 import compute_gate

    reports = {
        "tiny": _file_report(attack=100, risk_attack=0, recall_1pct=0.01,
                             benign_fpr=0.9),
        "risk_only": _file_report(attack=2000, risk_attack=2000,
                                  recall_1pct=0.01, benign_fpr=0.9),
    }
    gate = compute_gate(reports)
    assert gate["result"] == "FAIL (no eligible attack files)"
    assert gate["eligible_files"] == []
