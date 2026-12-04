"""Phase 3 serving tests: bounded window store, artifact integrity,
fail-safe rules fallback, DLQ, and operating points."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pytest

from detector import artifacts
from detector.dlq import JsonlDeadLetterQueue
from detector.features import StreamingSourceWindowFeatures
from detector.predict import Detector


def _flow(source: str, timestamp: str, **overrides):
    row = {
        "source_ip": source,
        "destination_ip": "10.0.0.2",
        "destination_port": 443,
        "timestamp": timestamp,
        "duration_us": 500_000,
        "forward_packets": 2,
        "backward_packets": 1,
        "forward_bytes": 100,
        "backward_bytes": 40,
        "rst_flag_count": 0,
        "syn_flag_count": 1,
        "ack_flag_count": 0,
    }
    row.update(overrides)
    return {"features": row}


def test_window_store_is_bounded_by_max_sources():
    store = StreamingSourceWindowFeatures(max_sources=3, sweep_interval=1000)
    for index in range(10):
        store.observe(
            _flow(f"10.0.0.{index}", "2020-01-01 00:00:00")["features"]
        )
    assert store.state_count() <= 3
    assert store.evicted_states == 7


def test_window_store_evicts_idle_sources_after_ttl():
    store = StreamingSourceWindowFeatures(
        max_sources=100, source_ttl_seconds=60.0, sweep_interval=2
    )
    store.observe(_flow("10.0.0.1", "2020-01-01 00:00:00")["features"])
    store.observe(_flow("10.0.0.2", "2020-01-01 00:00:30")["features"])
    # Two more observations trigger the sweep; source .1 is now 90s idle.
    store.observe(_flow("10.0.0.3", "2020-01-01 00:01:30")["features"])
    store.observe(_flow("10.0.0.4", "2020-01-01 00:01:31")["features"])
    assert "10.0.0.1" not in store._states
    assert "10.0.0.4" in store._states


def test_window_store_rejects_out_of_order_timestamps():
    store = StreamingSourceWindowFeatures()
    store.observe(_flow("10.0.0.1", "2020-01-01 00:01:00")["features"])
    with pytest.raises(ValueError, match="nondecreasing"):
        store.observe(_flow("10.0.0.1", "2020-01-01 00:00:30")["features"])


# -- picklable stubs for artifact round-trip tests ---------------------------


class _IdentityPreprocessor:
    feature_names_ = ["flow_duration"]

    def transform(self, values):
        return values


class _BinaryModel:
    classes_ = ["benign", "attack"]

    def predict_proba(self, values):
        p = np.clip(values[:, 0], 0, 1)
        return np.column_stack((1 - p, p))


class _IdentityCalibrator:
    def predict_proba(self, values):
        p = np.clip(values[:, 0], 0, 1)
        return np.column_stack((1 - p, p))


class _FamilyModel:
    classes_ = ["DoS/DDoS"]

    def predict_proba(self, values):
        return np.ones((len(values), 1))


class _IsolationModel:
    def score_samples(self, values):
        return np.full(len(values), -0.1)


class _RulePredictions:
    def __init__(self):
        self.labels = np.array(["Benign"])
        self.scores = np.zeros(1)
        self.fired_rules = ((),)


class _StubRules:
    def predict(self, frame):
        return _RulePredictions()


def _tiny_bundle() -> dict:
    return {
        "model_version": "test",
        "feature_names": ["flow_duration"],
        "preprocessor": _IdentityPreprocessor(),
        "binary_model": _BinaryModel(),
        "binary_model_kind": "random_forest",
        "binary_calibrator": _IdentityCalibrator(),
        "binary_threshold": 0.5,
        "family_model": _FamilyModel(),
        "family_labels": ["DoS/DDoS"],
        "isolation_model": _IsolationModel(),
        "isolation_threshold": 0.9,
        "unknown_family_confidence": 0.35,
        "unknown_routing": {"policy_id": "lofo_family_confidence_v1"},
        "operating_points": {
            "high_precision": {"threshold": 0.5, "oof_recall": 0.8,
                               "oof_false_positive_rate": 0.01},
            "high_recall": {"threshold": 0.2, "oof_recall": 0.9,
                            "oof_false_positive_rate": 0.05},
        },
        "flow_rule_detector": _StubRules(),
    }


def _write_verified(tmp_path: Path) -> Path:
    model_path = tmp_path / "detector.joblib"
    manifest = artifacts.build_manifest(
        model_version="v1",
        bundle=_tiny_bundle(),
        config={"seed": 1},
        data_cache_key="cache",
        metrics_path=None,
        root=tmp_path,
    )
    artifacts.write_artifact(_tiny_bundle(), model_path, manifest)
    return model_path


def test_artifact_roundtrip_and_tamper_detection(tmp_path):
    model_path = _write_verified(tmp_path)

    loaded = artifacts.load_verified_bundle(model_path)
    assert loaded["model_version"] == "test"

    # Tamper with the artifact: hash must now mismatch and load must refuse.
    blob = bytearray(model_path.read_bytes())
    blob[-1] ^= 0xFF
    model_path.write_bytes(bytes(blob))
    with pytest.raises(ValueError, match="hash mismatch"):
        artifacts.verify_artifact(model_path)
    detector = Detector(model_path)
    assert detector.bundle is None
    assert detector.degraded is True


def test_detector_refuses_missing_manifest(tmp_path):
    model_path = tmp_path / "detector.joblib"
    joblib.dump(_tiny_bundle(), model_path)
    detector = Detector(model_path)
    assert detector.bundle is None
    assert "manifest" in detector.degraded_reason


def test_detector_rules_fallback_when_model_fails(tmp_path):
    # Corrupt main artifact + intact rules artifact -> degraded rules-only
    # serving, never silence.
    model_path = tmp_path / "detector.joblib"
    model_path.write_bytes(b"not a joblib file")
    rules_path = tmp_path / "flow_rules.joblib"
    rules_manifest = artifacts.build_manifest(
        model_version="v1",
        bundle={"flow_rule_detector": _StubRules()},
        config={"seed": 1},
        data_cache_key=None,
        metrics_path=None,
        root=tmp_path,
    )
    artifacts.write_artifact(
        {"model_version": "v1", "flow_rule_detector": _StubRules()},
        rules_path,
        rules_manifest,
    )
    detector = Detector(model_path)
    assert detector.degraded
    result = detector.predict(_flow("10.0.0.1", "2020-01-01 00:00:00"))
    assert result["serving_mode"] == "rules_only"
    assert result["degraded"] is True
    assert "threat_class" in result


def test_detector_sends_poison_events_to_dlq(tmp_path):
    model_path = _write_verified(tmp_path)
    dlq_path = tmp_path / "poison.dlq.jsonl"
    detector = Detector(model_path, dlq=JsonlDeadLetterQueue(dlq_path))
    poison = {"features": {"protocol": "not_a_protocol", "Flow Duration": 1}}
    result = detector.predict(poison)
    assert result["available"] is False
    assert result["reason"] == "malformed_event"
    assert result["poison"] is True
    assert dlq_path.is_file()
    record = json.loads(dlq_path.read_text().strip())
    assert record["reason"]


def test_detector_reports_operating_points(tmp_path):
    model_path = _write_verified(tmp_path)
    detector = Detector(model_path)
    result = detector.predict({"features": {"Flow Duration": 0.9}})
    assert result["available"] is True
    assert result["artifact_verified"] is True
    assert result["attack_threshold"] == pytest.approx(0.5)
    assert result["high_recall_threshold"] == pytest.approx(0.2)
    assert result["is_attack_high_recall"] is True
    assert set(result["operating_points"]) == {"high_precision", "high_recall"}
