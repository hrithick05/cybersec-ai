import joblib
import numpy as np
import pandas as pd
import pytest
from detector.features import feature_columns, map_family
from detector.pipeline import FoldPreprocessor
from detector.predict import Detector
from detector.train import (
    _aggregate_outer_results,
    _aggregate_protocol_a,
    _cache_key,
    _family_stratified_time_gap_split,
    _load_training_sample,
    _min_feasible_threshold,
    _outer_result_path,
    _protocol_b_split,
    _result_is_resumable,
    _select_threshold,
    _threshold_at_fpr,
    _time_gap_split,
    assert_no_group_overlap,
    validate_metrics_schema,
)


class IdentityPreprocessor:
    def transform(self, values):
        return values


class BinaryProbabilityModel:
    classes_ = ["benign", "attack"]

    def predict_proba(self, values):
        probability = np.clip(values[:, 0], 0.0, 1.0)
        return np.column_stack((1.0 - probability, probability))


class IdentityCalibrator:
    def predict_proba(self, values):
        probability = np.clip(values[:, 0], 0.0, 1.0)
        return np.column_stack((1.0 - probability, probability))


class FamilyProbabilityModel:
    classes_ = ["DoS/DDoS"]

    def predict_proba(self, values):
        return np.ones((len(values), 1))


class IsolationScoreModel:
    def score_samples(self, values):
        return np.full(len(values), -0.1)


def test_shortcut_features_are_excluded():
    source, _ = feature_columns([
        "Flow ID", " Source IP ", "Destination IP", "Timestamp",
        "Destination Port", "Flow Duration", "Total Fwd Packets",
    ])
    assert source == ["Flow Duration", "Total Fwd Packets"]


def test_cicids_family_mapping_handles_known_label_variants():
    assert map_family("BENIGN") == "Benign"
    assert map_family("FTP-Patator") == "BruteForce"
    assert map_family("Web Attack – Sql Injection") == "WebAttack"
    assert map_family("Infilteration") == "Infiltration"
    assert map_family("Heartbleed") == "Heartbleed"
    assert map_family("Heartbleed", {"Heartbleed"}) == "Other attack"


def test_no_flow_group_overlap_between_splits():
    assert_no_group_overlap(["capture-a:flow-1"], ["capture-b:flow-2"])
    with pytest.raises(AssertionError, match="overlap"):
        assert_no_group_overlap(["capture-a:flow-1"], ["capture-a:flow-1"])


def test_cross_day_aggregate_excludes_days_under_500_attack_flows():
    per_day = {
        "large": {
            "status": "complete",
            "outer_day": "large",
            "binary": {
                "support": {"attack": 500, "benign": 1_000},
                "recall": 0.6,
                "precision": 0.7,
                "false_positive_rate": 0.01,
                "roc_auc": 0.8,
                "pr_auc": 0.5,
            },
        },
        "small": {
            "status": "complete",
            "outer_day": "small",
            "binary": {
                "support": {"attack": 12, "benign": 1_000},
                "recall": 0.1,
                "precision": 0.2,
                "false_positive_rate": 0.5,
                "roc_auc": 0.6,
                "pr_auc": 0.1,
            },
        },
    }

    result = _aggregate_protocol_a(per_day, ["large", "small"], complete=True)

    assert result["mean_and_worst_day"]["recall"] == 0.6
    assert result["mean_and_worst_day"]["false_positive_rate"] == 0.01
    assert result["eligible_days_at_least_500_attack_flows"] == ["large"]
    assert result["excluded_days_under_500_attack_flows"] == {"small": 12}


def test_protocol_b_time_gap_and_group_overlap():
    timestamps = np.arange(120, dtype=float) * 60
    groups = np.asarray([f"burst-{index}" for index in range(len(timestamps))])
    train_idx, test_idx, excluded_idx, gap = _time_gap_split(timestamps, groups)
    assert gap >= 300
    assert np.max(timestamps[train_idx]) + 300 <= np.min(timestamps[test_idx])
    assert set(groups[train_idx]).isdisjoint(groups[test_idx])
    assert len(excluded_idx) > 0


def test_family_stratified_time_gap_split_excludes_unseen_test_family_groups():
    timestamps = np.arange(60, dtype=float) * 600
    groups = np.asarray([f"burst-{index}" for index in range(len(timestamps))])
    families = np.asarray(
        ["Benign", "DoS/DDoS"] * 25 + ["WebAttack"] * 10,
        dtype=object,
    )

    train_idx, test_idx, _, gap, info = _family_stratified_time_gap_split(
        timestamps, groups, families
    )

    assert gap >= 300
    assert set(groups[train_idx]).isdisjoint(groups[test_idx])
    assert set(families[test_idx]).issubset(set(families[train_idx]))
    assert info["test_families_without_training_support"] == ["WebAttack"]
    assert info["excluded_unsupported_test_groups"] > 0


def test_protocol_b_split_reports_zero_overlap_and_gap_per_day():
    day_ids = np.repeat(["Monday", "Tuesday"], 20)
    timestamps = np.concatenate([
        np.arange(20, dtype=float) * 600,
        np.arange(20, dtype=float) * 600 + 86_400,
    ])
    groups = np.asarray([
        f"{day}-burst-{index}"
        for day in ("Monday", "Tuesday")
        for index in range(20)
    ])
    dataset = {
        "x": np.arange(80, dtype=float).reshape(40, 2),
        "y_family": np.asarray(["Benign", "DoS/DDoS"] * 20),
        "y_binary": np.asarray(["benign", "attack"] * 20),
        "raw_labels": np.asarray(["BENIGN", "DDoS"] * 20),
        "group_ids": groups,
        "day_ids": day_ids,
        "timestamps": timestamps,
        "feature_names": ["flow_duration", "packet_length_mean"],
    }

    training, test, split_info = _protocol_b_split(dataset)

    assert split_info["group_overlap"] == 0
    assert set(training["group_ids"]).isdisjoint(test["group_ids"])
    assert set(split_info["minimum_gap_seconds_by_day"]) == {"Monday", "Tuesday"}
    assert all(gap >= 300 for gap in split_info["minimum_gap_seconds_by_day"].values())
    for day_info in split_info["family_support_by_day"].values():
        assert set(day_info["families_in_test"]).issubset(
            set(day_info["families_in_training"])
        )


def test_protocol_b_family_mapping_uses_training_labels_before_filtering_test():
    raw_labels = np.asarray(
        ["BENIGN", "DDoS"] * 39
        + ["BENIGN", "Web Attack – SQL Injection"] * 11,
        dtype=object,
    )
    families = np.asarray([map_family(label) for label in raw_labels], dtype=object)
    timestamps = np.arange(len(raw_labels), dtype=float) * 600
    dataset = {
        "x": np.column_stack((timestamps, np.arange(len(raw_labels)))),
        "y_family": families,
        "y_binary": np.where(families == "Benign", "benign", "attack"),
        "raw_labels": raw_labels,
        "group_ids": np.asarray(
            [f"Monday-burst-{index}" for index in range(len(raw_labels))]
        ),
        "day_ids": np.full(len(raw_labels), "Monday", dtype=object),
        "timestamps": timestamps,
        "feature_names": ["flow_duration", "packet_length_mean"],
    }

    training, test, split_info = _protocol_b_split(dataset)

    assert set(test["raw_labels"]).issubset({"BENIGN"})
    assert split_info["family_support_by_day"]["Monday"][
        "test_families_without_training_support"
    ] == ["WebAttack"]
    assert set(test["group_ids"]).isdisjoint(training["group_ids"])


def test_training_loader_groups_by_day_and_drops_duplicates(tmp_path):
    template = {
        "Flow ID": "flow-1",
        "Source IP": "10.0.0.1",
        "Destination IP": "10.0.0.2",
        "Source Port": 1234,
        "Destination Port": 443,
        "Flow Duration": 12,
        "Total Fwd Packets": 3,
        "Total Backward Packets": 2,
        "Total Length of Fwd Packets": 100,
        "Total Length of Bwd Packets": 50,
        "SYN Flag Count": 1,
        "ACK Flag Count": 2,
        "Label": "BENIGN",
    }
    capture_dates = {
        "Monday": "2017-07-03",
        "Tuesday": "2017-07-04",
        "Wednesday": "2017-07-05",
        "Thursday": "2017-07-06",
        "Friday": "2017-07-07",
    }
    for day, date in capture_dates.items():
        benign = dict(template, Timestamp=f"{date} 08:00:00", Label="BENIGN")
        attack = dict(template, **{
            "Flow ID": f"attack-{day}",
            "Source IP": "10.0.0.3",
            "Timestamp": f"{date} 08:00:30",
            "Flow Duration": 500,
            "Label": "DDoS",
        })
        rows = [benign, attack]
        if day == "Monday":
            rows.append(dict(benign))
        pd.DataFrame(rows).to_csv(tmp_path / f"{day}-capture.csv", index=False)
    config = {
        "seed": 12,
        "max_samples_per_day_family": 10,
        "chunk_size": 2,
    }

    data = _load_training_sample(tmp_path, "Wednesday", config)
    data_without_windows = _load_training_sample(
        tmp_path, "Wednesday", {**config, "window_feature_mode": "none"}
    )

    assert data["train_days"] == ["Friday", "Monday", "Thursday", "Tuesday"]
    assert data["holdout_files"] == ["Wednesday-capture.csv"]
    assert data["total_clean_rows"] == 8
    assert data["duplicate_counts"]["removed"] == 1
    assert "ratio_fwd_bwd_packets" in data["feature_names"]
    assert {
        "window_flow_count",
        "window_distinct_dst_ports",
        "window_distinct_dst_ips",
        "window_mean_packets",
        "window_mean_bytes",
    }.issubset(data["feature_names"])
    assert not {
        "source_ip", "destination_ip", "source_port", "destination_port",
        "timestamp", "flow_id",
    }.intersection(data["feature_names"])
    assert not any(name.startswith("window_") for name in data_without_windows["feature_names"])
    np.testing.assert_array_equal(data["group_ids"], data_without_windows["group_ids"])
    np.testing.assert_array_equal(data["y_family"], data_without_windows["y_family"])
    for day in data["train_days"]:
        day_groups = set(data["group_ids"][data["day_ids"] == day])
        other_groups = set(data["group_ids"][data["day_ids"] != day])
        assert day_groups.isdisjoint(other_groups)


def test_preprocessor_fits_scaler_on_training_rows_only():
    train = np.asarray([
        [0.0, 0.0, 1.0],
        [1.0, 2.0, 0.0],
        [2.0, 1.0, 3.0],
        [3.0, 4.0, 1.0],
    ])
    preprocessor = FoldPreprocessor(max_selected_features=3, seed=7)
    preprocessor.fit(train, np.asarray(["benign", "attack", "benign", "attack"]),
                     ["flow_duration", "packet_length_mean", "syn_flag_count"])
    assert preprocessor.fit_samples_ == len(train)
    np.testing.assert_allclose(preprocessor.scaler_.center_, np.median(train, axis=0))
    selected_indices = preprocessor.selected_indices_.copy()
    preprocessor.transform(np.asarray([[10000.0, -10000.0, 500.0]]))
    np.testing.assert_allclose(preprocessor.scaler_.center_, np.median(train, axis=0))
    np.testing.assert_array_equal(preprocessor.selected_indices_, selected_indices)


def test_detector_predicts_benign_and_attack_and_emits_family(tmp_path):
    bundle = {
        "feature_names": ["flow_duration"],
        "preprocessor": IdentityPreprocessor(),
        "binary_model": BinaryProbabilityModel(),
        "binary_model_kind": "random_forest",
        "binary_calibrator": IdentityCalibrator(),
        "binary_threshold": 0.5,
        "family_model": FamilyProbabilityModel(),
        "family_labels": ["DoS/DDoS"],
        "isolation_model": IsolationScoreModel(),
        "isolation_threshold": 0.9,
        "unknown_family_confidence": 0.35,
        "model_version": "test-version",
    }
    model_path = tmp_path / "detector.joblib"
    joblib.dump(bundle, model_path)
    detector = Detector(model_path, verify_artifacts=False)

    benign = detector.predict({"features": {"Flow Duration": 0.1}})
    attack = detector.predict({"features": {"Flow Duration": 0.9}})

    assert benign["available"] is True
    assert benign["is_attack"] is False
    assert benign["threat_class"] == "benign"
    assert attack["available"] is True
    assert attack["is_attack"] is True
    assert attack["attack_family"] == "DoS/DDoS"
    assert attack["threat_class"] == "DoS/DDoS"

    bundle["isolation_threshold"] = 0.05
    joblib.dump(bundle, model_path)
    unknown_attack = Detector(model_path, verify_artifacts=False).predict(
        {"features": {"Flow Duration": 0.9}}
    )
    assert unknown_attack["is_attack"] is True
    assert unknown_attack["attack_family"] == "UNKNOWN_ANOMALY"


def test_detector_computes_past_window_features_from_streaming_flows(tmp_path):
    bundle = {
        "feature_names": ["window_flow_count"],
        "preprocessor": IdentityPreprocessor(),
        "binary_model": BinaryProbabilityModel(),
        "binary_model_kind": "random_forest",
        "binary_calibrator": IdentityCalibrator(),
        "binary_threshold": 0.5,
        "family_model": FamilyProbabilityModel(),
        "family_labels": ["DoS/DDoS"],
        "isolation_model": IsolationScoreModel(),
        "isolation_threshold": 0.9,
        "unknown_family_confidence": 0.35,
        "model_version": "test-version",
    }
    model_path = tmp_path / "detector.joblib"
    joblib.dump(bundle, model_path)
    detector = Detector(model_path, verify_artifacts=False)

    def flow(timestamp):
        return {
            "features": {
                "Source IP": "10.0.0.1",
                "Destination IP": "10.0.0.2",
                "Destination Port": 443,
                "Timestamp": timestamp,
                "Flow Duration": 500_000,
                "Total Fwd Packets": 2,
                "Total Backward Packets": 1,
                "Total Length of Fwd Packets": 100,
                "Total Length of Bwd Packets": 40,
                "RST Flag Count": 0,
                "SYN Flag Count": 1,
                "ACK Flag Count": 0,
            }
        }

    first = detector.predict(flow("2020-01-01 00:00:00"))
    second = detector.predict(flow("2020-01-01 00:00:10"))
    batch_detector = Detector(model_path, verify_artifacts=False)
    batched = batch_detector.predict_batch([
        flow("2020-01-01 00:00:00"),
        flow("2020-01-01 00:00:10"),
    ])

    assert first["is_attack"] is False
    assert second["is_attack"] is True
    assert second["feature_coverage"] == 1.0
    assert [result["is_attack"] for result in batched] == [False, True]
    assert [result["attack_probability"] for result in batched] == [
        first["attack_probability"], second["attack_probability"]
    ]


def test_metrics_schema_validation():
    metrics = {
        "schema_version": 3,
        "model_version": "test",
        "evaluation_status": "complete",
        "binary": {},
        "per_held_out_day": {"Monday": {"status": "complete"}},
        "protocol_a": {
            "status": "complete",
            "expected_days": ["Monday"],
            "per_day": {"Monday": {"status": "complete"}},
            "group_overlap": 0,
            "mean_and_worst_day": {
                "recall": 0.9,
                "recall_at_fixed_fpr": 0.7,
                "precision": 0.9,
                "false_positive_rate": 0.01,
                "roc_auc": 0.95,
                "pr_auc": 0.93,
            },
        },
        "aggregate": {"status": "complete"},
    }
    validate_metrics_schema(metrics)
    partial = {
        **metrics,
        "evaluation_status": "incomplete",
        "protocol_a": {
            "status": "incomplete",
            "expected_days": ["Monday", "Tuesday"],
            "per_day": {
                "Monday": {"status": "complete"},
                "Tuesday": {"status": "incomplete"},
            },
            "group_overlap": 0,
            "mean_and_worst_day": {
                "recall": None,
                "recall_at_fixed_fpr": None,
                "precision": None,
                "false_positive_rate": None,
                "roc_auc": None,
                "pr_auc": None,
            },
        },
        "aggregate": {"status": "incomplete"},
        "per_held_out_day": {
            "Monday": {"status": "complete"},
            "Tuesday": {"status": "incomplete"},
        },
    }
    with pytest.raises(ValueError, match="required fields"):
        validate_metrics_schema({"schema_version": 2})
    validate_metrics_schema(partial)
    partial["protocol_a"]["mean_and_worst_day"]["recall"] = 0.9
    with pytest.raises(ValueError, match="Partial aggregates"):
        validate_metrics_schema(partial)


def test_resume_skips_only_complete_results_for_same_run(tmp_path):
    result_path = _outer_result_path(tmp_path, "Monday")
    result_path.write_text(
        '{"status":"complete","run_id":"run-a"}', encoding="utf-8"
    )
    assert _result_is_resumable(result_path, "run-a")
    assert not _result_is_resumable(result_path, "run-b")
    result_path.write_text(
        '{"status":"error","run_id":"run-a"}', encoding="utf-8"
    )
    assert not _result_is_resumable(result_path, "run-a")


def test_partial_aggregate_marks_missing_day_without_mean(tmp_path):
    result_path = _outer_result_path(tmp_path, "Monday")
    result_path.write_text(
        '{"status":"complete","run_id":"run-a","binary":'
        '{"recall":0.8,"support":{"attack":10,"benign":10}}}',
        encoding="utf-8",
    )
    aggregate = _aggregate_outer_results(
        tmp_path, ["Monday", "Tuesday"], "run-a"
    )
    assert aggregate["status"] == "incomplete"
    assert aggregate["incomplete_days"] == ["Tuesday"]
    assert aggregate["partial_results_are_not_aggregated"] is True
    assert all(
        value is None
        for value in aggregate["mean_and_worst_day"].values()
    )


def test_cache_key_changes_when_cleaning_config_changes(tmp_path):
    capture = tmp_path / "Monday-capture.csv"
    capture.write_text("Label,Flow Duration\nBENIGN,1\n", encoding="utf-8")
    config = {"chunk_size": 50000, "seed": 7}
    original = _cache_key(config, [capture])
    changed = _cache_key({**config, "chunk_size": 1000}, [capture])
    no_windows = _cache_key(
        {**config, "window_feature_mode": "none"}, [capture]
    )
    assert original != changed
    assert original != no_windows


def test_min_feasible_threshold_allows_configured_fpr():
    benign = np.array([0.1, 0.2, 0.3, 0.4, 0.5])
    threshold = _min_feasible_threshold(benign, 0.4)
    predicted = benign >= threshold
    assert predicted.sum() == 2
    assert _min_feasible_threshold(benign, 0.0) > benign.max()


def test_select_threshold_uses_lowest_feasible_group_bound():
    scores = np.array([0.9, 0.8, 0.1, 0.2, 0.6, 0.7])
    truth = np.array(
        ["attack", "attack", "benign", "benign", "benign", "benign"]
    )
    groups = np.array(
        ["day-a", "day-a", "day-a", "day-a", "day-b", "day-b"], dtype=object
    )
    config = {
        "max_false_positive_rate": 0.34,
        "threshold_objective": "worst_day_recall",
        "threshold_max_group_fpr": 0.34,
    }
    threshold, info = _select_threshold(scores, truth, groups, config)
    assert info["objective"] == "worst_day_recall"
    assert info["threshold_groups"] == 2
    assert info["pooled_false_positive_rate"] <= 0.34 + 1e-12
    assert max(info["group_false_positive_rate"].values()) <= 0.34 + 1e-12
    assert info["worst_group_recall"] == 1.0
    assert info["group_recall"] == {"day-a": 1.0}
    # day-b is benign-only, so its two-score 34% cap allows zero false
    # positives and forces the threshold above its highest benign score.
    assert threshold > 0.7
    assert info["group_false_positive_rate"]["day-b"] == 0.0


def test_select_threshold_fpr_objective_preserves_legacy_rule():
    scores = np.array([0.9, 0.8, 0.1, 0.2, 0.3])
    truth = np.array(["attack", "attack", "benign", "benign", "benign"])
    threshold, info = _select_threshold(
        scores, truth, None, {"max_false_positive_rate": 0.34, "threshold_objective": "fpr"}
    )
    assert threshold == _threshold_at_fpr(scores, truth, 0.34)
    assert info["objective"] == "fpr"


class _ConstantProbabilityModel:
    classes_ = ["benign", "attack"]

    def __init__(self, probability):
        self.probability = probability

    def predict_proba(self, values):
        return np.tile(
            [1.0 - self.probability, self.probability],
            (len(values), 1),
        )


def test_bundle_raw_score_averages_ensemble_members():
    from detector.train import _bundle_raw_score

    bundle = {
        "binary_models": [
            {"kind": "random_forest", "model": _ConstantProbabilityModel(0.2)},
            {"kind": "extra_trees", "model": _ConstantProbabilityModel(0.6)},
        ],
    }
    values = np.array([[0.0], [1.0]], dtype=np.float32)
    np.testing.assert_allclose(
        _bundle_raw_score(bundle, values), np.full(2, 0.4)
    )

    single = {
        "binary_model": _ConstantProbabilityModel(0.2),
        "binary_model_kind": "random_forest",
    }
    np.testing.assert_allclose(
        _bundle_raw_score(single, values), np.full(2, 0.2)
    )
