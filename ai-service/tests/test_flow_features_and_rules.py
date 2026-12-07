import numpy as np
import pandas as pd
from detector.features import (
    DEST_WINDOW_FEATURE_NAMES,
    WINDOW_FEATURE_NAMES,
    WINDOW_RATIO_FEATURE_NAMES,
    StreamingDestinationWindowFeatures,
    StreamingSourceWindowFeatures,
    compute_past_destination_window_features,
    compute_past_source_window_features,
    feature_columns,
    flow_group_ids,
    is_shortcut,
    make_features,
)
from detector.flow_rules import FlowFeatureRuleDetector


def _window_metadata():
    return pd.DataFrame({
        "source_ip": ["a", "a", "a", "a", "b"],
        "destination_ip": ["x", "y", "z", "w", "q"],
        "destination_port": [80, 81, 80, 80, 443],
        "timestamp": [
            "2020-01-01 00:00:00",
            "2020-01-01 00:00:10",
            "2020-01-01 00:00:10",
            "2020-01-01 00:01:10",
            "2020-01-01 00:01:15",
        ],
        "duration_us": [500_000, 2_000_000, 300_000, 700_000, 100_000],
        "forward_packets": [3, 5, 4, 6, 1],
        "backward_packets": [0, 1, 2, 3, 0],
        "forward_bytes": [30, 50, 40, 60, 10],
        "backward_bytes": [0, 5, 4, 6, 0],
        "rst_flag_count": [0, 1, 0, 0, 0],
        "syn_flag_count": [1, 1, 1, 1, 0],
        "ack_flag_count": [0, 1, 0, 1, 0],
    })


def test_source_window_uses_only_strictly_earlier_flows_in_last_60_seconds():
    result = compute_past_source_window_features(_window_metadata())
    columns = {name: index for index, name in enumerate(WINDOW_FEATURE_NAMES)}

    assert result[0, columns["window_flow_count"]] == 0
    assert result[1, columns["window_flow_count"]] == 1
    assert result[2, columns["window_flow_count"]] == 1
    assert result[2, columns["window_distinct_dst_ports"]] == 1
    assert result[3, columns["window_flow_count"]] == 2
    assert result[3, columns["window_distinct_dst_ports"]] == 2
    assert result[3, columns["window_distinct_dst_ips"]] == 2
    assert result[3, columns["window_short_flow_share"]] == 0.5
    assert result[3, columns["window_rst_or_no_reply_share"]] == 0.5
    assert result[3, columns["window_mean_packets"]] == 6
    assert result[3, columns["window_mean_bytes"]] == 49.5
    assert result[3, columns["window_syn_only_flow_count"]] == 1
    assert result[3, columns["window_same_service_flow_count"]] == 1
    assert result[4, columns["window_flow_count"]] == 0


def test_window_features_cover_10s_60s_and_300s_scales():
    result = compute_past_source_window_features(_window_metadata())
    # Row 3 is source "a" at +70s; earlier "a" flows are at +0s and +10s (x2).
    # 60s keeps the two +10s flows, 10s keeps none, 300s keeps all three.
    # Per-scale blocks are 16 columns: 9 base aggregates + 7 normalized extras.
    assert result.shape[1] == 48
    assert result[3, 0] == 2    # window_flow_count (60s)
    assert result[3, 16] == 0   # window10s_flow_count
    assert result[3, 32] == 3   # window300s_flow_count
    # Normalized extras: entropy/rates/shares are bounded, counts are not added.
    assert 0.0 <= result[3, 9] <= 1.0   # window_port_entropy
    assert 0.0 <= result[3, 10] <= 1.0  # window_peer_entropy
    assert result[3, 12] == 2 / 60       # window_flows_per_second (60s)
    assert result[3, 28] == 0 / 10       # window10s_flows_per_second
    assert result[3, 44] == 3 / 300      # window300s_flows_per_second


def test_streaming_and_offline_source_window_features_match_including_ties():
    metadata = _window_metadata()
    offline = compute_past_source_window_features(metadata)
    streaming = StreamingSourceWindowFeatures()
    online = np.asarray([
        streaming.observe(row.to_dict())
        for _, row in metadata.iterrows()
    ])

    np.testing.assert_array_equal(online, offline)


def test_streaming_and_offline_window_features_match_interleaved_sources():
    metadata = pd.DataFrame({
        "source_ip": ["a", "b", "a", "b", "a", "c", "b"],
        "destination_ip": ["x", "p", "y", "q", "x", "r", "p"],
        "destination_port": [80, 22, 81, 22, 80, 443, 23],
        "timestamp": [
            "2020-01-01 00:00:00",
            "2020-01-01 00:00:05",
            "2020-01-01 00:00:20",
            "2020-01-01 00:00:30",
            "2020-01-01 00:01:10",
            "2020-01-01 00:01:20",
            "2020-01-01 00:01:30",
        ],
        "duration_us": [100_000, 2_000_000, 300_000, 400_000, 500_000,
                        100_000, 2_000_000],
        "forward_packets": [1, 4, 2, 5, 3, 1, 6],
        "backward_packets": [0, 2, 1, 0, 2, 0, 3],
        "forward_bytes": [10, 40, 20, 50, 30, 10, 60],
        "backward_bytes": [0, 8, 4, 0, 6, 0, 9],
        "rst_flag_count": [0, 0, 1, 0, 0, 0, 0],
        "syn_flag_count": [1, 1, 1, 0, 1, 1, 0],
        "ack_flag_count": [0, 1, 0, 0, 1, 0, 1],
    })
    offline = compute_past_source_window_features(metadata)
    streaming = StreamingSourceWindowFeatures()
    online = np.asarray([
        streaming.observe(row.to_dict())
        for _, row in metadata.iterrows()
    ])

    np.testing.assert_array_equal(online, offline)
    columns = {name: index for index, name in enumerate(WINDOW_FEATURE_NAMES)}
    assert offline[4, columns["window_flow_count"]] == 1
    assert offline[6, columns["window_flow_count"]] == 1


def _dest_window_metadata():
    return pd.DataFrame({
        "source_ip": ["a", "b", "a", "c", "b"],
        "destination_ip": ["x", "x", "x", "y", "x"],
        "destination_port": [80, 80, 81, 443, 80],
        "timestamp": [
            "2020-01-01 00:00:00",
            "2020-01-01 00:00:10",
            "2020-01-01 00:00:20",
            "2020-01-01 00:00:15",
            "2020-01-01 00:01:10",
        ],
        "duration_us": [500_000, 2_000_000, 300_000, 700_000, 100_000],
        "forward_packets": [3, 5, 4, 6, 1],
        "backward_packets": [0, 1, 2, 3, 0],
        "forward_bytes": [30, 50, 40, 60, 10],
        "backward_bytes": [0, 5, 4, 6, 0],
        "rst_flag_count": [0, 1, 0, 0, 0],
        "syn_flag_count": [1, 1, 1, 1, 0],
        "ack_flag_count": [0, 1, 0, 1, 0],
    })


def test_destination_window_uses_only_strictly_earlier_flows_to_same_host():
    result = compute_past_destination_window_features(_dest_window_metadata())
    columns = {name: index for index, name in enumerate(DEST_WINDOW_FEATURE_NAMES)}

    # First flow to x sees nothing; flows to y are a different key.
    assert result[0, columns["dest_window_flow_count"]] == 0
    assert result[3, columns["dest_window_flow_count"]] == 0
    # Second flow to x sees the first; distinct sources = {a}.
    assert result[1, columns["dest_window_flow_count"]] == 1
    assert result[1, columns["dest_window_distinct_src_ips"]] == 1
    # Third flow to x sees two earlier flows from sources {a, b}.
    assert result[2, columns["dest_window_flow_count"]] == 2
    assert result[2, columns["dest_window_distinct_src_ips"]] == 2
    assert result[2, columns["dest_window_distinct_dst_ports"]] == 1
    # Last flow to x at +70s: the t0 flow expired, t+10 and t+20 remain.
    assert result[4, columns["dest_window_flow_count"]] == 2
    assert result[4, columns["dest_window_distinct_src_ips"]] == 2


def test_streaming_and_offline_destination_window_features_match():
    metadata = _dest_window_metadata()
    offline = compute_past_destination_window_features(metadata)
    streaming = StreamingDestinationWindowFeatures()
    online = np.asarray([
        streaming.observe(row.to_dict())
        for _, row in metadata.iterrows()
    ])

    np.testing.assert_array_equal(online, offline)


def test_make_features_emits_destination_window_columns_in_full_mode():
    metadata = _dest_window_metadata()
    source_window = compute_past_source_window_features(metadata)
    dest_window = compute_past_destination_window_features(metadata)
    frame = metadata[["duration_us"]].rename(columns={"duration_us": "Flow Duration"})
    source_columns, _ = feature_columns(list(frame.columns))
    features = make_features(
        frame,
        source_columns,
        source_window,
        window_feature_mode="full",
        dest_window_features=dest_window,
    )

    assert set(DEST_WINDOW_FEATURE_NAMES).issubset(features.columns)
    assert "dest_window_sources_per_flow" in features.columns
    assert "dest_window_ports_per_flow" in features.columns

    ratio_features = make_features(
        frame,
        source_columns,
        source_window,
        window_feature_mode="ratios_only",
        dest_window_features=dest_window,
    )
    assert not set(DEST_WINDOW_FEATURE_NAMES) & set(ratio_features.columns)


def test_raw_identifiers_are_excluded_but_aggregates_remain_model_features():
    source, names = feature_columns([
        "Source IP",
        "Destination IP",
        "Source Port",
        "Destination Port",
        "Timestamp",
        "Flow ID",
        "Flow Duration",
    ])
    assert source == ["Flow Duration"]
    assert names == ["flow_duration"]
    assert "window_distinct_dst_ports" in WINDOW_FEATURE_NAMES
    assert all(not is_shortcut(name) for name in WINDOW_FEATURE_NAMES)


def test_ratio_only_window_mode_keeps_only_ratios_and_shares():
    frame = pd.DataFrame({
        "Flow Duration": [500_000, 2_000_000],
        "Source IP": ["a", "a"],
        "Destination IP": ["x", "y"],
        "Destination Port": [80, 443],
        "Timestamp": ["2020-01-01 00:00:00", "2020-01-01 00:00:10"],
    })
    source_columns, _ = feature_columns(list(frame.columns))
    window_features = compute_past_source_window_features(_window_metadata())
    ratio_features = make_features(
        frame,
        source_columns,
        window_features[:2],
        window_feature_mode="ratios_only",
    )

    assert set(WINDOW_RATIO_FEATURE_NAMES).issubset(ratio_features.columns)
    assert not set(WINDOW_FEATURE_NAMES).difference(WINDOW_RATIO_FEATURE_NAMES) & set(
        ratio_features.columns
    )
    assert ratio_features.loc[1, "window_ports_per_flow"] == 1.0
    assert ratio_features.loc[1, "window_hosts_per_flow"] == 1.0
    assert all(not is_shortcut(name) for name in WINDOW_RATIO_FEATURE_NAMES)


def test_flow_burst_groups_do_not_split_when_family_labels_differ():
    frame = pd.DataFrame({
        "Source IP": ["10.0.0.1", "10.0.0.1"],
        "Timestamp": [
            "2017-07-03 08:00:00",
            "2017-07-03 08:04:59",
        ],
    })

    groups = flow_group_ids(frame, "Monday")

    assert groups[0] == groups[1]


def test_flow_rules_fire_on_synthetic_scan_and_flood_fixtures():
    features = pd.DataFrame({
        "window_flow_count": [20, 20, 8, 120],
        "window_distinct_dst_ports": [20, 0, 0, 0],
        "window_distinct_dst_ips": [1, 1, 1, 1],
        "window_short_flow_share": [0.2, 0.2, 0.75, 0.2],
        "window_syn_only_flow_count": [0, 20, 0, 0],
        "window_same_service_flow_count": [0, 0, 8, 0],
        "flow_duration": [2_000_000, 2_000_000, 100, 2_000_000],
        "syn_flag_count": [0, 1, 0, 0],
        "ack_flag_count": [1, 0, 1, 1],
    })

    result = FlowFeatureRuleDetector().predict(features)

    assert result.labels.tolist() == [
        "Recon", "DoS/DDoS", "BruteForce", "UNKNOWN_ANOMALY"
    ]
    assert result.scores[0] > 0
    assert result.fired_rules[0] == ("scan_breadth",)
    assert result.fired_rules[1] == ("syn_flood_rate",)
    assert np.all(result.scores > 0)


def test_rule_calibration_holds_fpr_target_with_float32_ties_at_quantile():
    benign_count = 1_000
    flow_counts = np.zeros(benign_count, dtype=np.float32)
    flow_counts[989:] = 1_000.0
    features = pd.DataFrame({
        "window_flow_count": flow_counts,
        "window_distinct_dst_ports": np.zeros(benign_count),
        "window_distinct_dst_ips": np.zeros(benign_count),
        "window_short_flow_share": np.zeros(benign_count),
        "window_syn_only_flow_count": np.zeros(benign_count),
        "window_same_service_flow_count": np.zeros(benign_count),
        "flow_duration": np.full(benign_count, 2_000_000.0),
        "syn_flag_count": np.zeros(benign_count),
        "ack_flag_count": np.ones(benign_count),
    })
    labels = np.full(benign_count, "benign")

    detector = FlowFeatureRuleDetector().fit(features, labels, target_fpr=0.01)

    assert detector.calibration is not None
    assert all(
        fpr <= 0.01
        for fpr in detector.calibration["training_benign_fpr_by_rule"].values()
    )
    predictions = detector.predict(features)
    assert not np.any(predictions.scores > 0)


def test_rule_calibration_meets_training_benign_fpr_target():
    rng = np.random.default_rng(42)
    benign = pd.DataFrame({
        "window_flow_count": rng.integers(0, 180, size=2_000),
        "window_distinct_dst_ports": rng.integers(0, 35, size=2_000),
        "window_distinct_dst_ips": rng.integers(0, 35, size=2_000),
        "window_short_flow_share": rng.random(2_000),
        "window_syn_only_flow_count": rng.integers(0, 30, size=2_000),
        "window_same_service_flow_count": rng.integers(0, 20, size=2_000),
        "flow_duration": rng.integers(0, 2_000_000, size=2_000),
        "syn_flag_count": rng.integers(0, 3, size=2_000),
        "ack_flag_count": rng.integers(0, 3, size=2_000),
    })
    detector = FlowFeatureRuleDetector().fit(
        benign, np.full(len(benign), "benign"), target_fpr=0.01
    )

    assert detector.calibration is not None
    assert all(
        fpr <= 0.01
        for fpr in detector.calibration["training_benign_fpr_by_rule"].values()
    )
    fixture = pd.DataFrame({
        "window_flow_count": [1_000],
        "window_distinct_dst_ports": [1_000],
        "window_distinct_dst_ips": [1],
        "window_short_flow_share": [1.0],
        "window_syn_only_flow_count": [1_000],
        "window_same_service_flow_count": [1_000],
        "flow_duration": [100],
        "syn_flag_count": [1],
        "ack_flag_count": [0],
    })
    assert detector.predict(fixture).scores[0] > 0
