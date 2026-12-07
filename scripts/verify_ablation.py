"""Verification ablation study for Tuesday and Thursday.

Runs 4 variants on the same folds and seed:
1. Full model (current)
2. Without destination-side windows
3. Without absolute counts (ratios only)
4. Without both (no dest windows + no absolute counts)

Reports per-day recall at deployed threshold, 1% and 5% FPR, plus ROC-AUC.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ai-service"))
from detector import train
from detector.features import (
    ALL_DEST_WINDOW_FEATURE_NAMES,
    ALL_WINDOW_FEATURE_NAMES,
    WINDOW_RATIO_FEATURE_NAMES,
    DEST_WINDOW_RATIO_FEATURE_NAMES,
)

# Absolute count features to remove for "ratios_only" mode
ABSOLUTE_COUNT_FEATURES = {
    "window_flow_count",
    "window_distinct_dst_ports",
    "window_distinct_dst_ips",
    "window_mean_packets",
    "window_mean_bytes",
    "window_syn_only_flow_count",
    "window_same_service_flow_count",
    # Multi-scale versions
    "window10s_flow_count",
    "window10s_distinct_dst_ports",
    "window10s_distinct_dst_ips",
    "window10s_mean_packets",
    "window10s_mean_bytes",
    "window10s_syn_only_flow_count",
    "window10s_same_service_flow_count",
    "window300s_flow_count",
    "window300s_distinct_dst_ports",
    "window300s_distinct_dst_ips",
    "window300s_mean_packets",
    "window300s_mean_bytes",
    "window300s_syn_only_flow_count",
    "window300s_same_service_flow_count",
    # Destination-side absolute counts
    "dest_window_flow_count",
    "dest_window_distinct_dst_ports",
    "dest_window_distinct_src_ips",
    "dest_window_mean_packets",
    "dest_window_mean_bytes",
    "dest_window_syn_only_flow_count",
    "dest_window_same_service_flow_count",
    "dest_window10s_flow_count",
    "dest_window10s_distinct_dst_ports",
    "dest_window10s_distinct_src_ips",
    "dest_window10s_mean_packets",
    "dest_window10s_mean_bytes",
    "dest_window10s_syn_only_flow_count",
    "dest_window10s_same_service_flow_count",
    "dest_window300s_flow_count",
    "dest_window300s_distinct_dst_ports",
    "dest_window300s_distinct_src_ips",
    "dest_window300s_mean_packets",
    "dest_window300s_mean_bytes",
    "dest_window300s_syn_only_flow_count",
    "dest_window300s_same_service_flow_count",
}

# Ratio features to keep for "ratios_only" mode
RATIO_FEATURES = {
    *WINDOW_RATIO_FEATURE_NAMES,
    *DEST_WINDOW_RATIO_FEATURE_NAMES,
    # Share features (these are ratios)
    "window_short_flow_share",
    "window_rst_or_no_reply_share",
    "window10s_short_flow_share",
    "window10s_rst_or_no_reply_share",
    "window300s_short_flow_share",
    "window300s_rst_or_no_reply_share",
    "dest_window_short_flow_share",
    "dest_window_rst_or_no_reply_share",
    "dest_window10s_short_flow_share",
    "dest_window10s_rst_or_no_reply_share",
    "dest_window300s_short_flow_share",
    "dest_window300s_rst_or_no_reply_share",
}


def _filter_features(
    features: list[str],
    mode: str,
) -> list[str]:
    """Filter features based on ablation mode."""
    if mode == "full":
        return features
    if mode == "no_dest":
        return [f for f in features if not f.startswith("dest_window")]
    if mode == "ratios_only":
        # Keep only ratio/share features from source windows
        return [f for f in features if f in RATIO_FEATURES]
    if mode == "no_dest_ratios":
        # Keep only ratio/share features, no destination windows
        return [f for f in features if f in RATIO_FEATURES and not f.startswith("dest_window")]
    raise ValueError(f"Unknown mode: {mode}")


def _recall_at_fpr(
    scores: np.ndarray,
    truth: np.ndarray,
    target_fpr: float,
) -> float | None:
    """Calculate recall at a specific FPR threshold."""
    benign = scores[truth == "benign"]
    attack = scores[truth == "attack"]
    if len(benign) == 0 or len(attack) == 0:
        return None
    threshold = float(np.quantile(benign, 1.0 - target_fpr))
    return float(np.mean(attack >= threshold))


def _evaluate_day_with_mode(
    day: str,
    mode: str,
    dataset_dir: Path,
    cache_dir: Path,
    config: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate a single day with a specific feature mode."""
    started = time.monotonic()

    # Load training data
    inner = train._load_training_sample(
        dataset_dir,
        day,
        config,
        cache_dir,
        sample_cap=int(config["max_samples_per_day_family"]),
    )
    inner["x"] = inner["x"].astype(np.float32, copy=False)

    # Filter features based on mode
    all_features = list(inner["feature_names"])
    filtered_features = _filter_features(all_features, mode)
    feature_indices = [all_features.index(f) for f in filtered_features]
    inner["x"] = inner["x"][:, feature_indices]
    inner["feature_names"] = filtered_features

    # Run CV
    cv = train._binary_cv(
        inner,
        config,
        inner["day_ids"],
        train.LeaveOneGroupOut(),
        threshold_groups=inner["day_ids"],
    )

    # Load outer training data
    training = train._load_training_sample(
        dataset_dir,
        day,
        config,
        cache_dir,
        sample_cap=int(config["max_outer_train_samples_per_day_family"]),
    )
    training["x"] = training["x"][:, feature_indices]
    training["x"] = training["x"].astype(np.float32, copy=False)
    training["feature_names"] = filtered_features

    # Fit pipeline
    bundle = train._fit_selected_pipeline(
        training,
        cv,
        config,
        f"verify-{mode}-{day}",
        lofo_cache_dir=None,
    )

    # Load test data
    chunks = list(train._load_holdout(
        dataset_dir,
        day,
        config,
        training["feature_names"],
        training["seen_row_hashes"],
        training["duplicate_counts"],
        set(training["rare_raw_labels"]),
        cache_dir,
    ))
    if not chunks:
        raise ValueError(f"No valid held-out rows for {day}")

    values = np.concatenate([chunk[0] for chunk in chunks])
    values = values[:, feature_indices].astype(np.float32, copy=False)
    family_labels = np.concatenate([chunk[1] for chunk in chunks])
    raw_labels = np.concatenate([chunk[2] for chunk in chunks])
    groups = np.concatenate([chunk[3] for chunk in chunks])
    timestamps = np.concatenate([chunk[4] for chunk in chunks])

    train.assert_no_group_overlap(training["group_ids"], groups)

    test = {
        "x": values,
        "y_family": family_labels,
        "y_binary": np.where(family_labels == "Benign", "benign", "attack"),
        "raw_labels": raw_labels,
        "group_ids": groups,
        "timestamps": timestamps,
        "day_ids": np.full(len(values), day, dtype=object),
    }

    # Predict
    prediction = train._prediction_arrays(bundle, test)
    scores = np.asarray(prediction["scores"], dtype=float)
    threshold = float(bundle["binary_threshold"])
    predicted = np.where(scores >= threshold, "attack", "benign")

    # Calculate metrics
    summary = train._binary_summary(test["y_binary"], predicted, scores)
    support = summary["support"]

    recall_at_1pct_fpr = _recall_at_fpr(scores, test["y_binary"], 0.01)
    recall_at_5pct_fpr = _recall_at_fpr(scores, test["y_binary"], 0.05)

    result = {
        "day": day,
        "mode": mode,
        "model": cv["selected_binary_model"],
        "threshold": threshold,
        "support": {
            "attack": int(support["attack"]),
            "benign": int(support["benign"]),
            "total": len(test["x"]),
        },
        "metrics": {
            "recall_at_threshold": summary.get("recall"),
            "precision": summary.get("precision"),
            "false_positive_rate": summary.get("false_positive_rate"),
            "roc_auc": summary.get("roc_auc"),
            "pr_auc": summary.get("pr_auc"),
        },
        "recall_at_fpr": {
            "1pct": recall_at_1pct_fpr,
            "5pct": recall_at_5pct_fpr,
        },
        "feature_count": len(filtered_features),
        "selected_features": list(bundle["preprocessor"].feature_names_),
        "elapsed_seconds": time.monotonic() - started,
    }

    if support["attack"] == 0:
        result["metrics"]["recall_at_threshold"] = None
        result["metrics"]["precision"] = None
        result["metrics"]["roc_auc"] = None
        result["metrics"]["pr_auc"] = None
        result["recall_at_fpr"]["1pct"] = None
        result["recall_at_fpr"]["5pct"] = None

    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Verification ablation study")
    parser.add_argument(
        "--days",
        nargs="+",
        default=["Tuesday", "Thursday"],
        help="Days to evaluate (default: Tuesday Thursday)",
    )
    parser.add_argument(
        "--modes",
        nargs="+",
        default=["full", "no_dest", "ratios_only", "no_dest_ratios"],
        help="Ablation modes (default: full no_dest ratios_only no_dest_ratios)",
    )
    parser.add_argument(
        "--inner-cap",
        type=int,
        default=50000,
        help="Inner training sample cap per day/family",
    )
    parser.add_argument(
        "--outer-cap",
        type=int,
        default=100000,
        help="Outer training sample cap per day/family",
    )
    args = parser.parse_args()

    config = train._read_config(train.DEFAULT_CONFIG)
    config["max_samples_per_day_family"] = args.inner_cap
    config["max_outer_train_samples_per_day_family"] = args.outer_cap
    config["diagnostic_n_jobs"] = 1

    dataset_dir = train._resolve_dataset_dir(config)
    cache_dir = train._cache_root(dataset_dir, config)

    if not (cache_dir / "manifest.json").is_file():
        train._prepare_day_cache(dataset_dir, config)

    results: dict[str, dict[str, Any]] = {}
    for day in args.days:
        for mode in args.modes:
            print(f"Evaluating {day} with mode={mode}...", flush=True)
            try:
                result = _evaluate_day_with_mode(
                    day, mode, dataset_dir, cache_dir, config
                )
                results[f"{day}_{mode}"] = result
                print(
                    f"  {day}/{mode}: recall@thr={result['metrics']['recall_at_threshold']:.4f}, "
                    f"recall@1%={result['recall_at_fpr']['1pct']:.4f}, "
                    f"recall@5%={result['recall_at_fpr']['5pct']:.4f}, "
                    f"roc_auc={result['metrics']['roc_auc']:.4f}, "
                    f"fpr={result['metrics']['false_positive_rate']:.4f}, "
                    f"features={result['feature_count']}, "
                    f"time={result['elapsed_seconds']:.1f}s",
                    flush=True,
                )
            except Exception as exc:
                print(f"  ERROR: {exc}", flush=True)
                results[f"{day}_{mode}"] = {
                    "day": day,
                    "mode": mode,
                    "error": str(exc),
                }

    # Save results
    output_path = (
        Path(__file__).resolve().parents[1]
        / "results"
        / "verification_ablation.json"
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(results, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    print(f"\nResults saved to {output_path}", flush=True)

    # Print summary table
    print("\n" + "=" * 120, flush=True)
    print(f"{'Day':<10} {'Mode':<20} {'Recall@Thr':<12} {'Recall@1%FPR':<14} {'Recall@5%FPR':<14} {'ROC-AUC':<10} {'FPR':<10} {'Feats':<6}", flush=True)
    print("=" * 120, flush=True)
    for day in args.days:
        for mode in args.modes:
            key = f"{day}_{mode}"
            result = results.get(key, {})
            if "error" in result:
                print(f"{day:<10} {mode:<20} ERROR: {result['error']}", flush=True)
            else:
                metrics = result["metrics"]
                recall_thr = metrics.get("recall_at_threshold")
                recall_1pct = result["recall_at_fpr"]["1pct"]
                recall_5pct = result["recall_at_fpr"]["5pct"]
                roc_auc = metrics.get("roc_auc")
                fpr = metrics.get("false_positive_rate")
                feats = result["feature_count"]

                print(
                    f"{day:<10} {mode:<20} "
                    f"{recall_thr:.4f if recall_thr is not None else 'N/A':<12} "
                    f"{recall_1pct:.4f if recall_1pct is not None else 'N/A':<14} "
                    f"{recall_5pct:.4f if recall_5pct is not None else 'N/A':<14} "
                    f"{roc_auc:.4f if roc_auc is not None else 'N/A':<10} "
                    f"{fpr:.4f if fpr is not None else 'N/A':<10} "
                    f"{feats:<6}",
                    flush=True,
                )
    print("=" * 120, flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
