from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import re
import sys
import time
import traceback
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import (
    ExtraTreesClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import GroupKFold, LeaveOneGroupOut, ParameterSampler

try:
    from lightgbm import LGBMClassifier, early_stopping
except ImportError as exc:
    raise ImportError("LightGBM is required; install ai-service/requirements.txt") from exc

from detector import artifacts, routing
from detector.features import (
    ALL_DEST_WINDOW_FEATURE_NAMES,
    ALL_WINDOW_FEATURE_NAMES,
    FAMILY_LABELS,
    compute_past_destination_window_features,
    compute_past_source_window_features,
    feature_columns,
    flow_group_ids,
    make_features,
    map_family,
    normalize_name,
    parse_flow_timestamps,
    raw_attack_label,
)
from detector.flow_rules import FlowFeatureRuleDetector
from detector.model_input import model_input_for_estimator as _model_input
from detector.pipeline import FoldPreprocessor

ROOT = Path(__file__).resolve().parents[2]
MODEL_DIR = ROOT / "models"
DEFAULT_CONFIG = ROOT / "config" / "cicids_detector.json"
METRIC_SCHEMA_VERSION = 3
BASELINE = {
    "accuracy": 0.8559,
    "macro_f1": 0.8440,
    "attack_recall": 0.8486,
    "attack_precision": 0.9291,
    "false_positive_rate": 1556 / 12000,
    "source": "previous class-capped Tuesday/Wednesday holdout",
}


def assert_no_group_overlap(train_groups: Any, test_groups: Any) -> None:
    overlap = set(train_groups) & set(test_groups)
    if overlap:
        raise AssertionError(f"Flow-burst groups overlap between splits: {len(overlap)}")


def validate_metrics_schema(metrics: dict[str, Any]) -> None:
    required = {
        "schema_version", "model_version", "evaluation_status", "binary",
        "per_held_out_day", "protocol_a", "aggregate",
    }
    missing = required - set(metrics)
    if missing:
        raise ValueError(f"Metrics file is missing required fields: {sorted(missing)}")
    protocol = metrics["protocol_a"]
    if protocol.get("group_overlap") != 0:
        raise ValueError("Protocol A must report zero group overlap")
    expected_days = protocol.get("expected_days", [])
    if not expected_days:
        raise ValueError("Protocol A must list its expected capture days")
    per_day = protocol.get("per_day", {})
    if set(per_day) != set(expected_days):
        raise ValueError("Protocol A must include every expected day as complete or incomplete")
    complete = protocol.get("status") == "complete"
    if complete:
        if any(per_day[day].get("status") != "complete" for day in expected_days):
            raise ValueError("A complete aggregate cannot contain incomplete days")
        for field in (
            "recall", "precision", "false_positive_rate", "roc_auc", "pr_auc",
            "recall_at_fixed_fpr",
        ):
            if protocol.get("mean_and_worst_day", {}).get(field) is None:
                raise ValueError(f"Complete aggregate is missing mean {field}")
    else:
        if any(value is not None for value in protocol.get("mean_and_worst_day", {}).values()):
            raise ValueError("Partial aggregates must not present mean or worst-day metrics")
    if metrics["evaluation_status"] != protocol.get("status"):
        raise ValueError("Evaluation status must agree with the Protocol A aggregate")
    if metrics["aggregate"].get("status") != protocol.get("status"):
        raise ValueError("Aggregate status must agree with the Protocol A aggregate")
    if not isinstance(metrics["per_held_out_day"], dict):
        raise ValueError("per_held_out_day must be an object")


def _weekday(filename: str) -> str | None:
    match = re.search(
        r"(monday|tuesday|wednesday|thursday|friday)",
        filename.lower(),
    )
    return match.group(1).capitalize() if match else None


def _read_config(path: Path) -> dict[str, Any]:
    config = json.loads(path.read_text(encoding="utf-8"))
    required = {
        "seed", "primary_data_dir", "fallback_data_dir", "final_holdout_day",
        "max_samples_per_day_family", "chunk_size", "max_false_positive_rate",
        "unknown_family_confidence", "max_selected_features",
        "hyperparameter_search_trials", "correlation_threshold", "near_constant_variance",
        "binary_estimators", "family_estimators", "protocol_b_estimators",
        "max_outer_train_samples_per_day_family", "max_hyperparameter_trials",
        "max_candidate_models", "smoke_fraction", "evaluation_log",
        "outer_fit_estimators", "max_inner_cv_estimators",
    }
    missing = required - set(config)
    if missing:
        raise ValueError(f"Detector config is missing fields: {sorted(missing)}")
    if not 0 < float(config["max_false_positive_rate"]) < 1:
        raise ValueError("max_false_positive_rate must be between zero and one")
    if int(config["max_samples_per_day_family"]) < 1 or int(config["chunk_size"]) < 1:
        raise ValueError("Sample cap and chunk size must be positive")
    if not 1 <= int(config["max_hyperparameter_trials"]) <= 10:
        raise ValueError("max_hyperparameter_trials must be between 1 and 10")
    if not 1 <= int(config["max_candidate_models"]) <= 3:
        raise ValueError("max_candidate_models must be between 1 and 3")
    if int(config["max_outer_train_samples_per_day_family"]) < int(
        config["max_samples_per_day_family"]
    ):
        raise ValueError(
            "Outer training cap must be at least the inner-selection cap"
        )
    if not 0 < float(config["smoke_fraction"]) <= 0.02:
        raise ValueError("smoke_fraction must be greater than zero and at most 0.02")
    if int(config["outer_fit_estimators"]) < 1 or int(config["max_inner_cv_estimators"]) < 1:
        raise ValueError("Estimator budgets must be positive")
    threshold_objective = str(config.get("threshold_objective", "fpr"))
    if threshold_objective not in {"fpr", "mean_recall", "worst_day_recall"}:
        raise ValueError(f"Unsupported threshold_objective: {threshold_objective}")
    group_fpr = config.get("threshold_max_group_fpr")
    if group_fpr is not None and not 0 < float(group_fpr) < 1:
        raise ValueError("threshold_max_group_fpr must be between zero and one")
    ensemble_size = int(config.get("binary_ensemble_size", 1))
    if not 1 <= ensemble_size <= 3:
        raise ValueError("binary_ensemble_size must be between 1 and 3")
    return config


def _resolve_dataset_dir(config: dict[str, Any]) -> Path:
    primary = ROOT / config["primary_data_dir"]
    fallback = ROOT / config["fallback_data_dir"]
    for candidate in (primary, fallback):
        if candidate.is_dir() and list(candidate.glob("*.csv")):
            return candidate
    raise FileNotFoundError(
        f"No CICIDS CSV files found in {primary} or {fallback}"
    )


def _cache_key(
    config: dict[str, Any],
    dataset_files: list[Path],
    sample_fraction: float | None = None,
) -> str:
    cleaning_config = {
        "version": 3,
        "chunk_size": int(config["chunk_size"]),
        "sample_fraction": sample_fraction,
        "sample_seed": int(config["seed"]),
        "feature_engineering": 6,
        "label_cleaning": 1,
    }
    window_feature_mode = str(config.get("window_feature_mode", "full"))
    if window_feature_mode != "full":
        cleaning_config["window_feature_mode"] = window_feature_mode
    manifest = [
        {
            "name": path.name,
            "size": path.stat().st_size,
            "modified_ns": path.stat().st_mtime_ns,
        }
        for path in sorted(dataset_files)
    ]
    payload = json.dumps(
        {"cleaning": cleaning_config, "files": manifest},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:20]


def _cache_root(
    dataset_dir: Path,
    config: dict[str, Any],
    sample_fraction: float | None = None,
) -> Path:
    files = sorted(dataset_dir.glob("*.csv"))
    key = _cache_key(config, files, sample_fraction)
    return ROOT / "data" / "cache" / key


def _iter_cached_file(
    cache_dir: Path,
    day: str,
    filename: str,
) -> Iterator[tuple[pd.DataFrame, np.ndarray, np.ndarray, np.ndarray, list[str], np.ndarray]]:
    manifest = json.loads((cache_dir / "manifest.json").read_text(encoding="utf-8"))
    file_entry = manifest["files_by_day"].get(day, {}).get(filename)
    if file_entry is None:
        raise FileNotFoundError(f"Cached capture is missing: {day}/{filename}")
    feature_names = manifest["feature_names"]
    for relative_path in file_entry["chunks"]:
        with np.load(cache_dir / relative_path, allow_pickle=False) as data:
            yield (
                pd.DataFrame(data["x"], columns=feature_names),
                data["families"].astype(str),
                data["raw_labels"].astype(str),
                data["groups"].astype(str),
                feature_names,
                data["timestamps"].astype(np.float64, copy=False),
            )


def _window_features_for_day(
    paths: list[Path],
    chunk_size: int,
) -> dict[str, dict[str, np.ndarray]]:
    aliases = {
        "source_ip": ("sourceip", "srcip"),
        "destination_ip": ("destinationip", "dstip"),
        "destination_port": ("destinationport", "dstport"),
        "timestamp": ("timestamp",),
        "duration_us": ("flowduration",),
        "forward_packets": ("totalfwdpackets",),
        "backward_packets": ("totalbackwardpackets",),
        "forward_bytes": ("totallengthoffwdpackets", "subflowfwdbytes"),
        "backward_bytes": ("totallengthofbwdpackets", "subflowbwdbytes"),
        "rst_flag_count": ("rstflagcount",),
        "syn_flag_count": ("synflagcount",),
        "ack_flag_count": ("ackflagcount",),
    }
    parts: list[pd.DataFrame] = []
    row_counts: dict[str, int] = {}
    for path in paths:
        header = pd.read_csv(
            path, nrows=0, encoding="cp1252", low_memory=False,
            on_bad_lines="skip",
        )
        columns_by_name = {
            normalize_name(column): str(column) for column in header.columns
        }
        selected: dict[str, str | None] = {}
        for name, candidates in aliases.items():
            selected[name] = next(
                (columns_by_name[candidate] for candidate in candidates
                 if candidate in columns_by_name),
                None,
            )
        required = (
            "source_ip", "destination_ip", "destination_port", "timestamp",
            "duration_us", "forward_packets", "backward_packets",
            "forward_bytes", "backward_bytes",
        )
        missing = [name for name in required if selected[name] is None]
        if missing:
            raise ValueError(
                f"{path.name} lacks fields required for 60-second flow windows: "
                f"{', '.join(missing)}"
            )
        usecols = list(dict.fromkeys(
            value for value in selected.values() if value is not None
        ))
        offset = 0
        for chunk in pd.read_csv(
            path,
            usecols=usecols,
            chunksize=chunk_size,
            encoding="cp1252",
            low_memory=False,
            on_bad_lines="skip",
        ):
            canonical = pd.DataFrame(index=np.arange(len(chunk)))
            for name, actual in selected.items():
                if actual is not None:
                    canonical[name] = chunk[actual].to_numpy(copy=False)
                else:
                    canonical[name] = 0
            canonical["capture_file"] = path.name
            canonical["capture_row"] = np.arange(
                offset, offset + len(chunk), dtype=np.int64
            )
            parts.append(canonical)
            offset += len(chunk)
        row_counts[path.name] = offset

    if not parts:
        empty_source = {
            path.name: np.zeros(
                (0, len(ALL_WINDOW_FEATURE_NAMES)), dtype=np.float32
            )
            for path in paths
        }
        empty_dest = {
            path.name: np.zeros(
                (0, len(ALL_DEST_WINDOW_FEATURE_NAMES)), dtype=np.float32
            )
            for path in paths
        }
        return {"source": empty_source, "dest": empty_dest}
    metadata = pd.concat(parts, ignore_index=True, copy=False)
    source_window_features = compute_past_source_window_features(metadata)
    dest_window_features = compute_past_destination_window_features(metadata)
    by_file: dict[str, dict[str, np.ndarray]] = {}
    for path in paths:
        mask = metadata["capture_file"].to_numpy() == path.name
        positions = np.flatnonzero(mask)
        file_rows = metadata["capture_row"].to_numpy()[positions]
        order = np.argsort(file_rows, kind="stable")
        if not np.array_equal(file_rows[order], np.arange(row_counts[path.name])):
            raise ValueError(
                f"Flow-window row alignment failed for {path.name}"
            )
        by_file[path.name] = {
            "source": source_window_features[positions[order]],
            "dest": dest_window_features[positions[order]],
        }
    return by_file


def _prepare_day_cache(
    dataset_dir: Path,
    config: dict[str, Any],
    sample_fraction: float | None = None,
    log: logging.Logger | None = None,
    cache_dir_override: Path | None = None,
) -> Path:
    files = sorted(dataset_dir.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CICIDS CSV files found in {dataset_dir}")
    cache_dir = cache_dir_override or _cache_root(
        dataset_dir, config, sample_fraction
    )
    manifest_path = cache_dir / "manifest.json"
    if manifest_path.is_file():
        existing = json.loads(manifest_path.read_text(encoding="utf-8"))
        if existing.get("cache_key") == cache_dir.name and existing.get("complete") is True:
            if log:
                log.info("Using cleaned cache %s", cache_dir)
            return cache_dir

    cache_dir.mkdir(parents=True, exist_ok=True)
    partial_manifest = cache_dir / "manifest.building.json"
    partial_manifest.write_text(
        json.dumps({"cache_key": cache_dir.name, "complete": False}),
        encoding="utf-8",
    )
    by_day: dict[str, list[Path]] = defaultdict(list)
    for path in files:
        day = _weekday(path.name)
        if day:
            by_day[day].append(path)
    all_day_entries: dict[str, dict[str, Any]] = {}
    feature_names: list[str] | None = None
    seen_row_hashes: set[int] = set()
    duplicate_counts = {"removed": 0}
    rng = np.random.default_rng(int(config["seed"]))
    start = time.perf_counter()
    for day in sorted(by_day):
        day_dir = cache_dir / day
        day_dir.mkdir(parents=True, exist_ok=True)
        day_entries: dict[str, Any] = {}
        window_feature_mode = str(config.get("window_feature_mode", "full"))
        window_features_by_file = (
            _window_features_for_day(
                by_day[day], int(config["chunk_size"])
            )
            if window_feature_mode != "none" else {}
        )
        for path in by_day[day]:
            chunks: list[str] = []
            for chunk_number, (
                values, families, raw_labels, groups, current_features, timestamps
            ) in enumerate(_read_capture_chunks(
                path,
                int(config["chunk_size"]),
                day,
                seen_row_hashes,
                duplicate_counts,
                sample_fraction=sample_fraction,
                sample_rng=rng,
                window_features=window_features_by_file.get(path.name),
                window_feature_mode=window_feature_mode,
            )):
                if feature_names is None:
                    feature_names = current_features
                elif feature_names != current_features:
                    raise ValueError(f"Inconsistent cached features in {path.name}")
                filename = f"{path.stem}_{chunk_number:05d}.npz"
                target = day_dir / filename
                temporary = target.with_name(target.name + ".tmp")
                with temporary.open("wb") as stream:
                    np.savez(
                        stream,
                        x=values.to_numpy(dtype=np.float32, copy=False),
                        families=families.astype(str),
                        raw_labels=raw_labels.astype(str),
                        groups=groups.astype(str),
                        timestamps=timestamps.astype(np.float64, copy=False),
                    )
                temporary.replace(target)
                chunks.append(str(target.relative_to(cache_dir)))
            day_entries[path.name] = {"chunks": chunks}
            if log:
                log.info("Cached %s (%d chunks)", path.name, len(chunks))
        all_day_entries[day] = day_entries

    if feature_names is None:
        raise ValueError("Cache preprocessing found no valid feature rows")
    manifest = {
        "cache_key": cache_dir.name,
        "complete": True,
        "cleaning_config": {
            "chunk_size": int(config["chunk_size"]),
            "sample_fraction": sample_fraction,
            "seed": int(config["seed"]),
            "feature_engineering_version": 2,
            "label_cleaning_version": 1,
        },
        "feature_names": feature_names,
        "files_by_day": all_day_entries,
        "duplicate_rows_removed": int(duplicate_counts["removed"]),
        "elapsed_seconds": time.perf_counter() - start,
    }
    temporary_manifest = cache_dir / "manifest.json.tmp"
    temporary_manifest.write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    temporary_manifest.replace(manifest_path)
    partial_manifest.unlink(missing_ok=True)
    if log:
        log.info(
            "Preprocessing cache complete in %.1f seconds; duplicates removed=%d",
            manifest["elapsed_seconds"],
            manifest["duplicate_rows_removed"],
        )
    return cache_dir


def _label_column(columns: list[object]) -> str:
    for column in columns:
        if normalize_name(column) == "label":
            return str(column)
    raise ValueError("CICIDS CSV is missing its Label column")


def _make_binary_model(
    kind: str,
    seed: int,
    estimators: int = 180,
    parameters: dict[str, Any] | None = None,
    n_jobs: int = -1,
) -> Any:
    parameters = parameters or {}
    if kind == "random_forest":
        return RandomForestClassifier(
            n_estimators=estimators,
            max_depth=parameters.get("max_depth", 24),
            min_samples_leaf=parameters.get("min_samples_leaf", 3),
            max_features=parameters.get("max_features", "sqrt"),
            class_weight="balanced_subsample",
            n_jobs=n_jobs,
            random_state=seed,
        )
    if kind == "lightgbm":
        return LGBMClassifier(
            objective="binary",
            n_estimators=estimators,
            learning_rate=parameters.get("learning_rate", 0.045),
            max_depth=parameters.get("max_depth", 8),
            num_leaves=parameters.get("num_leaves", 20),
            min_child_samples=parameters.get("min_child_samples", 30),
            subsample=0.8,
            subsample_freq=1,
            colsample_bytree=0.8,
            reg_alpha=0.2,
            reg_lambda=2.0,
            class_weight="balanced",
            n_jobs=n_jobs,
            num_threads=n_jobs,
            random_state=seed,
            verbosity=-1,
        )
    if kind == "extra_trees":
        return ExtraTreesClassifier(
            n_estimators=estimators,
            max_depth=parameters.get("max_depth", 24),
            min_samples_leaf=parameters.get("min_samples_leaf", 3),
            max_features=parameters.get("max_features", "sqrt"),
            class_weight="balanced",
            n_jobs=n_jobs,
            random_state=seed,
        )
    raise ValueError(f"Unsupported binary model: {kind}")


def _make_family_model(
    kind: str,
    seed: int,
    estimators: int = 180,
    n_classes: int | None = None,
) -> Any:
    if kind == "extra_trees_balanced":
        return ExtraTreesClassifier(
            n_estimators=estimators,
            max_depth=24,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed,
        )
    if kind in {"lightgbm_weighted", "lightgbm_oversampled"}:
        return LGBMClassifier(
            objective="multiclass",
            num_class=n_classes,
            n_estimators=estimators,
            learning_rate=0.045,
            max_depth=8,
            num_leaves=20,
            min_child_samples=20,
            subsample=0.8,
            subsample_freq=1,
            colsample_bytree=0.8,
            reg_alpha=0.2,
            reg_lambda=2.0,
            class_weight="balanced" if kind == "lightgbm_weighted" else None,
            n_jobs=-1,
            random_state=seed,
            verbosity=-1,
        )
    raise ValueError(f"Unsupported family model: {kind}")


def _make_raw_label_model(seed: int) -> ExtraTreesClassifier:
    return ExtraTreesClassifier(
        n_estimators=180,
        max_depth=24,
        min_samples_leaf=2,
        max_features="sqrt",
        class_weight="balanced",
        n_jobs=-1,
        random_state=seed,
    )


def _raw_score(model: Any, values: np.ndarray, kind: str) -> np.ndarray:
    values = _model_input(model, values)
    if isinstance(model, IsolationForest):
        return -model.score_samples(values)
    classes = list(model.classes_)
    if "attack" not in classes:
        raise ValueError(f"Binary estimator lacks 'attack' class: {classes}")
    return model.predict_proba(values)[:, classes.index("attack")]


def _bundle_raw_score(bundle: dict[str, Any], values: np.ndarray) -> np.ndarray:
    """Raw attack score for a bundle, averaging ensemble members when present."""
    members = bundle.get("binary_models")
    if members:
        return np.mean(
            [
                _raw_score(member["model"], values, member["kind"])
                for member in members
            ],
            axis=0,
        )
    return _raw_score(
        bundle["binary_model"], values, bundle["binary_model_kind"]
    )


def _threshold_at_fpr(scores: np.ndarray, truth: np.ndarray, max_fpr: float) -> float:
    benign = np.asarray(scores)[np.asarray(truth) == "benign"]
    if not len(benign):
        return 0.5
    allowed_false_positives = int(math.floor(max_fpr * len(benign)))
    descending = np.sort(benign)[::-1]
    if allowed_false_positives == 0:
        return float(np.nextafter(descending[0], np.inf))
    return float(np.nextafter(descending[allowed_false_positives - 1], np.inf))


def _min_feasible_threshold(benign_scores: np.ndarray, max_fpr: float) -> float:
    benign = np.sort(np.asarray(benign_scores, dtype=float))
    if not len(benign):
        return 0.5
    allowed_false_positives = int(math.floor(max_fpr * len(benign) + 1e-12))
    if allowed_false_positives >= len(benign):
        return float("-inf")
    return float(np.nextafter(benign[len(benign) - allowed_false_positives - 1], np.inf))


def _counts_at_threshold(sorted_values: np.ndarray, threshold: float) -> int:
    return len(sorted_values) - int(
        np.searchsorted(sorted_values, threshold, side="left")
    )


def _select_threshold(
    scores: np.ndarray,
    truth: np.ndarray,
    groups: np.ndarray | None,
    config: dict[str, Any],
) -> tuple[float, dict[str, Any]]:
    """Select a serving threshold from inner out-of-fold scores only.

    ``threshold_objective=fpr`` preserves the historical pooled-FPR rule.
    ``mean_recall`` and ``worst_day_recall`` choose the lowest threshold that
    satisfies the pooled FPR ceiling and, when configured, a per-group FPR
    ceiling; under upper-bound FPR constraints this also maximizes recall.
    """
    scores = np.asarray(scores, dtype=float)
    truth = np.asarray(truth)
    max_fpr = float(config.get("max_false_positive_rate", 0.01))
    objective = str(config.get("threshold_objective", "fpr"))
    if objective not in {"fpr", "mean_recall", "worst_day_recall"}:
        raise ValueError(f"Unsupported threshold_objective: {objective}")
    if objective == "fpr" or groups is None:
        threshold = _threshold_at_fpr(scores, truth, max_fpr)
        return threshold, {
            "objective": "fpr",
            "threshold": float(threshold),
            "max_false_positive_rate": max_fpr,
        }

    groups = np.asarray(groups)
    attack = truth == "attack"
    benign = truth == "benign"
    group_names = sorted(str(value) for value in np.unique(groups).tolist())
    group_lookup = {str(value): value for value in np.unique(groups).tolist()}
    pooled_benign = np.sort(scores[benign])
    pooled_attack = np.sort(scores[attack])
    group_stats: dict[str, dict[str, np.ndarray]] = {}
    for name in group_names:
        mask = groups == group_lookup[name]
        group_stats[name] = {
            "benign": np.sort(scores[mask & benign]),
            "attack": np.sort(scores[mask & attack]),
        }

    max_group_fpr_raw = config.get("threshold_max_group_fpr")
    max_group_fpr = (
        float(max_group_fpr_raw) if max_group_fpr_raw is not None else max_fpr
    )
    if not 0 < max_group_fpr < 1:
        raise ValueError("threshold_max_group_fpr must be between zero and one")
    bounds = [
        _min_feasible_threshold(pooled_benign, max_fpr)
        if len(pooled_benign) else 0.5
    ]
    for stats in group_stats.values():
        if len(stats["benign"]):
            bounds.append(
                _min_feasible_threshold(stats["benign"], max_group_fpr)
            )
    threshold = max(bounds)

    def _entry_metrics(
        entry: dict[str, np.ndarray], threshold_value: float
    ) -> tuple[float, float | None]:
        benign_scores = entry["benign"]
        attack_scores = entry["attack"]
        fp = _counts_at_threshold(benign_scores, threshold_value)
        fpr = fp / max(1, len(benign_scores))
        if len(attack_scores):
            tp = _counts_at_threshold(attack_scores, threshold_value)
            recall = tp / len(attack_scores)
        else:
            recall = None
        return fpr, recall

    pooled_entry = {"benign": pooled_benign, "attack": pooled_attack}
    pooled_fpr, _ = _entry_metrics(pooled_entry, threshold)
    group_fprs: dict[str, float] = {}
    group_recalls: dict[str, float] = {}
    for name, stats in group_stats.items():
        fpr, recall = _entry_metrics(stats, threshold)
        group_fprs[name] = float(fpr)
        if recall is not None:
            group_recalls[name] = float(recall)
    recalls = list(group_recalls.values())
    worst_recall = min(recalls) if recalls else None
    mean_recall = float(np.mean(recalls)) if recalls else None
    return float(threshold), {
        "objective": objective,
        "threshold": float(threshold),
        "max_false_positive_rate": max_fpr,
        "max_group_false_positive_rate": max_group_fpr,
        "threshold_groups": len(group_names),
        "candidate_count": len(bounds),
        "pooled_false_positive_rate": float(pooled_fpr),
        "max_group_false_positive_rate_observed": (
            max(group_fprs.values()) if group_fprs else None
        ),
        "worst_group_recall": worst_recall,
        "mean_group_recall": mean_recall,
        "groups_with_attack_support": len(group_recalls),
        "group_false_positive_rate": group_fprs,
        "group_recall": group_recalls,
    }


def _binary_summary(truth: np.ndarray, predicted: np.ndarray, scores: np.ndarray) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(
        truth, predicted, labels=["benign", "attack"]
    ).ravel()
    precision, recall, _, _ = precision_recall_fscore_support(
        truth, predicted, labels=["attack"], average=None, zero_division=0
    )
    if len(np.unique(truth)) > 1:
        curve_fpr, curve_recall, _ = roc_curve(
            np.asarray(truth) == "attack", scores
        )
        recall_at_fixed_fpr = float(
            np.max(curve_recall[curve_fpr <= 0.01])
        ) if np.any(curve_fpr <= 0.01) else 0.0
    else:
        recall_at_fixed_fpr = None
    return {
        "accuracy": float(accuracy_score(truth, predicted)),
        "macro_f1": float(f1_score(truth, predicted, average="macro", zero_division=0)),
        "precision": float(precision[0]),
        "recall": float(recall[0]),
        "recall_at_fixed_fpr": recall_at_fixed_fpr,
        "fixed_fpr_target": 0.01,
        "false_positive_rate": float(fp / max(1, fp + tn)),
        "roc_auc": float(roc_auc_score(truth == "attack", scores)) if len(np.unique(truth)) > 1 else None,
        "pr_auc": float(average_precision_score(truth == "attack", scores)) if len(np.unique(truth)) > 1 else None,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "support": {"benign": int(tn + fp), "attack": int(fn + tp)},
    }


def _feature_preprocessor(config: dict[str, Any], seed: int) -> FoldPreprocessor:
    return FoldPreprocessor(
        max_selected_features=int(config["max_selected_features"]),
        correlation_threshold=float(config["correlation_threshold"]),
        near_constant_variance=float(config["near_constant_variance"]),
        seed=seed,
    )


def _read_capture_chunks(
    path: Path,
    chunk_size: int,
    capture_day: str,
    seen_row_hashes: set[int] | None = None,
    duplicate_counts: dict[str, int] | None = None,
    rare_labels: set[str] | None = None,
    sample_fraction: float | None = None,
    sample_rng: np.random.Generator | None = None,
    window_features: dict[str, np.ndarray] | None = None,
    window_feature_mode: str = "full",
) -> Iterator[tuple[pd.DataFrame, np.ndarray, np.ndarray, np.ndarray, list[str], np.ndarray]]:
    if window_feature_mode not in {"full", "none", "ratios_only", "log_capped"}:
        raise ValueError(f"Unknown window feature mode: {window_feature_mode}")
    reader = pd.read_csv(
        path,
        chunksize=chunk_size,
        encoding="cp1252",
        low_memory=False,
        on_bad_lines="skip",
    )
    source_columns: list[str] | None = None
    feature_names: list[str] | None = None
    row_offset = 0
    for chunk in reader:
        chunk.columns = [str(column).strip() for column in chunk.columns]
        current_rows = len(chunk)
        if window_features is None:
            current_window_features = np.zeros(
                (current_rows, len(ALL_WINDOW_FEATURE_NAMES)), dtype=np.float32
            )
            current_dest_window_features = np.zeros(
                (current_rows, len(ALL_DEST_WINDOW_FEATURE_NAMES)),
                dtype=np.float32,
            )
        else:
            current_window_features = window_features["source"][
                row_offset:row_offset + current_rows
            ]
            current_dest_window_features = window_features["dest"][
                row_offset:row_offset + current_rows
            ]
            if (
                len(current_window_features) != current_rows
                or len(current_dest_window_features) != current_rows
            ):
                raise ValueError(
                    f"Flow-window rows are misaligned for {path.name}"
                )
        row_offset += current_rows
        if sample_fraction is not None and len(chunk):
            rng = sample_rng or np.random.default_rng(0)
            sample_size = max(1, int(round(len(chunk) * sample_fraction)))
            selected = np.sort(rng.choice(len(chunk), size=min(sample_size, len(chunk)), replace=False))
            chunk = chunk.iloc[selected]
            current_window_features = current_window_features[selected]
            current_dest_window_features = current_dest_window_features[selected]
        label_name = _label_column(chunk.columns)
        if source_columns is None:
            source_columns, _ = feature_columns(list(chunk.columns))
            if not source_columns:
                raise ValueError(f"No usable numeric feature columns in {path.name}")
        before_deduplication = len(chunk)
        unique_rows = ~chunk.duplicated(keep="first")
        chunk = chunk.loc[unique_rows]
        unique_mask = unique_rows.to_numpy()
        current_window_features = current_window_features[unique_mask]
        current_dest_window_features = current_dest_window_features[unique_mask]
        removed = before_deduplication - len(chunk)
        if seen_row_hashes is not None:
            row_hashes = pd.util.hash_pandas_object(chunk, index=False).to_numpy()
            keep_rows = np.ones(len(chunk), dtype=bool)
            for index, row_hash in enumerate(row_hashes):
                fingerprint = int(row_hash)
                if fingerprint in seen_row_hashes:
                    keep_rows[index] = False
                    removed += 1
                else:
                    seen_row_hashes.add(fingerprint)
            chunk = chunk.iloc[np.flatnonzero(keep_rows)]
            current_window_features = current_window_features[keep_rows]
            current_dest_window_features = current_dest_window_features[keep_rows]
        if duplicate_counts is not None:
            duplicate_counts["removed"] = duplicate_counts.get("removed", 0) + removed
        nonmissing_labels = chunk[label_name].notna()
        chunk = chunk.loc[nonmissing_labels]
        nonmissing_mask = nonmissing_labels.to_numpy()
        current_window_features = current_window_features[nonmissing_mask]
        current_dest_window_features = current_dest_window_features[nonmissing_mask]
        if chunk.empty:
            continue
        original_labels = chunk[label_name].map(raw_attack_label)
        families = original_labels.map(lambda label: map_family(label, rare_labels))
        features = make_features(
            chunk,
            source_columns,
            current_window_features,
            window_feature_mode=window_feature_mode,
            dest_window_features=current_dest_window_features,
        )
        current_feature_names = list(features.columns)
        if feature_names is None:
            feature_names = current_feature_names
        elif feature_names != current_feature_names:
            raise ValueError(f"Feature columns changed between chunks in {path.name}")
        numeric = features.apply(pd.to_numeric, errors="coerce")
        numeric = numeric.replace([np.inf, -np.inf], np.nan)
        valid = numeric.notna().all(axis=1) & original_labels.notna()
        if not valid.any():
            continue
        clean = chunk.loc[valid]
        numeric = numeric.loc[valid]
        families = families.loc[valid].astype(str)
        original_labels = original_labels.loc[valid].astype(str)
        groups = flow_group_ids(clean, capture_day)
        timestamp_column = next(
            (column for column in clean.columns if normalize_name(column) == "timestamp"),
            None,
        )
        if timestamp_column is None:
            timestamps = np.full(len(clean), np.nan, dtype=np.float64)
        else:
            parsed = parse_flow_timestamps(clean[timestamp_column])
            timestamps = parsed.astype("int64").to_numpy(dtype=np.float64) / 1e9
            timestamps[parsed.isna().to_numpy()] = np.nan
        yield (
            numeric,
            families.to_numpy(),
            original_labels.to_numpy(),
            groups,
            feature_names,
            timestamps,
        )


def _load_training_sample(
    dataset_dir: Path,
    holdout_day: str | None,
    config: dict[str, Any],
    cache_dir: Path | None = None,
    sample_cap: int | None = None,
) -> dict[str, Any]:
    files = sorted(dataset_dir.glob("*.csv"))
    by_day: dict[str, list[Path]] = defaultdict(list)
    for path in files:
        day = _weekday(path.name)
        if day:
            by_day[day].append(path)
    if holdout_day is not None and holdout_day not in by_day:
        raise ValueError(
            f"Holdout day {holdout_day!r} is absent; available days: {sorted(by_day)}"
        )
    train_days = sorted(day for day in by_day if day != holdout_day)
    if len(train_days) < 3:
        raise ValueError(f"At least three training capture days are required; found {train_days}")

    cap = int(sample_cap or config["max_samples_per_day_family"])
    rng = np.random.default_rng(int(config["seed"]))
    samples: dict[str, dict[str, Any]] = {}
    source_counts: Counter[str] = Counter()
    raw_counts: Counter[str] = Counter()
    family_counts: Counter[str] = Counter()
    raw_day_counts: Counter[tuple[str, str]] = Counter()
    family_day_counts: Counter[tuple[str, str]] = Counter()
    total_clean = 0
    seen_row_hashes: set[int] = set()
    duplicate_counts = {"removed": 0}
    feature_names: list[str] | None = None
    window_feature_mode = str(config.get("window_feature_mode", "full"))
    window_features_by_day = (
        {
            day: _window_features_for_day(
                by_day[day], int(config["chunk_size"])
            )
            for day in train_days
        }
        if cache_dir is None and window_feature_mode != "none" else {}
    )

    for day in train_days:
        for path in by_day[day]:
            chunks = (
                _iter_cached_file(cache_dir, day, path.name)
                if cache_dir is not None
                else _read_capture_chunks(
                    path, int(config["chunk_size"]), day, seen_row_hashes,
                    duplicate_counts,
                    window_features=window_features_by_day.get(day, {}).get(path.name),
                    window_feature_mode=window_feature_mode,
                )
            )
            for values, families, raw_labels, groups, current_features, timestamps in chunks:
                if feature_names is None:
                    feature_names = current_features
                elif feature_names != current_features:
                    raise ValueError(f"Inconsistent feature columns encountered in {path.name}")
                total_clean += len(values)
                source_counts[path.name] += len(values)
                raw_counts.update(raw_labels.tolist())
                family_counts.update(families.tolist())
                raw_day_counts.update((label, day) for label in raw_labels.tolist())
                family_day_counts.update((label, day) for label in families.tolist())
                for family in np.unique(families):
                    indices = np.flatnonzero(families == family)
                    candidate = values.iloc[indices].to_numpy(dtype=np.float32)
                    candidate_raw = raw_labels[indices]
                    candidate_groups = groups[indices]
                    candidate_timestamps = timestamps[indices]
                    if len(candidate) > cap:
                        chosen = rng.choice(len(candidate), size=cap, replace=False)
                        candidate = candidate[chosen]
                        candidate_raw = candidate_raw[chosen]
                        candidate_groups = candidate_groups[chosen]
                        candidate_timestamps = candidate_timestamps[chosen]
                    old = samples.get(day, {}).get(family)
                    if old is not None:
                        candidate = np.concatenate((old["x"], candidate))
                        candidate_raw = np.concatenate((old["raw"], candidate_raw))
                        candidate_groups = np.concatenate((old["groups"], candidate_groups))
                        candidate_timestamps = np.concatenate((old["timestamps"], candidate_timestamps))
                    if len(candidate) > cap:
                        chosen = rng.choice(len(candidate), size=cap, replace=False)
                        candidate = candidate[chosen]
                        candidate_raw = candidate_raw[chosen]
                        candidate_groups = candidate_groups[chosen]
                        candidate_timestamps = candidate_timestamps[chosen]
                    samples.setdefault(day, {})[family] = {
                        "x": candidate,
                        "raw": candidate_raw,
                        "groups": candidate_groups,
                        "timestamps": candidate_timestamps,
                    }

    if feature_names is None:
        raise ValueError("No usable CICIDS training rows were found")
    rows: list[np.ndarray] = []
    family_rows: list[np.ndarray] = []
    raw_rows: list[np.ndarray] = []
    group_rows: list[np.ndarray] = []
    timestamp_rows: list[np.ndarray] = []
    day_rows: list[np.ndarray] = []
    for day in train_days:
        for family in sorted(samples.get(day, {})):
            part = samples[day][family]
            rows.append(part["x"])
            family_rows.append(np.full(len(part["x"]), family, dtype=object))
            raw_rows.append(part["raw"])
            group_rows.append(part["groups"])
            timestamp_rows.append(part["timestamps"])
            day_rows.append(np.full(len(part["x"]), day, dtype=object))
    x = np.concatenate(rows)
    y_family = np.concatenate(family_rows)
    raw_labels = np.concatenate(raw_rows)
    group_ids = np.concatenate(group_rows)
    timestamps = np.concatenate(timestamp_rows)
    day_ids = np.concatenate(day_rows)
    rare_labels = {label for label, count in raw_counts.items() if count < 50 and label != "BENIGN"}
    y_family = np.asarray([
        map_family(label, rare_labels) for label in raw_labels
    ], dtype=object)
    y_binary = np.where(y_family == "Benign", "benign", "attack")
    family_counts: Counter[str] = Counter()
    family_day_counts: dict[str, dict[str, int]] = defaultdict(dict)
    for (label, day), count in raw_day_counts.items():
        mapped = map_family(label, rare_labels)
        family_counts[mapped] += count
        family_day_counts[mapped][day] = family_day_counts[mapped].get(day, 0) + count
    return {
        "x": x,
        "y_family": y_family,
        "y_binary": y_binary,
        "raw_labels": raw_labels,
        "group_ids": group_ids,
        "timestamps": timestamps,
        "day_ids": day_ids,
        "feature_names": feature_names,
        "train_days": train_days,
        "holdout_files": [path.name for path in by_day[holdout_day]] if holdout_day else [],
        "rare_raw_labels": sorted(rare_labels),
        "source_counts": dict(source_counts),
        "raw_counts": dict(raw_counts),
        "family_counts": dict(family_counts),
        "raw_day_counts": {
            label: {
                day: int(raw_day_counts[(label, day)])
                for day in train_days if raw_day_counts[(label, day)]
            }
            for label in raw_counts
        },
        "family_day_counts": dict(family_day_counts),
        "seen_row_hashes": seen_row_hashes,
        "duplicate_counts": {
            "removed": (
                json.loads((cache_dir / "manifest.json").read_text(encoding="utf-8"))
                .get("duplicate_rows_removed", 0)
                if cache_dir is not None else duplicate_counts["removed"]
            )
        },
        "total_clean_rows": int(total_clean),
        "sampled_rows": len(x),
        "sampled_counts": {
            day: {family: len(part["x"]) for family, part in families.items()}
            for day, families in samples.items()
        },
    }


def _lgbm_early_stopping_rounds(
    x: np.ndarray,
    y: np.ndarray,
    days: np.ndarray,
    feature_names: list[str],
    config: dict[str, Any],
    seed: int,
    family_only: bool = False,
    parameters: dict[str, Any] | None = None,
) -> int:
    unique_days = sorted(np.unique(days).tolist())
    if len(unique_days) < 2:
        return 120
    validation_day = unique_days[-1]
    fit_mask = days != validation_day
    valid_mask = ~fit_mask
    if family_only:
        fit_mask &= y != "Benign"
        valid_mask &= y != "Benign"
    if len(np.unique(y[fit_mask])) < 2 or not valid_mask.any():
        return 120
    prep = _feature_preprocessor(config, seed)
    x_fit = prep.fit_transform(x[fit_mask], y[fit_mask], feature_names)
    x_valid = prep.transform(x[valid_mask])
    model = _make_binary_model(
        "lightgbm",
        seed,
        estimators=400,
        parameters=parameters,
        n_jobs=int(config.get("diagnostic_n_jobs", -1)),
    )
    try:
        model.fit(
            _model_input(model, x_fit, prep.feature_names_),
            y[fit_mask],
            eval_set=[(
                _model_input(model, x_valid, prep.feature_names_),
                y[valid_mask],
            )],
            callbacks=[early_stopping(25, verbose=False)],
        )
        return max(40, int(model.best_iteration_ or 120))
    except (ValueError, TypeError):
        return 120


def _oversample_family(
    x: np.ndarray,
    y: np.ndarray,
    seed: int,
    maximum_factor: int = 3,
) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    labels, counts = np.unique(y, return_counts=True)
    target = min(int(counts.max()), int(counts.min()) * maximum_factor)
    indices = list(range(len(y)))
    for label, count in zip(labels, counts):
        if count < target:
            label_indices = np.flatnonzero(y == label)
            indices.extend(rng.choice(label_indices, size=target - count, replace=True).tolist())
    selected = np.asarray(indices, dtype=int)
    rng.shuffle(selected)
    return x[selected], y[selected]


def _grouped_cross_validation(
    dataset: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    x = dataset["x"]
    family = dataset["y_family"]
    raw_labels = dataset["raw_labels"]
    binary = dataset["y_binary"]
    days = dataset["day_ids"]
    feature_names = dataset["feature_names"]
    seed = int(config["seed"])
    logo = LeaveOneGroupOut()
    fold_count = len(np.unique(days))
    if fold_count < 3:
        raise ValueError("Leave-one-day-out validation requires at least three training days")
    trial_count = int(config["hyperparameter_search_trials"])
    rf_parameters = list(ParameterSampler(
        {
            "max_depth": [16, 24, 32],
            "min_samples_leaf": [2, 3, 6],
            "max_features": ["sqrt", 0.8],
        },
        n_iter=trial_count,
        random_state=seed,
    ))
    lgbm_parameters = list(ParameterSampler(
        {
            "max_depth": [6, 8, 10],
            "num_leaves": [15, 20, 31],
            "min_child_samples": [20, 30, 50],
            "learning_rate": [0.03, 0.045, 0.06],
        },
        n_iter=trial_count,
        random_state=seed + 1,
    ))
    extra_trees_parameters = list(ParameterSampler(
        {
            "max_depth": [16, 24, 32],
            "min_samples_leaf": [2, 3, 6],
            "max_features": ["sqrt", 0.8],
        },
        n_iter=trial_count,
        random_state=seed + 2,
    ))
    binary_specs = {
        **{
            f"random_forest_trial_{index + 1}": ("random_forest", parameters)
            for index, parameters in enumerate(rf_parameters)
        },
        **{
            f"lightgbm_trial_{index + 1}": ("lightgbm", parameters)
            for index, parameters in enumerate(lgbm_parameters)
        },
        **{
            f"extra_trees_trial_{index + 1}": ("extra_trees", parameters)
            for index, parameters in enumerate(extra_trees_parameters)
        },
    }
    binary_candidates = tuple(binary_specs)
    family_candidates = ("extra_trees_balanced", "lightgbm_weighted", "lightgbm_oversampled")
    binary_oof: dict[str, np.ndarray] = {
        name: np.full(len(binary), np.nan, dtype=float) for name in binary_candidates
    }
    binary_fold_train: dict[str, list[float]] = defaultdict(list)
    binary_fold_rounds: dict[str, list[int]] = defaultdict(list)
    family_oof: dict[str, np.ndarray] = {
        name: np.full(len(family), None, dtype=object) for name in family_candidates
    }
    family_conf: dict[str, np.ndarray] = {
        name: np.full(len(family), np.nan, dtype=float) for name in family_candidates
    }
    raw_oof = np.full(len(raw_labels), None, dtype=object)
    raw_fold_scores: list[float] = []
    raw_fold_train_scores: list[float] = []
    binary_fold_metadata: list[dict[str, Any]] = []
    family_support_by_fold: dict[str, dict[str, int]] = {}
    family_fold_scores: dict[str, list[float]] = defaultdict(list)
    family_fold_train_scores: dict[str, list[float]] = defaultdict(list)
    for fold_number, (train_idx, valid_idx) in enumerate(logo.split(x, binary, groups=days)):
        train_days = sorted(np.unique(days[train_idx]).tolist())
        valid_days = sorted(np.unique(days[valid_idx]).tolist())
        assert_no_group_overlap(dataset["group_ids"][train_idx], dataset["group_ids"][valid_idx])
        prep = _feature_preprocessor(config, seed + fold_number)
        x_train = prep.fit_transform(x[train_idx], binary[train_idx], feature_names)
        x_valid = prep.transform(x[valid_idx])
        fit_meta: dict[str, Any] = {"validation_day": valid_days[0], "selected_features": prep.feature_names_}
        for kind in binary_candidates:
            model_seed = seed + fold_number
            model_kind, model_parameters = binary_specs[kind]
            if model_kind == "lightgbm":
                rounds = _lgbm_early_stopping_rounds(
                    x[train_idx], binary[train_idx], days[train_idx], feature_names,
                    config, model_seed, parameters=model_parameters,
                )
                binary_fold_rounds[kind].append(rounds)
                model = _make_binary_model(
                    model_kind,
                    model_seed,
                    estimators=rounds,
                    parameters=model_parameters,
                    n_jobs=int(config.get("diagnostic_n_jobs", -1)),
                )
            else:
                model = _make_binary_model(
                    model_kind,
                    model_seed,
                    parameters=model_parameters,
                    n_jobs=int(config.get("diagnostic_n_jobs", -1)),
                )
            model.fit(
                _model_input(model, x_train, prep.feature_names_),
                binary[train_idx],
            )
            train_score = _raw_score(model, x_train, kind)
            valid_score = _raw_score(model, x_valid, kind)
            binary_oof[kind][valid_idx] = valid_score
            threshold = _threshold_at_fpr(train_score, binary[train_idx], float(config["max_false_positive_rate"]))
            binary_fold_train[kind].append(
                f1_score(binary[train_idx], np.where(train_score >= threshold, "attack", "benign"),
                         average="macro", zero_division=0)
            )
            if model_kind == "lightgbm":
                fit_meta[f"{kind}_rounds"] = int(model.n_estimators)

        attack_train = train_idx[family[train_idx] != "Benign"]
        attack_valid = valid_idx[family[valid_idx] != "Benign"]
        family_support_by_fold[str(valid_days[0])] = {
            label: int(np.sum(family[attack_valid] == label))
            for label in sorted(np.unique(family[attack_valid]))
        }
        for kind in family_candidates:
            if not len(attack_train) or not len(attack_valid):
                continue
            y_train = family[attack_train]
            x_family = x_train[binary[train_idx] == "attack"]
            x_family_valid = x_valid[binary[valid_idx] == "attack"]
            if kind == "lightgbm_oversampled":
                x_fit, y_fit = _oversample_family(x_family, y_train, seed + fold_number)
                model = _make_family_model(
                    "lightgbm_oversampled", seed + fold_number, estimators=160,
                    n_classes=len(np.unique(y_fit)),
                )
            else:
                x_fit, y_fit = x_family, y_train
                model = _make_family_model(
                    kind, seed + fold_number, n_classes=len(np.unique(y_fit))
                )
            model.fit(
                _model_input(model, x_fit, prep.feature_names_),
                y_fit,
            )
            predicted = model.predict(x_family_valid)
            train_predicted = model.predict(x_family)
            probabilities = model.predict_proba(
                _model_input(model, x_family_valid, prep.feature_names_)
            )
            best_conf = probabilities.max(axis=1)
            family_oof[kind][attack_valid] = predicted
            family_conf[kind][attack_valid] = best_conf
            family_fold_scores[kind].append(float(f1_score(
                family[attack_valid], predicted, average="macro", zero_division=0
            )))
            family_fold_train_scores[kind].append(float(f1_score(
                y_train, train_predicted, average="macro", zero_division=0
            )))
        raw_model = _make_raw_label_model(seed + fold_number)
        raw_model.fit(np.asarray(x_train), raw_labels[train_idx])
        raw_predicted = raw_model.predict(x_valid)
        raw_oof[valid_idx] = raw_predicted
        raw_fold_scores.append(float(f1_score(
            raw_labels[valid_idx], raw_predicted, average="macro", zero_division=0
        )))
        raw_fold_train_scores.append(float(f1_score(
            raw_labels[train_idx], raw_model.predict(x_train),
            average="macro", zero_division=0,
        )))
        binary_fold_metadata.append(fit_meta)

    binary_results: dict[str, Any] = {}
    for kind in binary_candidates:
        scores = binary_oof[kind]
        valid = np.isfinite(scores)
        if not valid.all():
            raise RuntimeError(f"Missing out-of-fold predictions for {kind}")
        calibrator = LogisticRegression(
            random_state=seed, max_iter=500, solver="liblinear"
        )
        calibrator.fit(scores.reshape(-1, 1), (binary == "attack").astype(int))
        calibrated = calibrator.predict_proba(scores.reshape(-1, 1))[:, 1]
        threshold, threshold_selection = _select_threshold(
            calibrated, binary, days, config
        )
        predicted = np.where(calibrated >= threshold, "attack", "benign")
        summary = _binary_summary(binary, predicted, calibrated)
        summary.update({
            "threshold": threshold,
            "threshold_selection": threshold_selection,
            "train_macro_f1_mean": float(np.mean(binary_fold_train[kind])),
            "train_to_cv_gap": float(np.mean(binary_fold_train[kind]) - summary["macro_f1"]),
            "fold_scores": list(binary_fold_train[kind]),
            "algorithm": binary_specs[kind][0],
            "parameters": binary_specs[kind][1],
            "n_estimators": (
                int(np.median(binary_fold_rounds[kind]))
                if binary_fold_rounds[kind] else 180
            ),
            "calibrator": calibrator,
            "oof_raw_scores": scores,
            "oof_truth": binary.copy(),
            "oof_calibrated_scores": calibrated,
            "oof_predictions": predicted,
        })
        binary_results[kind] = summary

    family_results: dict[str, Any] = {}
    attack_mask = family != "Benign"
    for kind in family_candidates:
        predicted = family_oof[kind][attack_mask]
        confidence = family_conf[kind][attack_mask]
        truth = family[attack_mask]
        valid = np.asarray([item is not None for item in predicted])
        if not valid.all():
            raise RuntimeError(f"Missing family out-of-fold predictions for {kind}")
        report = classification_report(
            truth, predicted, output_dict=True, zero_division=0
        )
        family_results[kind] = {
            "accuracy": float(accuracy_score(truth, predicted)),
            "macro_f1": float(f1_score(truth, predicted, average="macro", zero_division=0)),
            "per_family": report,
            "support_by_validation_day": family_support_by_fold,
            "confidence_mean": float(np.mean(confidence)) if len(confidence) else None,
            "train_macro_f1_mean": float(np.mean(family_fold_train_scores[kind])),
            "train_to_cv_gap": float(
                np.mean(family_fold_train_scores[kind]) - np.mean(family_fold_scores[kind])
            ),
            "fold_scores": family_fold_scores[kind],
            "oof_predictions": family_oof[kind],
            "oof_confidence": family_conf[kind],
        }
    if any(item is None for item in raw_oof):
        raise RuntimeError("Missing original-label out-of-fold predictions")
    raw_report = classification_report(raw_labels, raw_oof, output_dict=True, zero_division=0)
    raw_results = {
        "accuracy": float(accuracy_score(raw_labels, raw_oof)),
        "macro_f1": float(f1_score(raw_labels, raw_oof, average="macro", zero_division=0)),
        "per_class": raw_report,
        "train_macro_f1_mean": float(np.mean(raw_fold_train_scores)),
        "train_to_cv_gap": float(np.mean(raw_fold_train_scores) - np.mean(raw_fold_scores)),
        "fold_scores": raw_fold_scores,
        "oof_predictions": raw_oof,
    }

    binary_kind = min(
        binary_candidates,
        key=lambda name: (
            0 if binary_results[name]["false_positive_rate"] <= float(config["max_false_positive_rate"]) else 1,
            -binary_results[name]["recall"],
            abs(binary_results[name]["train_to_cv_gap"]),
            binary_results[name]["false_positive_rate"],
        ),
    )
    family_kind = max(
        family_candidates,
        key=lambda name: (
            family_results[name]["macro_f1"]
            - 0.25 * abs(family_results[name]["train_to_cv_gap"])
            - 0.25 * float(np.std(family_results[name]["fold_scores"])),
        ),
    )
    return {
        "binary_candidates": binary_results,
        "family_candidates": family_results,
        "original_label_comparison": raw_results,
        "selected_binary_model": binary_kind,
        "binary_specs": binary_specs,
        "selected_family_model": family_kind,
        "validation_days": sorted(np.unique(days).tolist()),
        "folds": binary_fold_metadata,
        "family_support_by_validation_day": family_support_by_fold,
    }


def _operating_points(
    binary_info: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    """Named serving thresholds chosen on out-of-fold (inner) scores only.

    ``high_precision`` is the deployed 1%-FPR threshold; ``high_recall`` is
    the threshold that reaches the configured benign FPR ceiling
    (``operating_point_recall_fpr``, default 5%). Measured OOF recall/FPR is
    recorded for each so the manifest carries honest operating-point numbers.
    """
    scores = np.asarray(binary_info["oof_calibrated_scores"], dtype=float)
    truth = np.asarray(binary_info["oof_truth"])
    benign = truth == "benign"
    attack = truth == "attack"

    def _point(name: str, target_fpr: float, threshold: float) -> dict[str, Any]:
        predicted = scores >= threshold
        tp = int(np.sum(predicted & attack))
        fp = int(np.sum(predicted & benign))
        fn = int(np.sum(~predicted & attack))
        tn = int(np.sum(~predicted & benign))
        return {
            "name": name,
            "threshold": float(threshold),
            "target_fpr": float(target_fpr),
            "oof_recall": float(tp / max(1, tp + fn)),
            "oof_precision": float(tp / max(1, tp + fp)),
            "oof_false_positive_rate": float(fp / max(1, fp + tn)),
            "oof_support": {"benign": int(benign.sum()), "attack": int(attack.sum())},
        }

    recall_fpr = float(config.get("operating_point_recall_fpr", 0.05))
    return {
        "high_precision": _point(
            "high_precision",
            float(config["max_false_positive_rate"]),
            float(binary_info["threshold"]),
        ),
        "high_recall": _point(
            "high_recall",
            recall_fpr,
            _threshold_at_fpr(scores, truth, recall_fpr),
        ),
        "selection": "inner day-grouped CV out-of-fold scores; outer days never used",
    }


def _fit_flow_rules(
    dataset: dict[str, Any],
    config: dict[str, Any],
) -> FlowFeatureRuleDetector:
    """Calibrated rule fallback stored in the artifact for degraded serving."""
    frame = pd.DataFrame(
        np.asarray(dataset["x"], dtype=np.float32),
        columns=list(dataset["feature_names"]),
    )
    return FlowFeatureRuleDetector().fit(
        frame,
        np.asarray(dataset["y_binary"]),
        target_fpr=float(config["max_false_positive_rate"]),
    )


def _fit_final_models(
    dataset: dict[str, Any],
    cv: dict[str, Any],
    config: dict[str, Any],
    version: str,
    lofo_cache_dir: Path | None = None,
) -> dict[str, Any]:
    x = dataset["x"]
    y_binary = dataset["y_binary"]
    y_family = dataset["y_family"]
    seed = int(config["seed"])
    prep = _feature_preprocessor(config, seed)
    transformed = prep.fit_transform(x, y_binary, dataset["feature_names"])
    binary_candidate = cv["selected_binary_model"]
    binary_info = cv["binary_candidates"][binary_candidate]
    binary_kind = binary_info["algorithm"]
    ensemble_size = int(config.get("binary_ensemble_size", 1))
    member_specs: list[tuple[str, dict[str, Any]]] = [(binary_candidate, binary_info)]
    if ensemble_size > 1:
        ranked = sorted(
            (
                (name, info) for name, info in cv["binary_candidates"].items()
                if isinstance(info, dict) and "recall" in info
            ),
            key=lambda item: (
                0 if item[1]["false_positive_rate"]
                <= float(config["max_false_positive_rate"]) else 1,
                -item[1]["recall"],
                abs(item[1].get("train_to_cv_gap", 0.0)),
                item[1]["false_positive_rate"],
            ),
        )
        member_specs = ranked[:ensemble_size]
        if binary_candidate not in {name for name, _ in member_specs}:
            member_specs[-1] = (binary_candidate, binary_info)
    ensemble_members: list[dict[str, Any]] = []
    ensemble_oof_raw: list[np.ndarray] = []
    for member_index, (member_name, member_info) in enumerate(member_specs):
        member_kind = member_info["algorithm"]
        member_model = _make_binary_model(
            member_kind, seed + 100 + member_index,
            estimators=int(config["outer_fit_estimators"]),
            parameters=member_info.get("parameters", {}),
            n_jobs=int(config.get("diagnostic_n_jobs", -1)),
        )
        member_model.fit(
            _model_input(member_model, transformed, prep.feature_names_),
            y_binary,
        )
        ensemble_members.append({
            "candidate": member_name,
            "kind": member_kind,
            "model": member_model,
        })
        ensemble_oof_raw.append(np.asarray(member_info["oof_raw_scores"], dtype=float))
    binary_model = ensemble_members[0]["model"]
    binary_kind = ensemble_members[0]["kind"]
    isolation_model = IsolationForest(
        n_estimators=180,
        max_samples="auto",
        contamination="auto",
        max_features=0.9,
        n_jobs=int(config.get("diagnostic_n_jobs", -1)),
        random_state=seed,
    )
    isolation_model.fit(transformed[y_binary == "benign"])
    isolation_threshold = float(np.quantile(
        -isolation_model.score_samples(transformed[y_binary == "benign"]), 0.99
    ))
    calibrator = LogisticRegression(
        random_state=seed, max_iter=500, solver="liblinear"
    )
    ensemble_active = len(ensemble_members) > 1
    if ensemble_active:
        ensemble_oof_raw_mean = np.mean(ensemble_oof_raw, axis=0)
        oof_truth = np.asarray(binary_info["oof_truth"])
        calibrator.fit(
            ensemble_oof_raw_mean.reshape(-1, 1),
            (oof_truth == "attack").astype(int),
        )
        ensemble_calibrated = calibrator.predict_proba(
            ensemble_oof_raw_mean.reshape(-1, 1)
        )[:, 1]
        ensemble_threshold, _ = _select_threshold(
            ensemble_calibrated,
            oof_truth,
            np.asarray(dataset["day_ids"]),
            config,
        )
        binary_info = {
            **binary_info,
            "oof_calibrated_scores": ensemble_calibrated,
            "threshold": float(ensemble_threshold),
        }
    else:
        calibrator.fit(
            binary_info["oof_raw_scores"].reshape(-1, 1),
            (binary_info["oof_truth"] == "attack").astype(int),
        )
    family_kind = cv["selected_family_model"]
    attack = y_binary == "attack"
    family_model = _make_family_model(
        family_kind, seed,
        estimators=int(config["family_estimators"]),
        n_classes=len(np.unique(y_family[y_binary == "attack"]))
    )
    family_model.set_params(n_jobs=int(config.get("diagnostic_n_jobs", -1)))
    x_family, y_family_fit = transformed[attack], y_family[attack]
    if family_kind == "lightgbm_oversampled":
        x_family, y_family_fit = _oversample_family(x_family, y_family_fit, seed)
    family_model.fit(
        _model_input(family_model, x_family, prep.feature_names_),
        y_family_fit,
    )
    raw_label_model = _make_raw_label_model(seed)
    raw_label_model.fit(transformed, dataset["raw_labels"])
    lofo_calibration = routing.calibrate_lofo_unknown_threshold(
        dataset, config, lofo_cache_dir
    )
    return {
        "model_version": version,
        "feature_names": dataset["feature_names"],
        "preprocessor": prep,
        "binary_model": binary_model,
        "binary_model_kind": binary_kind,
        "binary_model_candidate": binary_candidate,
        "binary_models": (
            ensemble_members if ensemble_active else None
        ),
        "binary_ensemble_size": len(ensemble_members),
        "binary_calibrator": calibrator,
        "binary_threshold": float(binary_info["threshold"]),
        "family_model": family_model,
        "family_model_kind": family_kind,
        "family_labels": list(family_model.classes_),
        "raw_label_model": raw_label_model,
        "isolation_model": isolation_model,
        "isolation_threshold": isolation_threshold,
        "unknown_family_confidence": float(
            lofo_calibration["confidence_threshold"]
        ),
        "unknown_routing": {
            "policy_id": routing.ROUTING_POLICY,
            "policy": lofo_calibration["policy"],
            "routing_status": lofo_calibration.get("routing_status"),
            "calibration": {
                key: value for key, value in lofo_calibration.items()
                if key != "policy"
            },
            "isolation_score_role": "diagnostic_only_not_used_for_routing",
        },
        "operating_points": _operating_points(binary_info, config),
        "flow_rule_detector": _fit_flow_rules(dataset, config),
    }


def _load_holdout(
    dataset_dir: Path,
    holdout_day: str,
    config: dict[str, Any],
    expected_feature_names: list[str],
    seen_row_hashes: set[int],
    duplicate_counts: dict[str, int],
    rare_labels: set[str] | None = None,
    cache_dir: Path | None = None,
) -> Iterator[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]]:
    files = sorted(
        path for path in dataset_dir.glob("*.csv")
        if _weekday(path.name) == holdout_day
    )
    if not files:
        raise FileNotFoundError(f"No capture files found for held-out day {holdout_day}")
    window_feature_mode = str(config.get("window_feature_mode", "full"))
    window_features_by_file = (
        _window_features_for_day(files, int(config["chunk_size"]))
        if cache_dir is None and window_feature_mode != "none" else {}
    )
    for path in files:
        chunks = (
            _iter_cached_file(cache_dir, holdout_day, path.name)
            if cache_dir is not None
            else _read_capture_chunks(
                path, int(config["chunk_size"]), holdout_day,
                seen_row_hashes, duplicate_counts, rare_labels,
                window_features=window_features_by_file.get(path.name),
                window_feature_mode=window_feature_mode,
            )
        )
        for values, families, raw_labels, groups, feature_names, timestamps in chunks:
            if feature_names != expected_feature_names:
                raise ValueError(f"Held-out features differ in {path.name}")
            if cache_dir is not None and rare_labels:
                families = np.asarray([
                    map_family(label, rare_labels) for label in raw_labels
                ], dtype=object)
            yield values.to_numpy(dtype=np.float32), families, raw_labels, groups, timestamps


def _ece(truth: np.ndarray, scores: np.ndarray, bins: int = 10) -> tuple[float, list[dict[str, Any]]]:
    calibration: list[dict[str, Any]] = []
    expected_error = 0.0
    truth_binary = (truth == "attack").astype(int)
    edges = np.linspace(0.0, 1.0, bins + 1)
    for index in range(bins):
        mask = (scores >= edges[index]) & (
            scores <= edges[index + 1] if index == bins - 1 else scores < edges[index + 1]
        )
        if not mask.any():
            calibration.append({
                "lower": float(edges[index]), "upper": float(edges[index + 1]),
                "count": 0, "mean_confidence": None, "attack_rate": None,
            })
            continue
        confidence = float(np.mean(scores[mask]))
        rate = float(np.mean(truth_binary[mask]))
        expected_error += float(np.sum(mask) / len(scores)) * abs(confidence - rate)
        calibration.append({
            "lower": float(edges[index]), "upper": float(edges[index + 1]),
            "count": int(np.sum(mask)), "mean_confidence": confidence, "attack_rate": rate,
        })
    return expected_error, calibration


def _report_per_label(truth: np.ndarray, predicted: np.ndarray) -> dict[str, Any]:
    return classification_report(truth, predicted, output_dict=True, zero_division=0)


def _save_confusion(path: Path, matrix: np.ndarray, labels: list[str], title: str) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg", force=True)
        import matplotlib.pyplot as plt
    except ImportError as exc:
        raise ImportError("matplotlib is required to save evaluation confusion matrices") from exc
    fig, axis = plt.subplots(figsize=(max(6, len(labels) * 0.8), max(5, len(labels) * 0.7)))
    image = axis.imshow(matrix, interpolation="nearest", cmap="Blues")
    fig.colorbar(image, ax=axis)
    axis.set(
        xticks=np.arange(len(labels)), yticks=np.arange(len(labels)),
        xticklabels=labels, yticklabels=labels, ylabel="True", xlabel="Predicted",
        title=title,
    )
    plt.setp(axis.get_xticklabels(), rotation=45, ha="right", rotation_mode="anchor")
    for row in range(matrix.shape[0]):
        for column in range(matrix.shape[1]):
            axis.text(column, row, format(int(matrix[row, column]), "d"),
                      ha="center", va="center", color="black")
    fig.tight_layout()
    fig.savefig(path, dpi=140)
    plt.close(fig)


def _evaluate_final_holdout(
    dataset_dir: Path,
    holdout_day: str,
    config: dict[str, Any],
    bundle: dict[str, Any],
    cv: dict[str, Any],
    training: dict[str, Any],
) -> dict[str, Any]:
    true_binary_parts: list[np.ndarray] = []
    score_parts: list[np.ndarray] = []
    predicted_binary_parts: list[np.ndarray] = []
    true_family_parts: list[np.ndarray] = []
    predicted_family_parts: list[np.ndarray] = []
    true_raw_label_parts: list[np.ndarray] = []
    predicted_raw_label_parts: list[np.ndarray] = []
    raw_label_parts: list[np.ndarray] = []
    group_parts: list[np.ndarray] = []
    unknown_count = 0
    for values, families, raw_labels, groups, timestamps in _load_holdout(
        dataset_dir, holdout_day, config, bundle["feature_names"],
        training["seen_row_hashes"], training["duplicate_counts"],
        set(training["rare_raw_labels"]),
    ):
        transformed = bundle["preprocessor"].transform(values)
        predicted_raw_labels = bundle["raw_label_model"].predict(transformed)
        raw_score = _bundle_raw_score(bundle, transformed)
        calibrated = bundle["binary_calibrator"].predict_proba(raw_score.reshape(-1, 1))[:, 1]
        predicted_binary = np.where(calibrated >= bundle["binary_threshold"], "attack", "benign")
        attack_mask = predicted_binary == "attack"
        predicted_families = np.full(len(values), "Benign", dtype=object)
        if attack_mask.any():
            family_probability = bundle["family_model"].predict_proba(transformed[attack_mask])
            best = family_probability.argmax(axis=1)
            confidence = family_probability[np.arange(len(best)), best]
            family_predictions = np.asarray(bundle["family_labels"], dtype=object)[best]
            is_unknown = confidence < bundle["unknown_family_confidence"]
            unknown_count += int(is_unknown.sum())
            family_predictions[is_unknown] = "UNKNOWN_ANOMALY"
            predicted_families[attack_mask] = family_predictions
        true_binary_parts.append(np.where(families == "Benign", "benign", "attack"))
        score_parts.append(calibrated)
        predicted_binary_parts.append(predicted_binary)
        true_family_parts.append(families)
        predicted_family_parts.append(predicted_families)
        true_raw_label_parts.append(raw_labels)
        predicted_raw_label_parts.append(predicted_raw_labels)
        raw_label_parts.append(raw_labels)
        group_parts.append(groups)

    truth_binary = np.concatenate(true_binary_parts)
    scores = np.concatenate(score_parts)
    predicted_binary = np.concatenate(predicted_binary_parts)
    truth_family = np.concatenate(true_family_parts)
    predicted_family = np.concatenate(predicted_family_parts)
    truth_raw_labels = np.concatenate(true_raw_label_parts)
    predicted_raw_labels = np.concatenate(predicted_raw_label_parts)
    raw_labels = np.concatenate(raw_label_parts)
    groups = np.concatenate(group_parts)
    binary_result = _binary_summary(truth_binary, predicted_binary, scores)
    calibration_error, calibration_curve = _ece(truth_binary, scores)
    attack_mask = truth_binary == "attack"
    family_oracle = _report_per_label(truth_family[attack_mask], predicted_family[attack_mask])
    family_error_analysis = []
    for label, scores_for_label in family_oracle.items():
        if not isinstance(scores_for_label, dict) or label in {
            "accuracy", "macro avg", "weighted avg",
        }:
            continue
        support = int(scores_for_label.get("support", 0))
        family_train_support = int(training["family_counts"].get(label, 0))
        if family_train_support < 50:
            cause = "rare family: fewer than 50 training examples"
        elif label not in bundle["family_labels"]:
            cause = "family absent from training labels"
        elif len(training["family_day_counts"].get(label, {})) < 2:
            cause = "family present on only one training day; cross-day generalization untested"
        elif support < 50:
            cause = "rare held-out family support"
        else:
            cause = "likely class overlap or capture-day distribution shift"
        family_error_analysis.append({
            "family": label,
            "precision": float(scores_for_label.get("precision", 0)),
            "recall": float(scores_for_label.get("recall", 0)),
            "f1": float(scores_for_label.get("f1-score", 0)),
            "held_out_support": support,
            "training_support": family_train_support,
            "likely_cause": cause,
        })
    eligible_family_labels = sorted(set(truth_family[attack_mask]) & set(bundle["family_labels"]))
    end_to_end_mask = np.isin(truth_family, ["Benign", *bundle["family_labels"]])
    family_end_to_end = _report_per_label(
        truth_family[end_to_end_mask], predicted_family[end_to_end_mask]
    )
    raw_report = _report_per_label(truth_raw_labels, predicted_raw_labels)
    binary_result["per_class"] = _report_per_label(truth_binary, predicted_binary)
    day_result = {
        "binary": binary_result,
        "family_oracle_on_true_attacks": family_oracle,
        "family_end_to_end": family_end_to_end,
        "original_raw_label": raw_report,
        "samples": len(truth_binary),
        "distinct_flow_burst_groups": len(np.unique(groups)),
        "unknown_anomaly_count": unknown_count,
        "unseen_family_classes": sorted(
            set(truth_family[attack_mask]) - set(bundle["family_labels"])
        ),
        "family_labels_scored": eligible_family_labels,
        "error_analysis": sorted(family_error_analysis, key=lambda row: row["f1"]),
        "family_confusion_matrix": confusion_matrix(
            truth_family, predicted_family,
            labels=["Benign", *FAMILY_LABELS, "OtherAttack", "UNKNOWN_ANOMALY"],
        ).tolist(),
    }
    cv_binary = cv["binary_candidates"][bundle["binary_model_candidate"]]
    cv_family = cv["family_candidates"][bundle["family_model_kind"]]
    report = {
        "schema_version": METRIC_SCHEMA_VERSION,
        "model_version": bundle["model_version"],
        "evaluation_status": "previously_accessed_development_holdout_not_pristine",
        "dataset": {
            "directory": str(dataset_dir.relative_to(ROOT)),
            "holdout_day": holdout_day,
            "holdout_files": training["holdout_files"],
            "training_days": training["train_days"],
            "training_rows_parsed": training["total_clean_rows"],
            "training_rows_sampled": training["sampled_rows"],
            "training_sampled_counts": training["sampled_counts"],
            "source_rows_by_file": training["source_counts"],
            "original_training_label_counts": training["raw_counts"],
            "training_family_counts": training["family_counts"],
            "training_family_counts_by_day": training["family_day_counts"],
            "training_raw_label_counts_by_day": training["raw_day_counts"],
            "holdout_rows": len(truth_binary),
            "holdout_label_counts": dict(Counter(raw_labels.tolist())),
            "duplicate_policy": "exact duplicate row fingerprints deduplicated across selected training and final-evaluation captures; canonical MachineLearningCVE folder preferred",
            "duplicate_rows_removed": int(training["duplicate_counts"]["removed"]),
            "cleaning": ["strip column whitespace", "drop rows with NaN/Inf selected features",
                         "deduplicate exact rows across selected CSVs"],
        },
        "selected_models": {
            "binary": bundle["binary_model_kind"],
            "binary_candidate": bundle["binary_model_candidate"],
            "family": bundle["family_model_kind"],
            "selected_features": bundle["preprocessor"].feature_names_,
            "input_feature_names": bundle["feature_names"],
            "shortcut_features_removed": [
                "flow ID", "source/destination IP", "source/destination ports",
                "absolute timestamps", "label and capture-day fields",
            ],
        },
        "binary": {
            **binary_result,
            "threshold": float(bundle["binary_threshold"]),
            "cross_validation_selected_model_metrics": {
                key: value for key, value in cv_binary.items()
                if key not in {"calibrator", "oof_raw_scores", "oof_truth", "oof_calibrated_scores", "oof_predictions"}
            },
            "train_vs_cv_gap": float(cv_binary["train_to_cv_gap"]),
            "train_vs_heldout_gap": float(
                cv_binary["train_macro_f1_mean"] - binary_result["macro_f1"]
            ),
        },
        "family": {
            "cross_validation_selected_model_metrics": {
                key: value for key, value in cv_family.items()
                if key not in {"oof_predictions", "oof_confidence"}
            },
            "unknown_confidence_threshold": float(bundle["unknown_family_confidence"]),
            "train_vs_heldout_gap": float(
                cv_family["train_macro_f1_mean"]
                - family_oracle.get("macro avg", {}).get("f1-score", 0)
            ),
            "less_than_50_training_examples": {
                family_name: int(np.sum(training["y_family"] == family_name))
                for family_name in sorted(set(training["y_family"]))
                if int(np.sum(training["y_family"] == family_name)) < 50
            },
            "not_generalization_tested": sorted(
                family_name for family_name in training["family_counts"]
                if len(training["family_day_counts"].get(family_name, {})) < 2
            ),
        },
        "original_fine_grained_comparison": {
            "held_out_day": raw_report,
            "train_vs_heldout_gap": float(
                cv["original_label_comparison"]["train_macro_f1_mean"]
                - raw_report.get("macro avg", {}).get("f1-score", 0)
            ),
            "cross_validation": {
                key: value for key, value in cv["original_label_comparison"].items()
                if key != "oof_predictions"
            },
            "labels_with_fewer_than_50_training_examples": {
                label: int(count)
                for label, count in training["raw_counts"].items()
                if count < 50
            },
            "not_generalization_tested": sorted(
                label for label in training["raw_counts"]
                if len(training["raw_day_counts"].get(label, {})) < 2
            ),
        },
        "per_held_out_day": {holdout_day: day_result},
        "calibration": {
            "method": "Platt scaling fitted on leave-one-training-day-out predictions",
            "expected_calibration_error": float(calibration_error),
            "curve": calibration_curve,
        },
        "cross_validation": {
            "method": "leave-one-capture-day-out on training days only",
            "day_folds": cv["validation_days"],
            "group_overlap": False,
            "selected_binary": cv["selected_binary_model"],
            "binary_candidates": {
                name: {
                    key: value for key, value in result.items()
                    if key not in {"calibrator", "oof_raw_scores", "oof_truth", "oof_calibrated_scores", "oof_predictions"}
                }
                for name, result in cv["binary_candidates"].items()
            },
            "selected_family": cv["selected_family_model"],
            "family_candidates": {
                name: {
                    key: value for key, value in result.items()
                    if key not in {"oof_predictions", "oof_confidence"}
                }
                for name, result in cv["family_candidates"].items()
            },
            "original_label_comparison": {
                key: value for key, value in cv["original_label_comparison"].items()
                if key != "oof_predictions"
            },
        },
        "before_after": {
            "baseline": BASELINE,
            "after_binary": {
                key: binary_result[key] for key in
                ("accuracy", "macro_f1", "precision", "recall", "false_positive_rate", "roc_auc", "pr_auc")
            },
            "comparison_warning": "Baseline used a class-capped Tuesday/Wednesday holdout; new holdout is full-prevalence Wednesday and was historically accessed. The numbers are not a controlled apples-to-apples comparison.",
        },
        "targets": {
            "A_binary_recall_at_least_95_percent_and_fpr_at_most_1_to_2_percent": {
                "reached": bool(binary_result["recall"] >= 0.95 and binary_result["false_positive_rate"] <= 0.02),
                "measured_recall": binary_result["recall"],
                "measured_fpr": binary_result["false_positive_rate"],
            },
            "B_family_macro_f1_at_least_90_percent_and_accuracy_at_least_95_percent": {
                "reached": bool(
                    family_oracle.get("macro avg", {}).get("f1-score", 0) >= 0.90
                    and family_oracle.get("accuracy", 0) >= 0.95
                ),
                "macro_f1": family_oracle.get("macro avg", {}).get("f1-score", 0),
                "accuracy": family_oracle.get("accuracy", 0),
            },
            "C_original_fine_grained_labels": raw_report,
        },
        "cross_dataset": {
            "dataset": "UNSW-NB15",
            "status": "skipped",
            "reason": (
                "data/unsw/ is absent"
                if not (ROOT / "data" / "unsw").exists()
                else "UNSW files exist but were not included in this CICIDS training run"
            ),
        },
        "rejected_configurations": [
            {
                "name": "94-percent validation configuration",
                "validation_accuracy": 0.94,
                "held_out_accuracy": 0.549,
                "reason": "capture-day overfit; rejected and not retuned against the holdout",
            },
            {
                "name": "previous class-capped baseline",
                "validation_accuracy": None,
                "held_out_accuracy": BASELINE["accuracy"],
                "reason": "class-capped sampling distorted prevalence and did not enforce 1% FPR",
            },
        ],
        "known_limitations": [
            "The historical holdout was accessed in prior work, so it is not an untouched benchmark.",
            "Sampling is capped by capture-day/family for training; final held-out metrics use all valid rows from that day.",
            "Exact duplicate removal is chunk-local; capture groups are kept intact by capture day during validation.",
            "CICIDS rare or day-specific attack families cannot be claimed to generalize across capture days.",
        ],
    }
    labels = ["Benign", *FAMILY_LABELS, "OtherAttack", "UNKNOWN_ANOMALY"]
    _save_confusion(
        MODEL_DIR / f"confusion_{holdout_day.lower()}_binary.png",
        np.asarray(binary_result["confusion_matrix"]),
        ["benign", "attack"],
        f"CICIDS2017 binary confusion matrix — {holdout_day}",
    )
    _save_confusion(
        MODEL_DIR / f"confusion_{holdout_day.lower()}_family.png",
        np.asarray(day_result["family_confusion_matrix"]),
        labels,
        f"CICIDS2017 family confusion matrix — {holdout_day}",
    )
    return report


def _binary_cv(
    dataset: dict[str, Any],
    config: dict[str, Any],
    groups: np.ndarray,
    splitter: Any,
    estimators: int | None = None,
    threshold_groups: np.ndarray | None = None,
) -> dict[str, Any]:
    x = dataset["x"]
    y = dataset["y_binary"]
    feature_names = dataset["feature_names"]
    candidates = (
        "random_forest", "lightgbm", "extra_trees"
    )[:int(config["max_candidate_models"])]
    estimators = min(
        int(estimators or config["binary_estimators"]),
        int(config["max_inner_cv_estimators"]),
    )
    raw_oof = {candidate: np.full(len(y), np.nan) for candidate in candidates}
    train_f1: dict[str, list[float]] = defaultdict(list)
    screen_results: dict[str, dict[str, float]] = {}
    seed = int(config["seed"])
    folds = list(splitter.split(x, y, groups=groups))
    if not folds:
        raise ValueError("Grouped CV produced no folds")
    active_candidates = list(candidates)
    for fold, (train_idx, valid_idx) in enumerate(folds):
        assert_no_group_overlap(groups[train_idx], groups[valid_idx])
        prep = _feature_preprocessor(config, seed + fold)
        x_train = prep.fit_transform(x[train_idx], y[train_idx], feature_names)
        x_valid = prep.transform(x[valid_idx])
        fold_candidates = candidates if fold == 0 else active_candidates
        for candidate in fold_candidates:
            trial_estimators = (
                max(8, min(16, estimators // 4)) if fold == 0 else estimators
            )
            model = _make_binary_model(
                candidate,
                seed + fold,
                estimators=trial_estimators,
                n_jobs=int(config.get("diagnostic_n_jobs", -1)),
            )
            model.fit(
                _model_input(model, x_train, prep.feature_names_),
                y[train_idx],
            )
            train_score = _raw_score(model, x_train, candidate)
            valid_score = _raw_score(model, x_valid, candidate)
            threshold = _threshold_at_fpr(
                train_score, y[train_idx], float(config["max_false_positive_rate"])
            )
            train_f1[candidate].append(float(f1_score(
                y[train_idx], np.where(train_score >= threshold, "attack", "benign"),
                average="macro", zero_division=0,
            )))
            raw_oof[candidate][valid_idx] = valid_score
            if fold == 0:
                valid_prediction = np.where(
                    valid_score >= threshold, "attack", "benign"
                )
                screen = _binary_summary(
                    y[valid_idx], valid_prediction, valid_score
                )
                screen_results[candidate] = {
                    "recall": float(screen["recall"]),
                    "false_positive_rate": float(screen["false_positive_rate"]),
                    "macro_f1": float(screen["macro_f1"]),
                    "screen_estimators": float(trial_estimators),
                }
        if fold == 0 and len(candidates) > 2:
            ranked = sorted(
                candidates,
                key=lambda name: (
                    0 if screen_results[name]["false_positive_rate"]
                    <= float(config["max_false_positive_rate"]) else 1,
                    -screen_results[name]["recall"],
                    screen_results[name]["false_positive_rate"],
                    -screen_results[name]["macro_f1"],
                ),
            )
            active_candidates = ranked[:2]

    results: dict[str, Any] = {}
    for candidate in active_candidates:
        scores = raw_oof[candidate]
        if not np.isfinite(scores).all():
            raise RuntimeError(f"Grouped CV failed to generate OOF predictions: {candidate}")
        calibrator = LogisticRegression(
            random_state=seed, max_iter=500, solver="liblinear"
        )
        calibrator.fit(scores.reshape(-1, 1), (y == "attack").astype(int))
        calibrated = calibrator.predict_proba(scores.reshape(-1, 1))[:, 1]
        threshold, threshold_selection = _select_threshold(
            calibrated, y, threshold_groups, config
        )
        predicted = np.where(calibrated >= threshold, "attack", "benign")
        summary = _binary_summary(y, predicted, calibrated)
        summary.update({
            "algorithm": candidate,
            "parameters": {},
            "n_estimators": estimators,
            "threshold": threshold,
            "threshold_selection": threshold_selection,
            "train_macro_f1_mean": float(np.mean(train_f1[candidate])),
            "train_to_cv_gap": float(
                np.mean(train_f1[candidate]) - summary["macro_f1"]
            ),
            "fold_scores": train_f1[candidate],
            "calibrator": calibrator,
            "oof_raw_scores": scores,
            "oof_truth": y.copy(),
            "oof_calibrated_scores": calibrated,
            "oof_predictions": predicted,
        })
        results[candidate] = summary
    for candidate in set(candidates) - set(active_candidates):
        results[candidate] = {
            "algorithm": candidate,
            "status": "pruned_after_first_inner_fold",
            "screen_metrics": screen_results[candidate],
        }
    selected = min(
        active_candidates,
        key=lambda name: (
            0 if results[name]["false_positive_rate"] <= float(config["max_false_positive_rate"]) else 1,
            -results[name]["recall"],
            abs(results[name]["train_to_cv_gap"]),
            results[name]["false_positive_rate"],
        ),
    )
    return {
        "binary_candidates": results,
        "selected_binary_model": selected,
        "validation_groups": len(np.unique(groups)),
        "search_budget": {
            "max_hyperparameter_trials": int(config["max_hyperparameter_trials"]),
            "candidate_models": len(candidates),
            "trials_run": len(candidates),
            "pruned_candidate_models": len(candidates) - len(active_candidates),
            "screening_folds": 1,
        },
    }


def _dataset_subset(dataset: dict[str, Any], indices: np.ndarray) -> dict[str, Any]:
    subset = dict(dataset)
    for key in ("x", "y_family", "y_binary", "raw_labels", "group_ids", "day_ids", "timestamps"):
        subset[key] = dataset[key][indices]
    return subset


def _fit_selected_pipeline(
    training: dict[str, Any],
    cv: dict[str, Any],
    config: dict[str, Any],
    version: str,
    lofo_cache_dir: Path | None = None,
) -> dict[str, Any]:
    selected = cv["selected_binary_model"]
    binary_candidates = cv["binary_candidates"]
    family_labels = np.unique(training["y_family"][training["y_binary"] == "attack"])
    if not len(family_labels):
        raise ValueError("Training fold contains no attack families")
    family_cv_placeholder = {
        "extra_trees_balanced": {
            "oof_predictions": None,
            "oof_confidence": None,
        }
    }
    fit_cv = {
        "selected_binary_model": selected,
        "binary_candidates": binary_candidates,
        "selected_family_model": "extra_trees_balanced",
        "family_candidates": family_cv_placeholder,
    }
    return _fit_final_models(
        training, fit_cv, config, version, lofo_cache_dir=lofo_cache_dir
    )


def _prediction_arrays(
    bundle: dict[str, Any],
    dataset: dict[str, Any],
) -> dict[str, Any]:
    transformed = bundle["preprocessor"].transform(dataset["x"])
    raw_scores = _bundle_raw_score(bundle, transformed)
    attack_probability = bundle["binary_calibrator"].predict_proba(
        raw_scores.reshape(-1, 1)
    )[:, 1]
    predicted_binary = np.where(
        attack_probability >= bundle["binary_threshold"], "attack", "benign"
    )
    isolation_scores = -bundle["isolation_model"].score_samples(transformed)
    predicted_family = np.full(len(dataset["x"]), "Benign", dtype=object)
    family_confidence = np.zeros(len(dataset["x"]), dtype=float)
    unknown = np.zeros(len(dataset["x"]), dtype=bool)
    flagged = predicted_binary == "attack"
    if flagged.any():
        probabilities = bundle["family_model"].predict_proba(
            _model_input(
                bundle["family_model"],
                transformed[flagged],
                bundle["preprocessor"].feature_names_,
            )
        )
        best_indices = probabilities.argmax(axis=1)
        family_confidence[flagged] = probabilities[np.arange(len(best_indices)), best_indices]
        family_predictions = np.asarray(bundle["family_labels"], dtype=object)[best_indices]
        # Routing policy is confidence-only (detector.routing); the isolation
        # score is computed for diagnostics but does not gate UNKNOWN routing.
        flagged_unknown = routing.unknown_family_mask(
            np.ones(int(flagged.sum()), dtype=bool),
            family_confidence[flagged],
            bundle["unknown_family_confidence"],
        )
        family_predictions[flagged_unknown] = "UNKNOWN_ANOMALY"
        unknown[np.flatnonzero(flagged)[flagged_unknown]] = True
        predicted_family[flagged] = family_predictions
    return {
        "scores": attack_probability,
        "binary": predicted_binary,
        "family": predicted_family,
        "family_confidence": family_confidence,
        "isolation_scores": isolation_scores,
        "unknown": unknown,
    }


def _open_set_confidence_metrics(
    predictions: dict[str, Any],
    dataset: dict[str, Any],
    train_families: set[str],
) -> dict[str, Any]:
    """Seen-vs-unseen attack separability by family confidence.

    ``family_confidence`` is zero for flows stage 1 did not flag, which is
    the serving behaviour; AUROC therefore measures the full pipeline's
    ability to keep unseen families distinguishable from seen ones.
    """
    attack = dataset["y_binary"] == "attack"
    families = dataset["y_family"]
    seen = attack & np.isin(families, list(train_families))
    unseen = attack & ~np.isin(families, list(train_families))
    confidence = np.asarray(predictions["family_confidence"], dtype=float)
    unknown = np.asarray(predictions["unknown"], dtype=bool)
    result: dict[str, Any] = {
        "seen_attack_rows": int(seen.sum()),
        "unseen_attack_rows": int(unseen.sum()),
    }
    if seen.sum() and unseen.sum():
        labels = np.concatenate([
            np.ones(int(seen.sum())), np.zeros(int(unseen.sum()))
        ])
        values = np.concatenate([confidence[seen], confidence[unseen]])
        result["auroc_seen_vs_unseen"] = (
            float(roc_auc_score(labels, values))
            if len(np.unique(values)) > 1 else None
        )
    if seen.sum():
        result["seen_family_unknown_share"] = float(unknown[seen].mean())
    if unseen.sum():
        result["unseen_family_unknown_share"] = float(unknown[unseen].mean())
    return result


def _evaluate_fold(
    bundle: dict[str, Any],
    dataset: dict[str, Any],
    training: dict[str, Any],
    predictions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    predictions = predictions or _prediction_arrays(bundle, dataset)
    truth_binary = dataset["y_binary"]
    binary = _binary_summary(
        truth_binary, predictions["binary"], predictions["scores"]
    )
    calibration_error, calibration_curve = _ece(
        truth_binary, predictions["scores"]
    )
    if int(binary["support"]["attack"]) == 0:
        binary["recall"] = None
        binary["precision"] = None
        binary["roc_auc"] = None
        binary["pr_auc"] = None
    train_families = set(bundle["family_labels"])
    test_attack = truth_binary == "attack"
    unseen_mask = test_attack & ~np.isin(dataset["y_family"], list(train_families))
    unseen_detected = unseen_mask & (predictions["binary"] == "attack")
    unseen_unknown = unseen_mask & predictions["unknown"]
    shared_mask = test_attack & np.isin(dataset["y_family"], list(train_families))
    family_metrics = None
    family_labels: list[str] = []
    family_confusion_matrix: list[list[int]] | None = None
    if shared_mask.any():
        family_labels = sorted(
            set(dataset["y_family"][shared_mask]) | {"UNKNOWN_ANOMALY"}
        )
        family_confusion_matrix = confusion_matrix(
            dataset["y_family"][shared_mask],
            predictions["family"][shared_mask],
            labels=family_labels,
        ).tolist()
        family_metrics = classification_report(
            dataset["y_family"][shared_mask],
            predictions["family"][shared_mask],
            labels=family_labels,
            output_dict=True,
            zero_division=0,
        )
    return {
        "binary": binary,
        "family_confusion_matrix": family_confusion_matrix,
        "family_confusion_labels": family_labels,
        "calibration": {
            "expected_calibration_error": float(calibration_error),
            "curve": calibration_curve,
        },
        "family_on_shared_training_families": family_metrics,
        "family_scored_labels": sorted(set(dataset["y_family"][shared_mask])),
        "not_generalization_tested": sorted(
            set(dataset["y_family"][test_attack]) - train_families
        ),
        "unseen_family_attacks": {
            "count": int(unseen_mask.sum()),
            "detected_by_stage1": int(unseen_detected.sum()),
            "sent_to_unknown_anomaly": int(unseen_unknown.sum()),
            "fraction_of_all_unseen_attacks_sent_to_unknown": (
                float(unseen_unknown.sum() / unseen_mask.sum()) if unseen_mask.any() else None
            ),
            "fraction_of_detected_unseen_attacks_sent_to_unknown": (
                float(unseen_unknown.sum() / unseen_detected.sum())
                if unseen_detected.any() else None
            ),
        },
        "family_confidence_mean": float(
            predictions["family_confidence"][predictions["binary"] == "attack"].mean()
        ) if np.any(predictions["binary"] == "attack") else None,
        # Open-set diagnostics: can family confidence separate attacks from
        # families the model trained on vs. families it never saw, and how
        # often do seen-family attacks still route to UNKNOWN_ANOMALY.
        "open_set_family_confidence": _open_set_confidence_metrics(
            predictions, dataset, train_families
        ),
        "unknown_anomaly_count": int(predictions["unknown"].sum()),
        "samples": len(truth_binary),
    }


def _mean_metrics(rows: list[dict[str, Any]], metric_names: tuple[str, ...]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for metric in metric_names:
        values = [
            row["binary"][metric] for row in rows
            if row["binary"].get(metric) is not None
        ]
        result[metric] = float(np.mean(values)) if values else None
        if values:
            result[f"worst_day_{metric}"] = float(
                np.max(values) if metric == "false_positive_rate" else np.min(values)
            )
        else:
            result[f"worst_day_{metric}"] = None
    return result


def _time_gap_split(
    timestamps: np.ndarray,
    groups: np.ndarray,
    test_fraction: float = 0.2,
    gap_seconds: float = 300,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, float]:
    valid = np.isfinite(timestamps)
    if valid.sum() < 5:
        raise ValueError("At least five valid timestamps are required for Protocol B")
    cutoff = float(np.quantile(timestamps[valid], 1.0 - test_fraction))
    train_idx = np.flatnonzero(valid & (timestamps <= cutoff - gap_seconds))
    test_idx = np.flatnonzero(valid & (timestamps >= cutoff))
    excluded_idx = np.flatnonzero(valid & (timestamps > cutoff - gap_seconds) & (timestamps < cutoff))
    if not len(train_idx) or not len(test_idx):
        raise ValueError("Time-gap split produced an empty train or test partition")
    assert_no_group_overlap(groups[train_idx], groups[test_idx])
    actual_gap = float(np.min(timestamps[test_idx]) - np.max(timestamps[train_idx]))
    if actual_gap < gap_seconds:
        raise AssertionError(f"Protocol B time gap {actual_gap} is below {gap_seconds} seconds")
    return train_idx, test_idx, excluded_idx, actual_gap


def _family_stratified_time_gap_split(
    timestamps: np.ndarray,
    groups: np.ndarray,
    families: np.ndarray,
    test_fraction: float = 0.2,
    gap_seconds: float = 300,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, float, dict[str, Any]]:
    families = np.asarray(families, dtype=object)
    if len(families) != len(timestamps) or len(groups) != len(timestamps):
        raise ValueError("Timestamps, groups, and families must align")
    train_idx, test_idx, gap_idx, gap = _time_gap_split(
        timestamps, groups, test_fraction, gap_seconds
    )
    train_families = set(families[train_idx])
    unsupported_test_families = sorted(set(families[test_idx]) - train_families)
    unsupported_groups = set(
        groups[test_idx[np.isin(families[test_idx], unsupported_test_families)]]
    )
    keep_test = ~np.isin(groups[test_idx], list(unsupported_groups))
    filtered_test_idx = test_idx[keep_test]
    if not len(filtered_test_idx):
        raise ValueError(
            "Family-stratified time-gap split has no test groups whose families "
            "are represented in training"
        )
    assert_no_group_overlap(groups[train_idx], groups[filtered_test_idx])
    actual_gap = float(
        np.min(timestamps[filtered_test_idx]) - np.max(timestamps[train_idx])
    )
    if actual_gap < gap_seconds:
        raise AssertionError(
            f"Protocol B time gap {actual_gap} is below {gap_seconds} seconds"
        )
    info = {
        "families_in_training": sorted(str(value) for value in train_families),
        "families_in_test": sorted(
            str(value) for value in set(families[filtered_test_idx])
        ),
        "test_families_without_training_support": unsupported_test_families,
        "excluded_unsupported_test_groups": len(unsupported_groups),
        "excluded_unsupported_test_rows": int(len(test_idx) - len(filtered_test_idx)),
    }
    return train_idx, filtered_test_idx, gap_idx, actual_gap, info


def _protocol_b_split(dataset: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    train_parts: list[np.ndarray] = []
    test_parts: list[np.ndarray] = []
    gaps: dict[str, float] = {}
    excluded: dict[str, int] = {}
    family_support: dict[str, dict[str, Any]] = {}
    split_by_day: dict[str, dict[str, Any]] = {}
    base_splits: dict[
        str, tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, float]
    ] = {}
    for day in sorted(np.unique(dataset["day_ids"])):
        day_idx = np.flatnonzero(dataset["day_ids"] == day)
        train_local, test_local, excluded_local, gap = _time_gap_split(
            dataset["timestamps"][day_idx],
            dataset["group_ids"][day_idx],
        )
        base_splits[str(day)] = (
            day_idx,
            day_idx[train_local],
            day_idx[test_local],
            day_idx[excluded_local],
            gap,
        )
        train_parts.append(day_idx[train_local])

    initial_train_idx = np.concatenate(train_parts)
    training_raw_counts = Counter(
        np.asarray(dataset["raw_labels"])[initial_train_idx].tolist()
    )
    training_rare_labels = {
        label for label, count in training_raw_counts.items()
        if count < 50 and map_family(label) != "Benign"
    }
    split_families = np.asarray([
        map_family(label, training_rare_labels)
        for label in dataset["raw_labels"]
    ], dtype=object)
    train_parts = []
    test_parts = []
    for day, split in base_splits.items():
        day_idx, train_idx, original_test_idx, gap_idx, gap = split
        training_families = set(split_families[train_idx])
        unsupported_families = sorted(
            set(split_families[original_test_idx]) - training_families
        )
        unsupported_groups = set(dataset["group_ids"][
            original_test_idx[
                np.isin(
                    split_families[original_test_idx],
                    unsupported_families,
                )
            ]
        ])
        test_idx = original_test_idx[
            ~np.isin(dataset["group_ids"][original_test_idx], list(unsupported_groups))
        ]
        if not len(test_idx):
            raise ValueError(
                f"Protocol B {day} has no test groups with training-family support"
            )
        assert_no_group_overlap(dataset["group_ids"][train_idx],
                                dataset["group_ids"][test_idx])
        actual_gap = float(
            np.min(dataset["timestamps"][test_idx])
            - np.max(dataset["timestamps"][train_idx])
        )
        if actual_gap < 300:
            raise AssertionError(
                f"Protocol B time gap {actual_gap} is below 300 seconds"
            )
        family_info = {
            "families_in_training": sorted(
                str(value) for value in training_families
            ),
            "families_in_test": sorted(
                str(value) for value in set(split_families[test_idx])
            ),
            "test_families_without_training_support": [
                str(value) for value in unsupported_families
            ],
            "excluded_unsupported_test_groups": len(unsupported_groups),
            "excluded_unsupported_test_rows": int(
                len(original_test_idx) - len(test_idx)
            ),
        }
        train_parts.append(train_idx)
        test_parts.append(test_idx)
        gaps[day] = actual_gap
        excluded[day] = len(gap_idx)
        family_support[day] = family_info
        split_by_day[day] = {
            "minimum_gap_seconds": actual_gap,
            "training_rows": len(train_idx),
            "test_rows": len(test_idx),
            "excluded_gap_rows": len(gap_idx),
            "timestamp_valid_rows": int(np.isfinite(
                dataset["timestamps"][day_idx]
            ).sum()),
            "timestamp_invalid_rows": int(np.sum(
                ~np.isfinite(dataset["timestamps"][day_idx])
            )),
            **family_info,
        }
    train_idx = np.concatenate(train_parts)
    test_idx = np.concatenate(test_parts)
    assert_no_group_overlap(dataset["group_ids"][train_idx], dataset["group_ids"][test_idx])
    return (
        _dataset_subset(dataset, train_idx),
        _dataset_subset(dataset, test_idx),
        {
            "minimum_gap_seconds_by_day": gaps,
            "excluded_gap_rows_by_day": excluded,
            "family_support_by_day": family_support,
            "split_by_day": split_by_day,
            "family_mapping_fit_on_training_partition_only": True,
            "group_overlap": 0,
        },
    )


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, allow_nan=False), encoding="utf-8"
    )
    temporary.replace(path)


def _outer_result_path(results_dir: Path, day: str) -> Path:
    return results_dir / f"outer_{day}.json"


def _aggregate_protocol_a(
    per_day: dict[str, Any],
    expected_days: list[str],
    complete: bool | None = None,
) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for day in expected_days:
        normalized[day] = per_day.get(day, {
            "status": "incomplete",
            "error": "No completed outer-day result file is available.",
        })
    all_complete = all(
        normalized[day].get("status") == "complete" for day in expected_days
    )
    if complete is not None:
        all_complete = bool(complete) and all_complete
    complete_days = [
        result for result in normalized.values()
        if result.get("status") == "complete"
    ]
    eligible = [
        (day, normalized[day]) for day in expected_days
        if normalized[day].get("status") == "complete"
        and normalized[day].get("binary", {}).get("support", {}).get("attack", 0) >= 500
    ]
    eligible_days = [result for _, result in eligible]
    metric_names = (
        "recall", "precision", "false_positive_rate", "roc_auc", "pr_auc",
        "recall_at_fixed_fpr",
    )
    metrics = (
        _mean_metrics(
            eligible_days,
            metric_names,
        )
        if all_complete else {
            metric: None
            for name in metric_names
            for metric in (name, f"worst_day_{name}")
        }
    )
    return {
        "name": "Protocol A — nested leave-one-day-out, cross-day generalization",
        "status": "complete" if all_complete else "incomplete",
        "method": (
            "For each outer capture day, model and threshold selection use "
            "leave-one-day-out CV on the other four days only; fit on those days "
            "and score the outer day's cached valid rows once."
        ),
        "expected_days": expected_days,
        "completed_days": [
            day for day in expected_days
            if normalized[day].get("status") == "complete"
        ],
        "incomplete_days": [
            day for day in expected_days
            if normalized[day].get("status") != "complete"
        ],
        "per_day": normalized,
        "mean_and_worst_day": metrics,
        "eligible_days_at_least_500_attack_flows": [
            day for day, _ in eligible
        ],
        "metric_eligible_days": {
            metric: sum(
                result.get("binary", {}).get(metric) is not None
                for result in eligible_days
            )
            for metric in metric_names
        },
        "excluded_days_under_500_attack_flows": {
            day: normalized[day].get("binary", {})
            .get("support", {}).get("attack", 0)
            for day in expected_days
            if normalized[day].get("status") == "complete"
            and normalized[day].get("binary", {}).get("support", {}).get("attack", 0) < 500
        },
        "partial_results_are_not_aggregated": not all_complete,
        "group_overlap": 0,
        "outer_day_results_used_for_selection": False,
    }


def _aggregate_outer_results(
    results_dir: Path,
    expected_days: list[str],
    run_id: str,
) -> dict[str, Any]:
    per_day: dict[str, Any] = {}
    for day in expected_days:
        path = _outer_result_path(results_dir, day)
        if not path.is_file():
            per_day[day] = {
                "status": "incomplete",
                "error": "No result file exists for this outer day.",
            }
            continue
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            per_day[day] = {
                "status": "incomplete",
                "error": f"Unreadable result file: {exc}",
            }
            continue
        if result.get("run_id") != run_id or result.get("status") not in {
            "complete", "error",
        }:
            per_day[day] = {
                "status": "incomplete",
                "error": "Result is stale or does not contain a terminal status.",
            }
            continue
        result = dict(result)
        result["outer_day"] = day
        per_day[day] = result
    return _aggregate_protocol_a(per_day, expected_days)


def _evaluate_outer_day(
    dataset_dir: Path,
    outer_day: str,
    config: dict[str, Any],
    cache_dir: Path,
    logger: logging.Logger,
    confusion_dir: Path = MODEL_DIR,
    lofo_cache_dir: Path | None = None,
    score_dump_dir: Path | None = None,
) -> dict[str, Any]:
    timings: dict[str, float] = {}
    stage_start = time.perf_counter()
    inner_training = _load_training_sample(
        dataset_dir,
        outer_day,
        config,
        cache_dir,
        sample_cap=int(config["max_samples_per_day_family"]),
    )
    inner_training["x"] = inner_training["x"].astype(np.float32, copy=False)
    timings["load_inner_training_seconds"] = time.perf_counter() - stage_start
    logger.info(
        "%s: loaded inner-selection rows=%d in %.1fs",
        outer_day, inner_training["sampled_rows"], timings["load_inner_training_seconds"],
    )

    stage_start = time.perf_counter()
    cv = _binary_cv(
        inner_training, config, inner_training["day_ids"], LeaveOneGroupOut(),
        threshold_groups=inner_training["day_ids"],
    )
    timings["inner_grouped_cv_seconds"] = time.perf_counter() - stage_start
    logger.info(
        "%s: inner CV selected %s in %.1fs",
        outer_day, cv["selected_binary_model"], timings["inner_grouped_cv_seconds"],
    )

    stage_start = time.perf_counter()
    training = _load_training_sample(
        dataset_dir,
        outer_day,
        config,
        cache_dir,
        sample_cap=int(config["max_outer_train_samples_per_day_family"]),
    )
    training["x"] = training["x"].astype(np.float32, copy=False)
    version = hashlib.sha256(
        f"{config['seed']}|protocol-a|{outer_day}|{cv['selected_binary_model']}".encode()
    ).hexdigest()[:16]
    bundle = _fit_selected_pipeline(
        training, cv, config, version, lofo_cache_dir=lofo_cache_dir
    )
    timings["final_outer_fit_seconds"] = time.perf_counter() - stage_start
    logger.info(
        "%s: final outer fit rows=%d in %.1fs",
        outer_day, training["sampled_rows"], timings["final_outer_fit_seconds"],
    )

    stage_start = time.perf_counter()
    test_rows: list[np.ndarray] = []
    test_families: list[np.ndarray] = []
    test_raw: list[np.ndarray] = []
    test_groups: list[np.ndarray] = []
    test_times: list[np.ndarray] = []
    for values, families, raw_labels, groups, timestamps in _load_holdout(
        dataset_dir, outer_day, config, bundle["feature_names"],
        training["seen_row_hashes"], training["duplicate_counts"],
        set(training["rare_raw_labels"]), cache_dir,
    ):
        test_rows.append(values)
        test_families.append(families)
        test_raw.append(raw_labels)
        test_groups.append(groups)
        test_times.append(timestamps)
    if not test_rows:
        raise ValueError(f"No valid cached rows for outer day {outer_day}")
    test_families_all = np.concatenate(test_families)
    test = {
        "x": np.concatenate(test_rows).astype(np.float32, copy=False),
        "y_family": test_families_all,
        "y_binary": np.where(test_families_all == "Benign", "benign", "attack"),
        "raw_labels": np.concatenate(test_raw),
        "group_ids": np.concatenate(test_groups),
        "day_ids": np.full(sum(len(rows) for rows in test_rows), outer_day, dtype=object),
        "timestamps": np.concatenate(test_times),
        "feature_names": training["feature_names"],
    }
    assert_no_group_overlap(training["group_ids"], test["group_ids"])
    predictions = _prediction_arrays(bundle, test)
    if score_dump_dir is not None:
        score_dump_dir.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(
            score_dump_dir / f"outer_scores_{outer_day}.npz",
            scores=predictions["scores"].astype(np.float32),
            family_confidence=predictions["family_confidence"].astype(np.float32),
            isolation_scores=predictions["isolation_scores"].astype(np.float32),
            unknown=predictions["unknown"],
            y_binary=(test["y_binary"] == "attack").astype(np.int8),
            y_family=test["y_family"],
            group_ids=test["group_ids"],
            timestamps=test["timestamps"],
        )
    result = _evaluate_fold(bundle, test, training, predictions=predictions)
    result["binary"].pop("accuracy", None)
    result["binary"].pop("macro_f1", None)
    result["binary"]["fixed_fpr_target"] = float(config["max_false_positive_rate"])
    timings["outer_day_scoring_seconds"] = time.perf_counter() - stage_start
    confusion_dir.mkdir(parents=True, exist_ok=True)
    logger.info(
        "%s: scored %d rows in %.1fs",
        outer_day, len(test["x"]), timings["outer_day_scoring_seconds"],
    )
    _save_confusion(
        confusion_dir / f"confusion_{outer_day.lower()}_binary.png",
        np.asarray(result["binary"]["confusion_matrix"]),
        ["benign", "attack"],
        f"CICIDS2017 binary confusion matrix — {outer_day}",
    )
    if result["family_confusion_matrix"] is not None:
        _save_confusion(
            confusion_dir / f"confusion_{outer_day.lower()}_family.png",
            np.asarray(result["family_confusion_matrix"]),
            result["family_confusion_labels"],
            f"CICIDS2017 family confusion matrix — {outer_day}",
        )
    result.update({
        "status": "complete",
        "model_version": version,
        "selected_binary_model": cv["selected_binary_model"],
        "training_days": training["train_days"],
        "inner_train_sampled_rows": inner_training["sampled_rows"],
        "outer_train_sampled_rows": training["sampled_rows"],
        "test_rows": len(test["x"]),
        "threshold": float(bundle["binary_threshold"]),
        "selected_features": bundle["preprocessor"].feature_names_,
        "feature_names": training["feature_names"],
        "seed": int(config["seed"]),
        "training_seed": int(config["seed"]),
        "train_test_group_overlap": 0,
        "candidate_metrics": {
            name: {
                key: value for key, value in candidate.items()
                if key not in {
                    "calibrator", "oof_raw_scores", "oof_truth", "oof_calibrated_scores",
                    "oof_predictions",
                }
            }
            for name, candidate in cv["binary_candidates"].items()
        },
        "timings": timings,
        "elapsed_seconds": sum(timings.values()),
    })
    return result


def _protocol_a(
    dataset_dir: Path,
    days: list[str],
    config: dict[str, Any],
    cache_dir: Path | None = None,
    logger: logging.Logger | None = None,
    lofo_cache_dir: Path | None = None,
) -> dict[str, Any]:
    active_logger = logger or logging.getLogger(__name__)
    cache = cache_dir or _prepare_day_cache(dataset_dir, config, log=active_logger)
    per_day = {
        day: _evaluate_outer_day(
            dataset_dir, day, config, cache, active_logger,
            lofo_cache_dir=lofo_cache_dir,
        )
        for day in days
    }
    return _aggregate_protocol_a(per_day, days, complete=True)


def _protocol_b(
    dataset: dict[str, Any],
    config: dict[str, Any],
    lofo_cache_dir: Path | None = None,
) -> dict[str, Any]:
    training, test, split_info = _protocol_b_split(dataset)
    training_raw_counts = Counter(training["raw_labels"].tolist())
    rare_labels = {
        label for label, count in training_raw_counts.items()
        if count < 50 and map_family(label) != "Benign"
    }
    for partition in (training, test):
        partition["y_family"] = np.asarray([
            map_family(label, rare_labels) for label in partition["raw_labels"]
        ], dtype=object)
        partition["y_binary"] = np.where(
            partition["y_family"] == "Benign", "benign", "attack"
        )
    splitter = GroupKFold(n_splits=3)
    cv = _binary_cv(
        training, config, training["group_ids"], splitter,
        estimators=int(config["protocol_b_estimators"]),
        threshold_groups=training.get("day_ids"),
    )
    version = hashlib.sha256(
        f"{config['seed']}|protocol-b|{cv['selected_binary_model']}".encode()
    ).hexdigest()[:16]
    bundle = _fit_selected_pipeline(
        training, cv, config, version, lofo_cache_dir=lofo_cache_dir
    )
    day_results: dict[str, Any] = {}
    for day in sorted(np.unique(test["day_ids"])):
        day_idx = np.flatnonzero(test["day_ids"] == day)
        one_day = _dataset_subset(test, day_idx)
        day_results[str(day)] = _evaluate_fold(bundle, one_day, training)
    valid_days = [
        result for result in day_results.values()
        if result["binary"]["support"]["attack"] >= 500
        and result["binary"]["support"]["benign"] > 0
    ]
    return {
        "name": "Protocol B — in-distribution detection, not cross-day generalisation",
        "label": "in-distribution detection, not cross-day generalisation",
        "method": (
            "Within each capture day, earlier flow-burst groups train the model; "
            "later groups test it, with a five-minute exclusion gap. Candidate "
            "and threshold selection use 3-fold GroupKFold on training groups only."
        ),
        "per_day": day_results,
        "eligible_days_at_least_500_attacks": [
            day for day, result in day_results.items()
            if result["binary"]["support"]["attack"] >= 500
            and result["binary"]["support"]["benign"] > 0
        ],
        "benign_only_check_days": [
            day for day, result in day_results.items()
            if result["binary"]["support"]["attack"] == 0
        ],
        "excluded_days_under_500_attack_flows": {
            day: result["binary"]["support"]["attack"]
            for day, result in day_results.items()
            if result["binary"]["support"]["attack"] < 500
        },
        "mean_and_worst_day": _mean_metrics(
            valid_days, ("recall", "precision", "false_positive_rate", "roc_auc", "pr_auc")
        ),
        "selected_binary_model": cv["selected_binary_model"],
        "candidate_metrics": {
            name: {
                key: value for key, value in candidate.items()
                if key not in {
                    "calibrator", "oof_raw_scores", "oof_truth", "oof_calibrated_scores",
                    "oof_predictions",
                }
            }
            for name, candidate in cv["binary_candidates"].items()
        },
        "split": split_info,
        "train_rows": len(training["x"]),
        "test_rows": len(test["x"]),
        "training_sample_cap": "up to configured cap per day/family; test is the corresponding sampled remainder",
        "rare_labels_mapped_using_training_partition_only": sorted(rare_labels),
        "train_test_group_overlap": 0,
        "outer_test_used_for_selection": False,
    }


def _previous_candidate_table(previous_metrics: dict[str, Any]) -> dict[str, Any]:
    candidates = previous_metrics.get("cross_validation", {}).get("binary_candidates", {})
    return {
        name: {
            "recall": result.get("recall"),
            "false_positive_rate": result.get("false_positive_rate"),
            "train_to_cv_gap": result.get("train_to_cv_gap"),
        }
        for name, result in candidates.items()
    }


def _train_legacy(config_path: Path = DEFAULT_CONFIG) -> dict[str, Any]:
    config = _read_config(config_path)
    dataset_dir = _resolve_dataset_dir(config)
    old_metrics_path = MODEL_DIR / "metrics.json"
    previous_metrics = (
        json.loads(old_metrics_path.read_text(encoding="utf-8"))
        if old_metrics_path.is_file() else {}
    )
    day_names = sorted({
        day
        for path in dataset_dir.glob("*.csv")
        if (day := _weekday(path.name)) is not None
    })
    if len(day_names) != 5:
        raise ValueError(f"Protocol A requires all five capture days; found {day_names}")

    lofo_cache_dir = ROOT / "results" / "lofo_models"
    protocol_a = _protocol_a(
        dataset_dir, day_names, config, lofo_cache_dir=lofo_cache_dir
    )
    all_days = _load_training_sample(dataset_dir, None, config)
    all_days["x"] = all_days["x"].astype(np.float32, copy=False)
    protocol_b = _protocol_b(all_days, config, lofo_cache_dir=lofo_cache_dir)
    deployment_cv = _binary_cv(
        all_days, config, all_days["day_ids"], LeaveOneGroupOut(),
        threshold_groups=all_days["day_ids"],
    )
    version = hashlib.sha256(
        json.dumps(config, sort_keys=True).encode("utf-8")
        + "|".join(day_names).encode("utf-8")
        + all_days["x"].tobytes()
        + "|".join(all_days["y_family"].tolist()).encode("utf-8")
    ).hexdigest()[:16]
    bundle = _fit_selected_pipeline(
        all_days, deployment_cv, config, version, lofo_cache_dir=lofo_cache_dir
    )
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    saved_config = dict(config)
    saved_config["model_version"] = version
    saved_config["evaluation_protocols"] = [
        "nested_leave_one_day_out",
        "within_day_grouped_time_gap",
    ]
    (MODEL_DIR / "detector_config.json").write_text(
        json.dumps(saved_config, indent=2, sort_keys=True), encoding="utf-8"
    )
    joblib.dump(bundle, MODEL_DIR / "detector.joblib", compress=3)
    protocol_a_metrics = protocol_a["mean_and_worst_day"]
    protocol_b_metrics = protocol_b["mean_and_worst_day"]
    report = {
        "schema_version": METRIC_SCHEMA_VERSION,
        "model_version": version,
        "evaluation_status": "nested_multi_protocol; outer-day results never used for selection",
        "dataset": {
            "directory": str(dataset_dir.relative_to(ROOT)),
            "capture_days": day_names,
            "rows_parsed": all_days["total_clean_rows"],
            "training_rows_sampled": all_days["sampled_rows"],
            "source_rows_by_file": all_days["source_counts"],
            "duplicate_rows_removed": all_days["duplicate_counts"]["removed"],
            "training_family_counts": all_days["family_counts"],
            "training_family_counts_by_day": all_days["family_day_counts"],
            "training_raw_label_counts": all_days["raw_counts"],
            "rare_raw_labels_merged_to_other_attack_for_training": all_days["rare_raw_labels"],
            "cleaning": [
                "strip column whitespace",
                "drop NaN/Inf selected features",
                "deduplicate exact rows by row fingerprint",
            ],
        },
        "selected_models": {
            "deployment_binary": deployment_cv["selected_binary_model"],
            "deployment_family": "extra_trees_balanced",
            "selected_features": bundle["preprocessor"].feature_names_,
            "input_feature_names": all_days["feature_names"],
            "shortcut_features_removed": [
                "ports", "timestamps", "flow IDs", "IP addresses", "labels", "capture-day identifiers",
            ],
            "unknown_path": "stage 1 attack plus family confidence below the LOFO-calibrated threshold (detector.routing, policy " + routing.ROUTING_POLICY + "); isolation score is diagnostic only",
        },
        "binary": {
            **protocol_a_metrics,
            "protocol_a_per_day": {
                day: result["binary"] for day, result in protocol_a["per_day"].items()
            },
            "protocol_b_mean_and_worst_day": protocol_b_metrics,
            "threshold_selection_target_fpr": float(config["max_false_positive_rate"]),
            "deployment_cv_candidates": {
                name: {
                    key: value for key, value in candidate.items()
                    if key not in {
                        "calibrator", "oof_raw_scores", "oof_truth", "oof_calibrated_scores",
                        "oof_predictions",
                    }
                }
                for name, candidate in deployment_cv["binary_candidates"].items()
            },
            "historical_isolation_forest_candidate_table": _previous_candidate_table(previous_metrics),
        },
        "family": {
            "protocol_a_per_day": {
                day: result["family_on_shared_training_families"]
                for day, result in protocol_a["per_day"].items()
            },
            "protocol_b_per_day": {
                day: result["family_on_shared_training_families"]
                for day, result in protocol_b["per_day"].items()
            },
            "not_generalization_tested_by_day": {
                day: result["not_generalization_tested"]
                for day, result in protocol_a["per_day"].items()
            },
            "unseen_family_unknown_fraction_by_day": {
                day: result["unseen_family_attacks"]
                for day, result in protocol_a["per_day"].items()
            },
            "rare_original_labels_merged_to_other_attack": all_days["rare_raw_labels"],
        },
        "protocol_a": protocol_a,
        "protocol_b": protocol_b,
        "per_held_out_day": protocol_a["per_day"],
        "calibration": {
            "method": "Platt scaling on training-only grouped out-of-fold predictions",
            "protocol_a": {
                day: result["calibration"]
                for day, result in protocol_a["per_day"].items()
            },
        },
        "cross_validation": {
            "method": "inner grouped CV; each outer day is excluded from selection and threshold fitting",
            "candidate_selection_on_outer_days": False,
            "threshold_selection_on_outer_days": False,
            "group_overlap": 0,
            "deployment_selected_binary": deployment_cv["selected_binary_model"],
            "deployment_candidate_metrics": {
                name: {
                    key: value for key, value in candidate.items()
                    if key not in {
                        "calibrator", "oof_raw_scores", "oof_truth", "oof_calibrated_scores",
                        "oof_predictions",
                    }
                }
                for name, candidate in deployment_cv["binary_candidates"].items()
            },
            "historical_candidate_table": _previous_candidate_table(previous_metrics),
        },
        "targets": {
            "cross_day_recall_at_least_95_percent": {
                "reached": bool(
                    protocol_a_metrics["recall"] is not None
                    and protocol_a_metrics["recall"] >= 0.95
                ),
                "mean_recall": protocol_a_metrics["recall"],
                "worst_day_recall": protocol_a_metrics["worst_day_recall"],
            },
            "binary_false_positive_rate_at_most_1_percent": {
                "mean_fpr": protocol_a_metrics["false_positive_rate"],
                "worst_day_fpr": protocol_a_metrics["worst_day_false_positive_rate"],
            },
        },
        "cross_dataset": {
            "dataset": "UNSW-NB15",
            "status": "skipped" if not (ROOT / "data" / "unsw").exists() else "not_run",
            "reason": "data/unsw/ is absent" if not (ROOT / "data" / "unsw").exists()
            else "UNSW-NB15 files are present but no aligned feature schema is configured",
        },
        "rejected_configurations": [
            {
                "name": "94-percent validation configuration",
                "validation_accuracy": 0.94,
                "held_out_accuracy": 0.549,
                "reason": "capture-day overfit; rejected",
            },
            {
                "name": "Isolation Forest-only stage 1",
                "reason": "benign-only detector misses flood traffic and had low cross-validation attack recall; retained only as an unknown-anomaly score",
            },
        ],
        "known_limitations": [
            "Historical capture days were accessed in earlier work; these nested multi-day results are development estimates, not pristine benchmarks.",
            "Attack families are capture-day-confounded; only families present in both outer training and test are scored.",
            "Training uses per-day/family caps to bound runtime; Protocol A scores all valid outer-day rows.",
            "Protocol B is in-distribution detection, not cross-day generalisation; it uses sampled bursts.",
            "No UNSW-NB15 score is available because data/unsw/ is absent.",
        ],
    }
    validate_metrics_schema(report)
    (MODEL_DIR / "metrics.json").write_text(
        json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
    )
    return report


def _create_evaluation_logger(path: Path) -> logging.Logger:
    path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"detector.evaluation.{path.stem}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file_handler = logging.FileHandler(path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


def _result_is_resumable(path: Path, run_id: str) -> bool:
    if not path.is_file():
        return False
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return result.get("status") == "complete" and result.get("run_id") == run_id


def _requested_days(days: list[str] | None, available: list[str]) -> list[str]:
    if not days:
        return available
    requested = [part.strip().capitalize() for value in days for part in value.split(",") if part.strip()]
    unknown = sorted(set(requested) - set(available))
    if unknown:
        raise ValueError(f"Unknown capture day(s) {unknown}; expected {available}")
    return list(dict.fromkeys(requested))


def _train_deployment_model(
    dataset_dir: Path,
    config: dict[str, Any],
    cache_dir: Path,
    results_dir: Path,
    run_id: str,
    smoke: bool,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Fit the all-days deployment bundle and save it as a verified artifact.

    This model saw all five capture days during training, so it has NO
    held-out estimate; Protocol A per-day results are the honest evaluation.
    Resumable via results/deployment_model.json.
    """
    checkpoint = results_dir / "deployment_model.json"
    if checkpoint.is_file():
        saved = json.loads(checkpoint.read_text(encoding="utf-8"))
        if saved.get("status") == "complete" and saved.get("run_id") == run_id:
            logger.info("deployment model: skipping complete checkpoint")
            return saved

    started = time.perf_counter()
    all_days = _load_training_sample(
        dataset_dir, None, config, cache_dir,
        sample_cap=int(config["max_outer_train_samples_per_day_family"]),
    )
    all_days["x"] = all_days["x"].astype(np.float32, copy=False)
    deployment_cv = _binary_cv(
        all_days, config, all_days["day_ids"], LeaveOneGroupOut(),
        threshold_groups=all_days["day_ids"],
    )
    version = hashlib.sha256(
        json.dumps(config, sort_keys=True).encode("utf-8")
        + "|".join(sorted(set(all_days["day_ids"].tolist()))).encode("utf-8")
        + all_days["x"].tobytes()
        + "|".join(all_days["y_family"].tolist()).encode("utf-8")
    ).hexdigest()[:16]
    bundle = _fit_selected_pipeline(
        all_days,
        deployment_cv,
        config,
        version,
        lofo_cache_dir=results_dir / "lofo_models",
    )
    model_dir = (
        results_dir / "smoke_models" if smoke else MODEL_DIR
    )
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / "detector.joblib"
    manifest = artifacts.build_manifest(
        model_version=version,
        bundle=bundle,
        config=config,
        data_cache_key=cache_dir.name,
        metrics_path=None,
        root=ROOT,
        extra={
            "held_out_estimate": "none — trained on all five capture days",
            "deployment": True,
        },
    )
    manifest = artifacts.write_artifact(bundle, model_path, manifest)
    rules_path = model_dir / "flow_rules.joblib"
    rules_manifest = artifacts.build_manifest(
        model_version=version,
        bundle={
            "feature_names": bundle["feature_names"],
            "flow_rule_detector": bundle["flow_rule_detector"],
        },
        config=config,
        data_cache_key=cache_dir.name,
        metrics_path=None,
        root=ROOT,
        extra={
            "artifact_role": "rules_only_fallback",
            "held_out_estimate": "none — trained on all five capture days",
        },
    )
    artifacts.write_artifact(
        {
            "model_version": version,
            "flow_rule_detector": bundle["flow_rule_detector"],
        },
        rules_path,
        rules_manifest,
    )
    if not smoke:
        saved_config = dict(config)
        saved_config["model_version"] = version
        saved_config["evaluation_protocols"] = [
            "nested_leave_one_day_out",
            "within_day_grouped_time_gap",
        ]
        (MODEL_DIR / "detector_config.json").write_text(
            json.dumps(saved_config, indent=2, sort_keys=True), encoding="utf-8"
        )
    result = {
        "status": "complete",
        "run_id": run_id,
        "model_version": version,
        "held_out_estimate": "none — trained on all five capture days",
        "selected_binary_model": deployment_cv["selected_binary_model"],
        "selected_features": list(bundle["preprocessor"].feature_names_),
        "binary_threshold": float(bundle["binary_threshold"]),
        "unknown_family_confidence": float(bundle["unknown_family_confidence"]),
        "unknown_routing": bundle.get("unknown_routing"),
        "training_rows": len(all_days["x"]),
        "artifact": str(model_path.relative_to(ROOT)),
        "manifest": str(
            model_path.with_suffix(".manifest.json").relative_to(ROOT)
        ),
        "artifact_sha256": manifest["artifact_sha256"],
        "operating_points": bundle.get("operating_points"),
        "flow_rule_fallback": {
            "artifact": str(rules_path.relative_to(ROOT)),
            "calibration": "training-days benign FPR <= config.max_false_positive_rate",
        },
        "elapsed_seconds": time.perf_counter() - started,
    }
    _write_json_atomic(checkpoint, result)
    return result


def train(
    config_path: Path = DEFAULT_CONFIG,
    *,
    resume: bool = True,
    force: bool = False,
    days: list[str] | None = None,
    smoke: bool = False,
    inner_cap: int | None = None,
    outer_cap: int | None = None,
) -> dict[str, Any]:
    config = _read_config(config_path)
    dataset_dir = _resolve_dataset_dir(config)
    available_days = sorted({
        day
        for path in dataset_dir.glob("*.csv")
        if (day := _weekday(path.name)) is not None
    })
    if len(available_days) != 5:
        raise ValueError(f"Protocol A requires all five capture days; found {available_days}")
    selected_days = _requested_days(days, available_days)
    run_config = dict(config)
    if inner_cap is not None:
        run_config["max_samples_per_day_family"] = int(inner_cap)
    if outer_cap is not None:
        run_config["max_outer_train_samples_per_day_family"] = int(outer_cap)
    if run_config["max_outer_train_samples_per_day_family"] < run_config[
        "max_samples_per_day_family"
    ]:
        raise ValueError("Outer training cap must be at least the inner selection cap")
    sample_fraction = None
    if smoke:
        sample_fraction = float(config["smoke_fraction"])
        run_config["max_samples_per_day_family"] = min(
            int(config["max_samples_per_day_family"]), 1000
        )
        run_config["max_outer_train_samples_per_day_family"] = run_config[
            "max_samples_per_day_family"
        ]
        run_config["binary_estimators"] = min(int(config["binary_estimators"]), 12)
        run_config["max_inner_cv_estimators"] = min(
            int(config["max_inner_cv_estimators"]), 12
        )
        run_config["outer_fit_estimators"] = min(
            int(config["outer_fit_estimators"]), 12
        )
        run_config["family_estimators"] = min(int(config["family_estimators"]), 16)
        run_config["max_selected_features"] = min(int(config["max_selected_features"]), 20)
    cache_dir = _cache_root(dataset_dir, run_config, sample_fraction)
    run_id = hashlib.sha256(
        json.dumps(run_config, sort_keys=True).encode("utf-8")
        + cache_dir.name.encode("utf-8")
    ).hexdigest()
    results_dir = ROOT / "results" / ("smoke" if smoke else "")
    log_path = (
        results_dir / "evaluation.log"
        if smoke else ROOT / config["evaluation_log"]
    )
    logger = _create_evaluation_logger(log_path)
    started = time.perf_counter()
    logger.info(
        "Starting %s run %s for days=%s (resume=%s, force=%s)",
        "2% smoke" if smoke else "full",
        run_id[:16], selected_days, resume, force,
    )
    cache_dir = _prepare_day_cache(
        dataset_dir, run_config, sample_fraction=sample_fraction, log=logger
    )
    manifest = json.loads((cache_dir / "manifest.json").read_text(encoding="utf-8"))
    confusion_dir = results_dir / "confusion" if smoke else MODEL_DIR
    lofo_cache_dir = results_dir / "lofo_models"
    for day in selected_days:
        result_path = _outer_result_path(results_dir, day)
        if resume and not force and _result_is_resumable(result_path, run_id):
            logger.info("%s: skipping complete result for this run", day)
            continue
        day_started = time.perf_counter()
        logger.info("%s: outer-day evaluation started", day)
        try:
            result = _evaluate_outer_day(
                dataset_dir, day, run_config, cache_dir, logger, confusion_dir,
                lofo_cache_dir=lofo_cache_dir,
                score_dump_dir=results_dir / "outer_scores",
            )
            result["run_id"] = run_id
            result["cache_key"] = cache_dir.name
            result["elapsed_seconds"] = time.perf_counter() - day_started
            result["finished_at_epoch"] = time.time()
            _write_json_atomic(result_path, result)
            logger.info(
                "%s: complete in %.1fs; recall=%s precision=%s FPR=%s",
                day,
                result["elapsed_seconds"],
                result["binary"].get("recall"),
                result["binary"].get("precision"),
                result["binary"].get("false_positive_rate"),
            )
        except Exception as exc:
            failure = {
                "status": "error",
                "run_id": run_id,
                "cache_key": cache_dir.name,
                "day": day,
                "seed": int(run_config["seed"]),
                "elapsed_seconds": time.perf_counter() - day_started,
                "error": str(exc),
                "traceback": traceback.format_exc(),
                "finished_at_epoch": time.time(),
            }
            _write_json_atomic(result_path, failure)
            logger.exception("%s: failed after %.1fs; continuing", day, failure["elapsed_seconds"])

    protocol_a = _aggregate_outer_results(results_dir, available_days, run_id)
    completed_results = [
        result for result in protocol_a["per_day"].values()
        if result.get("status") == "complete"
    ]
    cumulative_day_time = sum(
        float(result.get("elapsed_seconds", 0.0)) for result in completed_results
    )
    total_runtime = float(manifest.get("elapsed_seconds", 0.0)) + cumulative_day_time
    binary_metrics = protocol_a["mean_and_worst_day"]
    per_day_binary: dict[str, Any] = {}
    for day, result in protocol_a["per_day"].items():
        binary = result.get("binary", {})
        per_day_binary[day] = {
            key: binary.get(key)
            for key in (
                "recall", "precision", "false_positive_rate", "roc_auc", "pr_auc",
                "recall_at_fixed_fpr", "fixed_fpr_target",
            )
        } if result.get("status") == "complete" else {
            "status": "incomplete",
            "error": result.get("error"),
        }
    aggregate = {
        "status": protocol_a["status"],
        "expected_days": len(available_days),
        "completed_days": len(protocol_a["completed_days"]),
        "incomplete_days": protocol_a["incomplete_days"],
        "mean_and_worst_day": binary_metrics,
        "partial_results_are_not_aggregated": protocol_a["partial_results_are_not_aggregated"],
    }
    deployment_started = time.perf_counter()
    try:
        deployment_model = _train_deployment_model(
            dataset_dir, run_config, cache_dir, results_dir, run_id, smoke, logger
        )
    except Exception as exc:
        logger.exception("deployment model training failed")
        deployment_model = {
            "status": "error",
            "run_id": run_id,
            "error": str(exc),
            "traceback": traceback.format_exc(),
        }
    deployment_seconds = time.perf_counter() - deployment_started
    report = {
        "schema_version": 3,
        "model_version": run_id[:16],
        "evaluation_status": protocol_a["status"],
        "dataset": {
            "directory": str(dataset_dir.relative_to(ROOT)),
            "capture_days": available_days,
            "cleaned_cache": str(cache_dir.relative_to(ROOT)),
            "cache_key": cache_dir.name,
            "cleaning_config": manifest["cleaning_config"],
            "feature_names": manifest["feature_names"],
            "duplicate_rows_removed": manifest["duplicate_rows_removed"],
            "smoke_sample_fraction": sample_fraction,
        },
        "budget": {
            "inner_max_rows_per_day_family": int(run_config["max_samples_per_day_family"]),
            "outer_max_rows_per_day_family": int(
                run_config["max_outer_train_samples_per_day_family"]
            ),
            "maximum_hyperparameter_trials": int(run_config["max_hyperparameter_trials"]),
            "maximum_candidate_models": int(run_config["max_candidate_models"]),
            "models_used": ["Random Forest", "LightGBM", "Extra Trees"][
                :int(run_config["max_candidate_models"])
            ],
            "pruning": (
                "One low-tree screening fold prunes the lowest-ranked candidate before "
                "the remaining inner folds; all pruning is within outer-training days."
            ),
            "seed": int(run_config["seed"]),
        },
        "binary": {
            **binary_metrics,
            "fixed_fpr_target": 0.01,
            "per_day": per_day_binary,
            "threshold_selection_target_fpr": float(run_config["max_false_positive_rate"]),
        },
        "family": {
            "per_day_on_training-seen_families": {
                day: result.get("family_on_shared_training_families")
                for day, result in protocol_a["per_day"].items()
                if result.get("status") == "complete"
            },
            "not_generalization_tested_by_day": {
                day: result.get("not_generalization_tested", [])
                for day, result in protocol_a["per_day"].items()
                if result.get("status") == "complete"
            },
            "unseen_family_unknown_fraction_by_day": {
                day: result.get("unseen_family_attacks")
                for day, result in protocol_a["per_day"].items()
                if result.get("status") == "complete"
            },
        },
        "protocol_a": protocol_a,
        "aggregate": aggregate,
        "per_held_out_day": protocol_a["per_day"],
        "deployment_model": deployment_model,
        "unknown_routing": {
            "policy_id": routing.ROUTING_POLICY,
            "module": "ai-service/detector/routing.py",
            "description": (
                "Stage-1 flagged flows route to UNKNOWN_ANOMALY when family "
                "confidence is below a threshold calibrated by leave-one-"
                "family-out on the training days only; shared by training, "
                "diagnostics, the saved bundle, and Detector.predict."
            ),
            "isolation_forest_role": "diagnostic_only",
        },
        "runtime": {
            "cache_preprocessing_seconds": float(manifest.get("elapsed_seconds", 0.0)),
            "cumulative_outer_day_seconds": cumulative_day_time,
            "deployment_model_seconds": float(deployment_seconds),
            # Wall time of this invocation: cache + outer days + deployment
            # training + reporting. On resumed runs completed days are
            # skipped, so this is the honest cost of *this* invocation.
            "total_runtime_seconds": time.perf_counter() - started,
            "this_invocation_wall_seconds": time.perf_counter() - started,
        },
        "outer_day_results_used_for_selection": False,
        "accuracy_headline_reported": False,
        "known_limitations": [
            "These CICIDS2017 days were accessed in earlier development work; results are not a pristine benchmark.",
            "Families absent from an outer training split are reported as not generalisation-tested.",
            "Full-run cache and training caps bound computation and should be recorded with every result.",
            "A smoke run uses a deterministic 2% sample and is only a pipeline check, not model evidence.",
        ],
    }
    validate_metrics_schema(report)
    report_path = (
        results_dir / "smoke_metrics.json"
        if smoke else MODEL_DIR / "metrics.json"
    )
    _write_json_atomic(report_path, report)
    logger.info(
        "Evaluation %s: %d/%d days complete; cumulative runtime %.1fs; metrics=%s",
        protocol_a["status"], len(protocol_a["completed_days"]),
        len(available_days), total_runtime, report_path,
    )
    for handler in list(logger.handlers):
        handler.flush()
        handler.close()
        logger.removeHandler(handler)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run resumable nested leave-one-day-out CICIDS2017 evaluation"
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--resume", dest="resume", action="store_true", default=True)
    parser.add_argument("--no-resume", dest="resume", action="store_false")
    parser.add_argument("--force", action="store_true", help="Rerun the selected days")
    parser.add_argument("--days", nargs="+", help="Capture day(s) to evaluate, e.g. Monday Friday")
    parser.add_argument("--inner-cap", type=int, help="Override rows per day/family for inner model selection")
    parser.add_argument("--outer-cap", type=int, help="Override rows per day/family for final outer training")
    parser.add_argument("--smoke", action="store_true", help="Validate with a deterministic 2%% sample")
    args = parser.parse_args(argv)
    result = train(
        args.config.resolve(),
        resume=args.resume,
        force=args.force,
        days=args.days,
        smoke=args.smoke,
        inner_cap=args.inner_cap,
        outer_cap=args.outer_cap,
    )
    print(json.dumps({
        "evaluation_status": result["evaluation_status"],
        "model_version": result["model_version"],
        "protocol_a": result["protocol_a"]["mean_and_worst_day"],
        "incomplete_days": result["protocol_a"]["incomplete_days"],
        "runtime": result["runtime"],
        "metrics_path": str(
            (ROOT / "results" / "smoke_metrics.json")
            if args.smoke else MODEL_DIR / "metrics.json"
        ),
    }, indent=2))
    return 0 if result["evaluation_status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
