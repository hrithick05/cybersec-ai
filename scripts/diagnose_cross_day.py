from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import queue
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import matplotlib
import numpy as np
from scipy.stats import rankdata
from sklearn.metrics import roc_curve
from sklearn.model_selection import LeaveOneGroupOut

matplotlib.use("Agg", force=True)
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import GroupKFold

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ai-service"))
from detector import train
from detector.flow_rules import FlowFeatureRuleDetector

SCORE_BATCH_SIZE = 50_000
QUANTILE_SAMPLE_LIMIT = 200_000
DIAGNOSTIC_VERSION = 11


def _json_write(path: Path, payload: dict[str, Any]) -> tuple[float, int]:
    started = time.perf_counter()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    temporary.replace(path)
    return time.perf_counter() - started, path.stat().st_size


def _progress(
    day: str,
    stage: str,
    status: str,
    elapsed: float,
    rows: int = 0,
    file_size_bytes: int | None = None,
) -> None:
    payload: dict[str, Any] = {
        "day": day,
        "stage": stage,
        "status": status,
        "elapsed_seconds": round(float(elapsed), 3),
        "rows_processed": int(rows),
    }
    if file_size_bytes is not None:
        payload["file_size_bytes"] = int(file_size_bytes)
    print(
        "PROGRESS "
        + json.dumps(payload, separators=(",", ":")),
        flush=True,
    )


def _wilson(successes: int, total: int) -> list[float] | None:
    if total == 0:
        return None
    z = 1.959963984540054
    probability = successes / total
    denominator = 1 + z * z / total
    center = (probability + z * z / (2 * total)) / denominator
    half_width = z * math.sqrt(
        probability * (1 - probability) / total
        + z * z / (4 * total * total)
    ) / denominator
    return [max(0.0, center - half_width), min(1.0, center + half_width)]


def _quantiles(
    scores: np.ndarray,
    mask: np.ndarray,
    sample_indices: np.ndarray | None = None,
) -> dict[str, Any]:
    scores = np.asarray(scores)
    selected = np.flatnonzero(np.asarray(mask, dtype=bool))
    if sample_indices is not None:
        selected = np.intersect1d(selected, sample_indices, assume_unique=False)
    count = int(len(selected))
    return {
        "values_5_50_95": (
            [float(value) for value in np.quantile(scores[selected], [0.05, 0.5, 0.95])]
            if count else [None, None, None]
        ),
        "sample_rows": count,
    }


def _sample_indices(size: int, seed: int) -> np.ndarray:
    if size <= QUANTILE_SAMPLE_LIMIT:
        return np.arange(size, dtype=np.int64)
    rng = np.random.default_rng(seed)
    return np.sort(rng.choice(size, size=QUANTILE_SAMPLE_LIMIT, replace=False))


def _binary_metrics(
    truth: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    predicted = np.where(scores >= threshold, "attack", "benign")
    result = train._binary_summary(truth, predicted, scores)
    if result["support"]["attack"] == 0:
        result.update({
            "recall": None,
            "precision": None,
            "roc_auc": None,
            "pr_auc": None,
        })
    matrix = result["confusion_matrix"]
    result["recall_ci95"] = _wilson(
        matrix[1][1], matrix[1][0] + matrix[1][1]
    )
    result["predicted_attack_count"] = int(np.sum(predicted == "attack"))
    return result


def _best_recall_at_fpr(
    truth: np.ndarray,
    raw_scores: np.ndarray,
    target: float,
) -> dict[str, float | None] | None:
    attack = np.asarray(truth) == "attack"
    if not attack.any() or attack.all():
        return None
    fpr, recall, thresholds = roc_curve(attack, raw_scores)
    eligible = np.flatnonzero(fpr <= target)
    if not len(eligible):
        return {"recall": 0.0, "observed_fpr": 0.0, "threshold": None}
    best = int(eligible[np.argmax(recall[eligible])])
    threshold = float(thresholds[best])
    return {
        "recall": float(recall[best]),
        "observed_fpr": float(fpr[best]),
        "threshold": threshold if np.isfinite(threshold) else None,
    }


def _rank_normalize_by_day(dataset: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(dataset)
    values = np.asarray(dataset["x"], dtype=np.float32)
    output = np.full(values.shape, np.nan, dtype=np.float32)
    day_ids = np.asarray(dataset["day_ids"])
    for day in np.unique(day_ids):
        indices = np.flatnonzero(day_ids == day)
        day_values = values[indices]
        ranks = rankdata(
            day_values, axis=0, method="average", nan_policy="omit"
        )
        counts = np.maximum(np.isfinite(day_values).sum(axis=0), 1)
        output[indices] = ((ranks - 0.5) / counts).astype(np.float32)
    normalized["x"] = output
    return normalized


def _feature_shift(
    training: np.ndarray,
    outer: np.ndarray,
    names: list[str],
) -> dict[str, Any]:
    training_q = np.quantile(training, [0.25, 0.5, 0.75], axis=0)
    outer_q = np.quantile(outer, [0.25, 0.5, 0.75], axis=0)
    rows = []
    for index, name in enumerate(names):
        iqr = max(float(training_q[2, index] - training_q[0, index]), 1e-9)
        edges = np.unique(np.concatenate((
            [-np.inf],
            np.quantile(training[:, index], np.linspace(0.1, 0.9, 9)),
            [np.inf],
        )))
        if len(edges) < 3:
            psi = 0.0
        else:
            reference = np.histogram(training[:, index], bins=edges)[0].astype(float) + 1e-6
            observed = np.histogram(outer[:, index], bins=edges)[0].astype(float) + 1e-6
            reference /= reference.sum()
            observed /= observed.sum()
            psi = float(np.sum((observed - reference) * np.log(observed / reference)))
        rows.append({
            "feature": name,
            "median_shift_in_training_iqr": float(
                (outer_q[1, index] - training_q[1, index]) / iqr
            ),
            "psi": psi,
        })
    rows.sort(key=lambda row: row["psi"], reverse=True)
    shifted = sum(row["psi"] >= 0.20 for row in rows)
    fraction = shifted / max(1, len(rows))
    return {
        "selected_feature_count": len(rows),
        "features_psi_ge_0_20": int(shifted),
        "fraction_psi_ge_0_20": float(fraction),
        "broad_shift_rule": "broad shift if >=20% of selected features have PSI >=0.20",
        "broad_feature_shift": bool(fraction >= 0.20),
        "top_features": rows[:10],
    }


def _family_predict_batched(
    bundle: dict[str, Any],
    values: np.ndarray,
    binary_scores: np.ndarray,
    thresholds: list[float],
) -> np.ndarray:
    predicted = np.full(len(values), "Benign", dtype=object)
    minimum_threshold = min(thresholds)
    for start in range(0, len(values), SCORE_BATCH_SIZE):
        stop = min(start + SCORE_BATCH_SIZE, len(values))
        local_scores = binary_scores[start:stop]
        flagged = np.flatnonzero(local_scores >= minimum_threshold)
        if not len(flagged):
            continue
        transformed = bundle["preprocessor"].transform(values[start:stop])
        selected = transformed[flagged]
        probabilities = bundle["family_model"].predict_proba(
            train._model_input(
                bundle["family_model"],
                selected,
                bundle["preprocessor"].feature_names_,
            )
        )
        best = probabilities.argmax(axis=1)
        confidence = probabilities[np.arange(len(best)), best]
        labels = np.asarray(bundle["family_labels"], dtype=object)[best]
        isolation = -bundle["isolation_model"].score_samples(np.asarray(selected))
        unknown = (
            (isolation >= bundle["isolation_threshold"])
            | (confidence < bundle["unknown_family_confidence"])
        )
        labels[unknown] = "UNKNOWN_ANOMALY"
        predicted[start + flagged] = labels
    return predicted


def _stratified_row_cap(
    indices: np.ndarray,
    families: np.ndarray,
    cap: int,
    seed: int,
) -> np.ndarray:
    """Seeded stratified subsample of `indices` preserving family shares."""
    if len(indices) <= cap:
        return indices
    rng = np.random.default_rng(seed)
    labels = families[indices]
    unique, counts = np.unique(labels, return_counts=True)
    exact = counts * (cap / len(indices))
    quotas = np.floor(exact).astype(np.int64)
    remainder = int(cap - quotas.sum())
    if remainder > 0:
        order = np.argsort(-(exact - quotas), kind="stable")
        quotas[order[:remainder]] += 1
    chosen: list[np.ndarray] = []
    for family, quota in zip(unique, quotas):
        family_idx = indices[labels == family]
        if int(quota) >= len(family_idx):
            chosen.append(family_idx)
        else:
            chosen.append(rng.choice(family_idx, int(quota), replace=False))
    return np.sort(np.concatenate(chosen))


def _lofo_model_cache_path(
    cache_dir: Path,
    training: dict[str, Any],
    config: dict[str, Any],
    heldout_family: str,
    fold: int,
    attack_families: list[str],
) -> Path:
    estimators = min(
        int(config["family_estimators"]),
        int(config.get("lofo_max_family_estimators", 40)),
    )
    payload = {
        "train_days": sorted(str(day) for day in training.get("train_days", [])),
        "heldout_family": heldout_family,
        "fold_seed": int(config["seed"]) + fold,
        "family_estimators": estimators,
        "family_train_row_cap": int(
            config.get("lofo_max_family_train_rows", 50_000)
        ),
        "preprocessor_fit_rows": int(
            config.get("lofo_preprocessor_fit_rows", 100_000)
        ),
        "window_feature_mode": str(config.get("window_feature_mode", "full")),
        "feature_names": list(training["feature_names"]),
        "attack_families": attack_families,
    }
    key = hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:24]
    return cache_dir / f"{key}.joblib"


def _calibrate_lofo_unknown_threshold(
    training: dict[str, Any],
    config: dict[str, Any],
    cache_dir: Path | None = None,
) -> dict[str, Any]:
    attack = np.asarray(training["y_binary"]) == "attack"
    families = np.asarray(training["y_family"], dtype=object)
    heldout_families = sorted(set(families[attack]))
    if len(heldout_families) < 2:
        raise ValueError(
            "LOFO open-set calibration requires at least two training attack families"
        )

    max_estimators = min(
        int(config["family_estimators"]),
        int(config.get("lofo_max_family_estimators", 40)),
    )
    max_train_rows = int(config.get("lofo_max_family_train_rows", 50_000))
    max_preprocessor_rows = int(
        config.get("lofo_preprocessor_fit_rows", 100_000)
    )
    confidence_by_family: dict[str, np.ndarray] = {}
    for fold, heldout_family in enumerate(heldout_families):
        fit_rows = (families != heldout_family) & (
            (np.asarray(training["y_binary"]) == "benign") | attack
        )
        fit_attack = fit_rows & attack
        heldout_rows = attack & (families == heldout_family)
        known_families = sorted(set(families[fit_attack]))
        if not known_families or not heldout_rows.any():
            continue
        attack_family_labels = sorted(set(families[fit_attack]))

        cached = None
        cache_path = None
        if cache_dir is not None:
            cache_dir.mkdir(parents=True, exist_ok=True)
            cache_path = _lofo_model_cache_path(
                cache_dir, training, config, str(heldout_family), fold,
                attack_family_labels,
            )
            if cache_path.is_file():
                cached = joblib.load(cache_path)

        if cached is not None:
            preprocessor = cached["preprocessor"]
            model = cached["model"]
        else:
            preprocessor = train._feature_preprocessor(
                config, int(config["seed"]) + fold
            )
            fit_indices = np.flatnonzero(fit_rows)
            preprocessor_rows = _stratified_row_cap(
                fit_indices,
                families,
                max_preprocessor_rows,
                int(config["seed"]) + fold,
            )
            preprocessor.fit_transform(
                training["x"][preprocessor_rows],
                training["y_binary"][preprocessor_rows],
                training["feature_names"],
            )
            transformed = preprocessor.transform(training["x"][fit_rows])
            attack_positions = np.flatnonzero(fit_attack[fit_rows])
            subset_rows = np.flatnonzero(fit_rows)
            attack_global = subset_rows[attack_positions]
            if len(attack_global) > max_train_rows:
                kept_global = set(
                    _stratified_row_cap(
                        attack_global,
                        families,
                        max_train_rows,
                        int(config["seed"]) + fold,
                    ).tolist()
                )
                keep = np.array(
                    [int(row) in kept_global for row in attack_global],
                    dtype=bool,
                )
            else:
                keep = np.ones(len(attack_global), dtype=bool)
            model = train._make_family_model(
                "extra_trees_balanced",
                int(config["seed"]) + fold,
                estimators=max_estimators,
                n_classes=len(known_families),
            )
            model.set_params(n_jobs=1)
            model.fit(
                np.asarray(transformed)[attack_positions[keep]],
                families[attack_global[keep]],
            )
            if cache_path is not None:
                temporary = cache_path.with_suffix(".tmp")
                joblib.dump(
                    {
                        "preprocessor": preprocessor,
                        "model": model,
                        "known_families": known_families,
                        "heldout_family": str(heldout_family),
                        "attack_train_rows": int(keep.sum()),
                    },
                    temporary,
                    compress=3,
                )
                temporary.replace(cache_path)
        heldout_values = preprocessor.transform(training["x"][heldout_rows])
        probabilities = model.predict_proba(np.asarray(heldout_values))
        confidence_by_family[str(heldout_family)] = probabilities.max(axis=1)
        del (
            preprocessor,
            model,
            heldout_values,
            probabilities,
        )

    if not confidence_by_family:
        raise ValueError("LOFO open-set calibration produced no held-out scores")
    family_p95 = {
        family: float(np.quantile(scores, 0.95))
        for family, scores in confidence_by_family.items()
    }
    confidence_threshold = float(
        np.nextafter(max(family_p95.values()), np.inf)
    )
    return {
        "policy": (
            "LOFO training-family confidence threshold; threshold is just above "
            "the maximum per-family 95th percentile of held-out-family maximum "
            "probabilities"
        ),
        "confidence_threshold": confidence_threshold,
        "target_heldout_family_routing_rate": 0.95,
        "family_model": "extra_trees_balanced",
        "family_estimators": max_estimators,
        "family_train_row_cap": max_train_rows,
        "preprocessor_fit_rows": max_preprocessor_rows,
        "model_cache_dir": str(cache_dir) if cache_dir is not None else None,
        "per_family": {
            family: {
                "support": int(len(confidence_by_family[family])),
                "maximum_confidence_p95": family_p95[family],
                "calibration_fraction_routed_unknown": float(np.mean(
                    confidence_by_family[family] < confidence_threshold
                )),
            }
            for family in sorted(confidence_by_family)
        },
        "training_families": sorted(confidence_by_family),
    }


def _family_scores_batched(
    bundle: dict[str, Any],
    values: np.ndarray,
    binary_scores: np.ndarray,
    binary_threshold: float,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    predicted = np.full(len(values), "Benign", dtype=object)
    confidence = np.zeros(len(values), dtype=float)
    isolation = np.zeros(len(values), dtype=float)
    for start in range(0, len(values), SCORE_BATCH_SIZE):
        stop = min(start + SCORE_BATCH_SIZE, len(values))
        local_flagged = np.flatnonzero(
            binary_scores[start:stop] >= binary_threshold
        )
        if not len(local_flagged):
            continue
        transformed = bundle["preprocessor"].transform(
            values[start + local_flagged]
        )
        probabilities = bundle["family_model"].predict_proba(
            train._model_input(
                bundle["family_model"],
                transformed,
                bundle["preprocessor"].feature_names_,
            )
        )
        best = probabilities.argmax(axis=1)
        indices = start + local_flagged
        predicted[indices] = np.asarray(
            bundle["family_labels"], dtype=object
        )[best]
        confidence[indices] = probabilities[
            np.arange(len(best)), best
        ]
        isolation[indices] = -bundle["isolation_model"].score_samples(
            np.asarray(transformed)
        )
    return predicted, confidence, isolation


def _family_metrics(
    truth: np.ndarray,
    predicted: np.ndarray,
    binary_scores: np.ndarray,
    binary_threshold: float,
    raw_scores: np.ndarray,
    training_family_scores: dict[str, dict[str, np.ndarray]],
    outer_quantile_indices: np.ndarray,
    training_family_labels: set[str],
    roc_thresholds: dict[str, float | None],
) -> list[dict[str, Any]]:
    rows = []
    families = sorted(set(np.asarray(truth).tolist()) - {"Benign"})
    stage1 = binary_scores >= binary_threshold
    for family in families:
        actual = np.asarray(truth) == family
        predicted_label = np.asarray(predicted) == family
        tp = int(np.sum(actual & predicted_label))
        fp = int(np.sum(~actual & predicted_label))
        fn = int(np.sum(actual & ~predicted_label))
        tn = int(np.sum(~actual & ~predicted_label))
        support = int(actual.sum())
        train_scores = training_family_scores.get(family)
        row = {
            "attack_family": family,
            "support": support,
            "recall": tp / support if support else None,
            "recall_ci95": _wilson(tp, support),
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
            "stage1_model_family_seen_in_training": family in training_family_labels,
            "stage1_binary_recall": (
                float(np.sum(actual & stage1) / support) if support else None
            ),
            "training_score_quantiles_calibrated_5_50_95": (
                train_scores["calibrated_quantiles"] if train_scores else None
            ),
            "training_score_quantiles_raw_5_50_95": (
                train_scores["raw_quantiles"] if train_scores else None
            ),
            "outer_score_quantiles_calibrated_5_50_95": _quantiles(
                binary_scores, actual, outer_quantile_indices
            ),
            "outer_score_quantiles_raw_5_50_95": _quantiles(
                raw_scores, actual, outer_quantile_indices
            ),
        }
        for name, threshold in roc_thresholds.items():
            row[name] = (
                None if threshold is None or not support
                else float(np.mean(raw_scores[actual] >= threshold))
            )
        rows.append(row)
    return rows


def _family_labels_at_threshold(
    stage2_predictions: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> np.ndarray:
    result = np.full(len(scores), "Benign", dtype=object)
    flagged = scores >= threshold
    result[flagged] = stage2_predictions[flagged]
    return result


def _weighted_rule_threshold(
    training: dict[str, Any],
    candidate: dict[str, Any],
    detector: FlowFeatureRuleDetector,
    max_fpr: float,
) -> float:
    training_features = pd.DataFrame(
        training["x"], columns=training["feature_names"]
    )
    detector.fit(training_features, training["y_binary"], max_fpr)
    rule_scores = detector.predict(training_features).scores
    oof_scores = np.asarray(candidate["oof_calibrated_scores"])
    if len(oof_scores) != len(rule_scores):
        raise ValueError(
            "Rule calibration rows must align with the stage-1 OOF scores"
        )
    weighted_scores = (
        0.7 * oof_scores
        + 0.3 * rule_scores
    )
    return train._threshold_at_fpr(
        weighted_scores,
        training["y_binary"],
        max_fpr,
    )


def _flow_method_labels(
    ml_labels: np.ndarray,
    weighted_ml_labels: np.ndarray,
    rule_labels: np.ndarray,
    rule_scores: np.ndarray,
    ml_scores: np.ndarray,
    weighted_threshold: float,
) -> dict[str, np.ndarray]:
    rule_active = rule_scores > 0
    hybrid_or = ml_labels.copy()
    hybrid_or[rule_active] = rule_labels[rule_active]

    weighted_scores = 0.7 * ml_scores + 0.3 * rule_scores
    weighted = np.full(len(ml_labels), "Benign", dtype=object)
    weighted_flagged = weighted_scores >= weighted_threshold
    weighted[weighted_flagged] = weighted_ml_labels[weighted_flagged]
    weighted_rule = weighted_flagged & rule_active
    weighted[weighted_rule] = rule_labels[weighted_rule]
    return {
        "ml_only": ml_labels,
        "rules_only": rule_labels,
        "hybrid_or": hybrid_or,
        "hybrid_score_weighted": weighted,
    }


def _flow_prediction_metrics(
    truth: np.ndarray,
    predicted: np.ndarray,
) -> dict[str, Any]:
    truth = np.asarray(truth, dtype=object)
    predicted = np.asarray(predicted, dtype=object)
    actual_attack = truth != "Benign"
    predicted_attack = predicted != "Benign"
    tp = int(np.sum(actual_attack & predicted_attack))
    fp = int(np.sum(~actual_attack & predicted_attack))
    fn = int(np.sum(actual_attack & ~predicted_attack))
    tn = int(np.sum(~actual_attack & ~predicted_attack))
    binary = {
        "attack_support": int(actual_attack.sum()),
        "benign_support": int((~actual_attack).sum()),
        "flagged_fraction": float(predicted_attack.mean()) if len(predicted) else 0.0,
        "recall": tp / (tp + fn) if tp + fn else None,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "recall_ci95": _wilson(tp, tp + fn),
        "true_positive": tp,
        "false_positive": fp,
    }
    per_family = []
    for family in sorted(set(truth) - {"Benign"}):
        actual = truth == family
        predicted_family = predicted == family
        family_tp = int(np.sum(actual & predicted_family))
        family_fp = int(np.sum(~actual & predicted_family))
        family_fn = int(np.sum(actual & ~predicted_family))
        family_tn = int(np.sum(~actual & ~predicted_family))
        per_family.append({
            "attack_family": str(family),
            "support": int(actual.sum()),
            "recall": family_tp / (family_tp + family_fn)
            if family_tp + family_fn else None,
            "precision": family_tp / (family_tp + family_fp)
            if family_tp + family_fp else 0.0,
            "false_positive_rate": family_fp / (family_fp + family_tn)
            if family_fp + family_tn else 0.0,
            "recall_ci95": _wilson(family_tp, family_tp + family_fn),
            "predicted_count": int(predicted_family.sum()),
        })
    return {"binary": binary, "per_family": per_family}


def _unseen_family_routing(
    truth: np.ndarray,
    predicted_by_method: dict[str, np.ndarray],
    binary_flags: np.ndarray,
    known_families: set[str],
) -> dict[str, Any]:
    truth = np.asarray(truth, dtype=object)
    unseen = (truth != "Benign") & ~np.isin(truth, list(known_families))
    rows = []
    for family in sorted(set(truth[unseen])):
        actual = unseen & (truth == family)
        support = int(actual.sum())
        rows.append({
            "attack_family": str(family),
            "support": support,
            "fraction_flagged_stage1": float(np.mean(binary_flags[actual])),
            "methods": {
                name: {
                    "fraction_routed_unknown": float(np.mean(
                        predictions[actual] == "UNKNOWN_ANOMALY"
                    )),
                    "fraction_misclassified_known_family": float(np.mean(
                        np.isin(predictions[actual], list(known_families))
                    )),
                }
                for name, predictions in predicted_by_method.items()
            },
        })
    total = int(unseen.sum())
    return {
        "support": total,
        "fraction_flagged_stage1": float(np.mean(binary_flags[unseen]))
        if total else None,
        "methods": {
            name: {
                "fraction_routed_unknown": float(np.mean(
                    predictions[unseen] == "UNKNOWN_ANOMALY"
                )) if total else None,
                "fraction_misclassified_known_family": float(np.mean(
                    np.isin(predictions[unseen], list(known_families))
                )) if total else None,
            }
            for name, predictions in predicted_by_method.items()
        },
        "per_family": rows,
    }


def _monday_reference_threshold(
    day: str,
    inner: dict[str, Any],
    test: dict[str, Any],
    candidate: dict[str, Any],
    calibrated_outer_scores: np.ndarray,
) -> dict[str, Any]:
    training_reference = (
        (np.asarray(inner["day_ids"]) == "Monday")
        & (np.asarray(inner["y_binary"]) == "benign")
    )
    if training_reference.any():
        oof_scores = np.asarray(candidate["oof_calibrated_scores"])
        reference_scores = oof_scores[training_reference]
        source = "Monday benign out-of-fold training scores"
        used_outer_reference = False
    else:
        outer_reference = np.asarray(test["y_binary"]) == "benign"
        reference_scores = calibrated_outer_scores[outer_reference]
        source = "Monday benign reference capture (calibration-only)"
        used_outer_reference = day == "Monday"
    if not len(reference_scores):
        raise ValueError("Monday benign reference scores are unavailable")
    threshold = float(np.quantile(reference_scores, 0.99))
    return {
        "policy": "deployment-baseline policy: p99 of Monday benign scores",
        "threshold": threshold,
        "reference_source": source,
        "reference_rows": int(len(reference_scores)),
        "uses_scored_outer_day_as_reference": used_outer_reference,
    }


def _score_cache_path(
    results_dir: Path,
    run_key: str,
    day: str,
    model: str,
    selected_features: list[str],
) -> Path:
    feature_key = hashlib.sha256(
        json.dumps(selected_features, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:12]
    name = f"{day}_{model}_{feature_key}.npz"
    return results_dir / "arrays" / run_key[:16] / name


def _array_cache_metadata(path: Path) -> dict[str, Any]:
    with np.load(path, allow_pickle=False) as cached:
        shapes = {
            name: list(cached[name].shape)
            for name in cached.files
            if name != "run_key"
        }
    return {
        "path": str(path.relative_to(train.ROOT)),
        "array_shapes": shapes,
        "size_bytes": path.stat().st_size,
    }


def _migrate_legacy_score_caches(results_dir: Path, run_key: str) -> None:
    legacy_dir = results_dir / "diagnose_scores" / run_key[:16]
    if not legacy_dir.is_dir():
        return
    array_dir = results_dir / "arrays" / run_key[:16]
    array_dir.mkdir(parents=True, exist_ok=True)
    for source in legacy_dir.glob("*.npz"):
        target = array_dir / source.name
        if not target.exists():
            source.replace(target)


def _upgrade_checkpoint_cache_paths(
    saved: dict[str, Any],
    results_dir: Path,
    run_key: str,
    day: str,
) -> bool:
    array_dir = results_dir / "arrays" / run_key[:16]
    changed = False
    score_cache = saved.get("score_cache")
    if isinstance(score_cache, str):
        target = array_dir / Path(score_cache).name
        if target.is_file():
            saved["score_cache"] = _array_cache_metadata(target)
            changed = True
    rank_cache = saved.get("rank_score_cache")
    if isinstance(rank_cache, str):
        target = array_dir / Path(rank_cache).name
        if target.is_file():
            saved["rank_score_cache"] = _array_cache_metadata(target)
            changed = True
    if "rank_score_cache" not in saved and array_dir.is_dir():
        main_path = saved.get("score_cache", {}).get("path")
        main_name = Path(main_path).name if main_path else None
        rank_model = (
            saved.get("after_per_day_rank_normalization", {})
            .get("stage1_model")
        )
        candidates = [
            path for path in array_dir.glob(f"{day}_{rank_model}_*.npz")
            if path.name != main_name
        ] if rank_model else []
        if candidates:
            saved["rank_score_cache"] = _array_cache_metadata(candidates[0])
            changed = True
    return changed


def _score_bundle(
    bundle: dict[str, Any],
    values: np.ndarray,
    cache_path: Path,
    run_key: str,
) -> tuple[np.ndarray, np.ndarray, np.ndarray | None, bool, float, int]:
    if cache_path.is_file():
        with np.load(cache_path, allow_pickle=False) as cached:
            if str(cached["run_key"].item()) == run_key:
                return (
                    cached["raw_scores"],
                    cached["calibrated_scores"],
                    (
                        cached["family_predictions"].astype(str)
                        if "family_predictions" in cached.files else None
                    ),
                    True,
                    0.0,
                    int(len(cached["raw_scores"])),
                )
    raw_parts = []
    calibrated_parts = []
    start_time = time.perf_counter()
    for start in range(0, len(values), SCORE_BATCH_SIZE):
        stop = min(start + SCORE_BATCH_SIZE, len(values))
        transformed = bundle["preprocessor"].transform(values[start:stop])
        raw = train._raw_score(
            bundle["binary_model"],
            np.asarray(transformed),
            bundle["binary_model_kind"],
        )
        calibrated = bundle["binary_calibrator"].predict_proba(
            np.asarray(raw).reshape(-1, 1)
        )[:, 1]
        raw_parts.append(raw)
        calibrated_parts.append(calibrated)
    raw_scores = np.concatenate(raw_parts)
    calibrated_scores = np.concatenate(calibrated_parts)
    _write_score_cache(cache_path, run_key, raw_scores, calibrated_scores)
    return (
        raw_scores,
        calibrated_scores,
        None,
        False,
        time.perf_counter() - start_time,
        len(values),
    )


def _write_score_cache(
    cache_path: Path,
    run_key: str,
    raw_scores: np.ndarray,
    calibrated_scores: np.ndarray,
    family_predictions: np.ndarray | None = None,
) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = cache_path.with_suffix(".npz.tmp")
    values = {
        "run_key": np.asarray(run_key),
        "raw_scores": raw_scores,
        "calibrated_scores": calibrated_scores,
    }
    if family_predictions is not None:
        values["family_predictions"] = family_predictions.astype(str)
    with temporary.open("wb") as stream:
        np.savez_compressed(stream, **values)
    temporary.replace(cache_path)


def _training_score_quantiles(
    dataset: dict[str, Any],
    candidate: dict[str, Any],
    limit: int,
    seed: int,
) -> tuple[dict[str, dict[str, Any]], np.ndarray]:
    raw = np.asarray(candidate["oof_raw_scores"])
    calibrated = np.asarray(candidate["oof_calibrated_scores"])
    indices = _sample_indices(len(raw), seed)[:limit]
    families = np.asarray(dataset["y_family"])
    results: dict[str, dict[str, Any]] = {}
    for family in sorted(set(families) - {"Benign"}):
        mask = families == family
        results[family] = {
            "raw_quantiles": _quantiles(raw, mask, indices),
            "calibrated_quantiles": _quantiles(calibrated, mask, indices),
        }
    return results, indices


def _make_dataset(
    holdout_rows: list[tuple],
    day: str,
    training: dict[str, Any],
) -> dict[str, Any]:
    families = np.concatenate([row[1] for row in holdout_rows])
    return {
        "x": np.concatenate([row[0] for row in holdout_rows]).astype(
            np.float32, copy=False
        ),
        "y_family": families,
        "y_binary": np.where(families == "Benign", "benign", "attack"),
        "raw_labels": np.concatenate([row[2] for row in holdout_rows]),
        "group_ids": np.concatenate([row[3] for row in holdout_rows]),
        "day_ids": np.full(len(families), day, dtype=object),
        "timestamps": np.concatenate([row[4] for row in holdout_rows]),
        "feature_names": training["feature_names"],
    }


def _fit_diagnostic_bundle(
    training: dict[str, Any],
    cv: dict[str, Any],
    config: dict[str, Any],
    version: str,
) -> dict[str, Any]:
    seed = int(config["seed"])
    preprocessor = train._feature_preprocessor(config, seed)
    transformed = preprocessor.fit_transform(
        training["x"], training["y_binary"], training["feature_names"]
    )
    selected = cv["selected_binary_model"]
    selected_result = cv["binary_candidates"][selected]
    model_kind = selected_result["algorithm"]
    binary_model = train._make_binary_model(
        model_kind,
        seed,
        estimators=int(config["outer_fit_estimators"]),
        parameters=selected_result["parameters"],
        n_jobs=1,
    )
    binary_model.fit(
        train._model_input(binary_model, transformed, preprocessor.feature_names_),
        training["y_binary"],
    )

    benign = training["y_binary"] == "benign"
    isolation_model = IsolationForest(
        n_estimators=180,
        max_samples="auto",
        contamination="auto",
        max_features=0.9,
        n_jobs=1,
        random_state=seed,
    )
    isolation_model.fit(np.asarray(transformed[benign]))
    isolation_threshold = float(np.quantile(
        -isolation_model.score_samples(np.asarray(transformed[benign])),
        0.99,
    ))

    attack = training["y_binary"] == "attack"
    family_model = train._make_family_model(
        "extra_trees_balanced",
        seed,
        estimators=int(config["family_estimators"]),
        n_classes=len(np.unique(training["y_family"][attack])),
    )
    family_model.set_params(n_jobs=1)
    family_model.fit(
        np.asarray(transformed[attack]),
        training["y_family"][attack],
    )
    return {
        "model_version": version,
        "feature_names": training["feature_names"],
        "preprocessor": preprocessor,
        "binary_model": binary_model,
        "binary_model_kind": model_kind,
        "binary_model_candidate": selected,
        "binary_calibrator": selected_result["calibrator"],
        "binary_threshold": float(selected_result["threshold"]),
        "family_model": family_model,
        "family_labels": list(family_model.classes_),
        "isolation_model": isolation_model,
        "isolation_threshold": isolation_threshold,
        "unknown_family_confidence": float(config["unknown_family_confidence"]),
    }


def _plot_day(
    path: Path,
    day: str,
    training_scores: np.ndarray,
    training_truth: np.ndarray,
    outer_scores: np.ndarray,
    outer_truth: np.ndarray,
    threshold: float,
    quantile_threshold: float,
    rank_scores: np.ndarray,
) -> None:
    figure, axis = plt.subplots(figsize=(10, 5))
    axis.hist(
        training_scores[training_truth == "benign"],
        bins=60,
        range=(0, 1),
        density=True,
        histtype="step",
        label="Training-day OOF benign",
    )
    axis.hist(
        outer_scores[outer_truth == "benign"],
        bins=60,
        range=(0, 1),
        density=True,
        histtype="step",
        label=f"{day} benign",
    )
    axis.hist(
        rank_scores[outer_truth == "benign"],
        bins=60,
        range=(0, 1),
        density=True,
        histtype="step",
        label=f"{day} benign, rank-normalized",
    )
    axis.axvline(threshold, linestyle="--", label="Training-selected threshold")
    axis.axvline(
        quantile_threshold,
        linestyle=":",
        label="Label-free per-day 99th percentile",
    )
    axis.set(
        xlabel="Calibrated attack score",
        ylabel="Density",
        title=f"{day} benign score distributions",
    )
    axis.grid(alpha=0.2)
    axis.legend(fontsize=8)
    figure.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path, dpi=150)
    plt.close(figure)


def _diagnose_day(
    day: str,
    config: dict[str, Any],
    dataset_dir: Path,
    cache_dir: Path,
    results_dir: Path,
    run_key: str,
) -> dict[str, Any]:
    timers: dict[str, float] = {}
    threshold_elapsed = [0.0]
    original_threshold = train._threshold_at_fpr

    def timed_threshold(*args: Any, **kwargs: Any) -> float:
        start = time.perf_counter()
        try:
            return original_threshold(*args, **kwargs)
        finally:
            threshold_elapsed[0] += time.perf_counter() - start

    train._threshold_at_fpr = timed_threshold
    day_started = time.perf_counter()

    def begin(stage: str) -> float:
        _progress(day, stage, "start", time.perf_counter() - day_started)
        return time.perf_counter()

    def finish(stage: str, started: float, rows: int = 0) -> float:
        elapsed = time.perf_counter() - started
        timers[stage] = timers.get(stage, 0.0) + elapsed
        _progress(day, stage, "done", elapsed, rows)
        return elapsed

    try:
        started = begin("load_training")
        inner = train._load_training_sample(
            dataset_dir, day, config, cache_dir,
            sample_cap=int(config["max_samples_per_day_family"]),
        )
        inner["x"] = inner["x"].astype(np.float32, copy=False)
        finish("load_training", started, len(inner["x"]))

        threshold_elapsed[0] = 0.0
        started = begin("feature_selection_and_grouped_validation")
        cv = train._binary_cv(
            inner, config, inner["day_ids"], LeaveOneGroupOut()
        )
        cv_elapsed = time.perf_counter() - started
        threshold_seconds = threshold_elapsed[0]
        timers["feature_selection_and_grouped_validation"] = max(
            0.0, cv_elapsed - threshold_seconds
        )
        _progress(
            day,
            "feature_selection_and_grouped_validation",
            "done",
            timers["feature_selection_and_grouped_validation"],
            len(inner["x"]),
        )
        timers["threshold_tuning"] = threshold_seconds
        _progress(day, "threshold_tuning", "done", threshold_seconds, len(inner["x"]))
        selected = cv["selected_binary_model"]
        candidate = cv["binary_candidates"][selected]
        if set(inner["feature_names"]) & {
            "source_ip", "destination_ip", "source_port", "destination_port",
            "timestamp", "flow_id",
        }:
            raise ValueError("Raw IP, port, timestamp, or flow ID reached model features")
        flow_rule_detector = FlowFeatureRuleDetector()
        weighted_rule_threshold = _weighted_rule_threshold(
            inner,
            candidate,
            flow_rule_detector,
            float(config["max_false_positive_rate"]),
        )

        started = begin("load_outer_training")
        training = train._load_training_sample(
            dataset_dir, day, config, cache_dir,
            sample_cap=int(config["max_outer_train_samples_per_day_family"]),
        )
        training["x"] = training["x"].astype(np.float32, copy=False)
        finish("load_outer_training", started, len(training["x"]))

        started = begin("fit_outer_model")
        bundle = train._fit_selected_pipeline(
            training, cv, config, f"diagnostic-{day}-{run_key[:8]}"
        )
        finish("fit_outer_model", started, len(training["x"]))

        started = begin("lofo_unknown_routing_calibration")
        lofo_calibration = _calibrate_lofo_unknown_threshold(
            training, config, results_dir / "lofo_models"
        )
        finish(
            "lofo_unknown_routing_calibration",
            started,
            int(np.sum(training["y_binary"] == "attack")),
        )

        started = begin("load_outer_day")
        holdout = list(train._load_holdout(
            dataset_dir,
            day,
            config,
            bundle["feature_names"],
            training["seen_row_hashes"],
            training["duplicate_counts"],
            set(training["rare_raw_labels"]),
            cache_dir,
        ))
        if not holdout:
            raise RuntimeError(f"No outer rows found for {day}")
        test = _make_dataset(holdout, day, training)
        if set(test["feature_names"]) & {
            "source_ip", "destination_ip", "source_port", "destination_port",
            "timestamp", "flow_id",
        }:
            raise ValueError("Raw identifiers reached the outer model feature matrix")
        train.assert_no_group_overlap(training["group_ids"], test["group_ids"])
        finish("load_outer_day", started, len(test["x"]))

        selected_features = list(bundle["preprocessor"].feature_names_)
        score_path = _score_cache_path(
            results_dir, run_key, day, selected, selected_features
        )
        threshold = float(bundle["binary_threshold"])
        started = begin("score_outer_day")
        raw_scores, scores, stage2_predictions, cache_hit, elapsed, rows = _score_bundle(
            bundle,
            test["x"],
            score_path,
            run_key,
        )
        timers["score_outer_day"] = elapsed
        _progress(
            day,
            "score_outer_day_cache_hit" if cache_hit else "score_outer_day",
            "done",
            elapsed,
            rows,
        )
        del started
        quantile_threshold = float(np.quantile(scores, 0.99))
        monday_reference = _monday_reference_threshold(
            day, inner, test, candidate, scores
        )
        if not cache_hit:
            family_started = time.perf_counter()
            stage2_predictions = _family_predict_batched(
                bundle,
                test["x"],
                scores,
                [threshold, quantile_threshold, weighted_rule_threshold],
            )
            _write_score_cache(
                score_path, run_key, raw_scores, scores, stage2_predictions
            )
            timers["family_inference"] = time.perf_counter() - family_started
            _progress(
                day, "family_inference", "done",
                timers["family_inference"], len(test["x"])
            )
        elif stage2_predictions is None:
            family_started = time.perf_counter()
            stage2_predictions = _family_predict_batched(
                bundle,
                test["x"],
                scores,
                [threshold, quantile_threshold, weighted_rule_threshold],
            )
            _write_score_cache(
                score_path, run_key, raw_scores, scores, stage2_predictions
            )
            timers["family_inference"] = time.perf_counter() - family_started
            _progress(
                day, "family_inference", "done",
                timers["family_inference"], len(test["x"])
            )

        started = begin("label_free_threshold_calibration")
        baseline = _binary_metrics(test["y_binary"], scores, threshold)
        label_free = _binary_metrics(test["y_binary"], scores, quantile_threshold)
        finish("label_free_threshold_calibration", started, len(test["x"]))

        started = begin("rank_normalization")
        rank_inner = _rank_normalize_by_day(inner)
        rank_training = _rank_normalize_by_day(training)
        rank_test = _rank_normalize_by_day(test)
        timers["rank_normalization"] = finish(
            "rank_normalization", started, len(inner["x"]) + len(training["x"]) + len(test["x"])
        )

        threshold_elapsed[0] = 0.0
        started = begin("rank_feature_selection_and_grouped_validation")
        rank_cv = train._binary_cv(
            rank_inner, config, rank_inner["day_ids"], LeaveOneGroupOut()
        )
        rank_cv_elapsed = time.perf_counter() - started
        rank_threshold_seconds = threshold_elapsed[0]
        timers["rank_feature_selection_and_grouped_validation"] = max(
            0.0, rank_cv_elapsed - rank_threshold_seconds
        )
        _progress(
            day,
            "rank_feature_selection_and_grouped_validation",
            "done",
            timers["rank_feature_selection_and_grouped_validation"],
            len(rank_inner["x"]),
        )
        timers["rank_threshold_tuning"] = rank_threshold_seconds
        _progress(
            day, "rank_threshold_tuning", "done",
            rank_threshold_seconds, len(rank_inner["x"])
        )
        rank_selected = rank_cv["selected_binary_model"]
        rank_candidate = rank_cv["binary_candidates"][rank_selected]

        started = begin("fit_rank_normalized_outer_model")
        rank_bundle = train._fit_selected_pipeline(
            rank_training, rank_cv, config,
            f"rank-diagnostic-{day}-{run_key[:8]}",
        )
        finish("fit_rank_normalized_outer_model", started, len(rank_training["x"]))

        rank_threshold = float(rank_bundle["binary_threshold"])
        rank_features = list(rank_bundle["preprocessor"].feature_names_)
        rank_score_path = _score_cache_path(
            results_dir, run_key + "-rank", day, rank_selected, rank_features
        )
        started = begin("score_rank_normalized_outer_day")
        rank_raw, rank_scores, rank_stage2, rank_cache_hit, elapsed, rank_rows = (
            _score_bundle(
                rank_bundle,
                rank_test["x"],
                rank_score_path,
                run_key + "-rank",
            )
        )
        rank_quantile_threshold = float(np.quantile(rank_scores, 0.99))
        if rank_stage2 is None:
            family_started = time.perf_counter()
            rank_stage2 = _family_predict_batched(
                rank_bundle, rank_test["x"], rank_scores,
                [rank_threshold, rank_quantile_threshold],
            )
            _write_score_cache(
                rank_score_path, run_key + "-rank",
                rank_raw, rank_scores, rank_stage2,
            )
            timers["rank_family_inference"] = time.perf_counter() - family_started
            _progress(
                day, "rank_family_inference", "done",
                timers["rank_family_inference"], len(rank_test["x"])
            )
        timers["score_rank_normalized_outer_day"] = elapsed
        _progress(
            day,
            "score_rank_normalized_cache_hit" if rank_cache_hit
            else "score_rank_normalized_outer_day",
            "done",
            elapsed,
            rank_rows,
        )

        started = begin("roc_analysis")
        roc_1 = _best_recall_at_fpr(test["y_binary"], raw_scores, 0.01)
        roc_5 = _best_recall_at_fpr(test["y_binary"], raw_scores, 0.05)
        rank_roc_1 = _best_recall_at_fpr(test["y_binary"], rank_raw, 0.01)
        rank_roc_5 = _best_recall_at_fpr(test["y_binary"], rank_raw, 0.05)
        roc_thresholds = {
            "recall_at_1pct_fpr_threshold": (
                None if roc_1 is None else roc_1["threshold"]
            ),
            "recall_at_5pct_fpr_threshold": (
                None if roc_5 is None else roc_5["threshold"]
            ),
        }
        rank_roc_thresholds = {
            "recall_at_1pct_fpr_threshold": (
                None if rank_roc_1 is None else rank_roc_1["threshold"]
            ),
            "recall_at_5pct_fpr_threshold": (
                None if rank_roc_5 is None else rank_roc_5["threshold"]
            ),
        }
        finish("roc_analysis", started, len(test["x"]))

        started = begin("family_metrics_and_quantiles")
        training_family_scores, training_quantile_indices = _training_score_quantiles(
            inner, candidate, QUANTILE_SAMPLE_LIMIT, int(config["seed"])
        )
        rank_training_family_scores, _ = _training_score_quantiles(
            rank_inner, rank_candidate, QUANTILE_SAMPLE_LIMIT,
            int(config["seed"]) + 1,
        )
        outer_quantile_indices = _sample_indices(
            len(test["x"]), int(config["seed"]) + 2
        )
        family_labels = set(bundle["family_labels"])
        baseline_family_predictions = _family_labels_at_threshold(
            stage2_predictions, scores, threshold
        )
        label_free_family_predictions = _family_labels_at_threshold(
            stage2_predictions, scores, quantile_threshold
        )
        rank_family_predictions = _family_labels_at_threshold(
            rank_stage2, rank_scores, rank_threshold
        )
        rank_label_free_family_predictions = _family_labels_at_threshold(
            rank_stage2, rank_scores, rank_quantile_threshold
        )
        family_before = _family_metrics(
            test["y_family"], baseline_family_predictions,
            scores, threshold, raw_scores,
            training_family_scores, outer_quantile_indices,
            family_labels, roc_thresholds,
        )
        family_calibrated = _family_metrics(
            test["y_family"], label_free_family_predictions,
            scores, quantile_threshold, raw_scores,
            training_family_scores, outer_quantile_indices,
            family_labels, roc_thresholds,
        )
        family_rank = _family_metrics(
            test["y_family"], rank_family_predictions,
            rank_scores, rank_threshold, rank_raw,
            rank_training_family_scores, outer_quantile_indices,
            set(rank_bundle["family_labels"]), rank_roc_thresholds,
        )
        family_rank_calibrated = _family_metrics(
            test["y_family"], rank_label_free_family_predictions,
            rank_scores, rank_quantile_threshold, rank_raw,
            rank_training_family_scores, outer_quantile_indices,
            set(rank_bundle["family_labels"]), rank_roc_thresholds,
        )
        benign_outer = test["y_binary"] == "benign"
        attack_outer = test["y_binary"] == "attack"
        benign_train = np.asarray(candidate["oof_truth"]) == "benign"
        attack_train = np.asarray(candidate["oof_truth"]) == "attack"
        benign_rank_train = np.asarray(rank_candidate["oof_truth"]) == "benign"
        attack_rank_train = np.asarray(rank_candidate["oof_truth"]) == "attack"
        score_quantiles = {
            "quantile_sample_limit_per_day": QUANTILE_SAMPLE_LIMIT,
            "training_oof": {
                "raw_benign": _quantiles(
                    candidate["oof_raw_scores"], benign_train,
                    training_quantile_indices,
                ),
                "raw_attack": _quantiles(
                    candidate["oof_raw_scores"], attack_train,
                    training_quantile_indices,
                ),
                "calibrated_benign": _quantiles(
                    candidate["oof_calibrated_scores"], benign_train,
                    training_quantile_indices,
                ),
                "calibrated_attack": _quantiles(
                    candidate["oof_calibrated_scores"], attack_train,
                    training_quantile_indices,
                ),
            },
            "outer_day": {
                "raw_benign": _quantiles(
                    raw_scores, benign_outer, outer_quantile_indices
                ),
                "raw_attack": _quantiles(
                    raw_scores, attack_outer, outer_quantile_indices
                ),
                "calibrated_benign": _quantiles(
                    scores, benign_outer, outer_quantile_indices
                ),
                "calibrated_attack": _quantiles(
                    scores, attack_outer, outer_quantile_indices
                ),
            },
            "rank_normalized_training_oof": {
                "raw_benign": _quantiles(
                    rank_candidate["oof_raw_scores"], benign_rank_train,
                    training_quantile_indices,
                ),
                "raw_attack": _quantiles(
                    rank_candidate["oof_raw_scores"], attack_rank_train,
                    training_quantile_indices,
                ),
                "calibrated_benign": _quantiles(
                    rank_candidate["oof_calibrated_scores"], benign_rank_train,
                    training_quantile_indices,
                ),
                "calibrated_attack": _quantiles(
                    rank_candidate["oof_calibrated_scores"], attack_rank_train,
                    training_quantile_indices,
                ),
            },
            "rank_normalized_outer_day": {
                "raw_benign": _quantiles(
                    rank_raw, benign_outer, outer_quantile_indices
                ),
                "raw_attack": _quantiles(
                    rank_raw, attack_outer, outer_quantile_indices
                ),
                "calibrated_benign": _quantiles(
                    rank_scores, benign_outer, outer_quantile_indices
                ),
                "calibrated_attack": _quantiles(
                    rank_scores, attack_outer, outer_quantile_indices
                ),
            },
        }

        train_indices = _sample_indices(len(training["x"]), int(config["seed"]) + 3)
        outer_indices = _sample_indices(len(test["x"]), int(config["seed"]) + 4)
        transformed_training_sample = bundle["preprocessor"].transform(
            training["x"][train_indices]
        )
        transformed_outer_sample = bundle["preprocessor"].transform(
            test["x"][outer_indices]
        )
        feature_shift = _feature_shift(
            transformed_training_sample,
            transformed_outer_sample,
            selected_features,
        )
        rank_baseline = _binary_metrics(
            test["y_binary"], rank_scores, rank_threshold
        )
        rank_label_free = _binary_metrics(
            test["y_binary"], rank_scores, rank_quantile_threshold
        )
        finish("family_metrics_and_quantiles", started, len(test["x"]))

        flow_rule_predictions = flow_rule_detector.predict(
            pd.DataFrame(test["x"], columns=test["feature_names"])
        )
        ml_family_predictions = _family_labels_at_threshold(
            stage2_predictions, scores, threshold
        )
        weighted_ml_family_predictions = _family_labels_at_threshold(
            stage2_predictions, scores, weighted_rule_threshold
        )
        method_predictions = _flow_method_labels(
            ml_family_predictions,
            weighted_ml_family_predictions,
            flow_rule_predictions.labels,
            flow_rule_predictions.scores,
            scores,
            weighted_rule_threshold,
        )
        method_metrics = {
            name: _flow_prediction_metrics(test["y_family"], prediction)
            for name, prediction in method_predictions.items()
        }
        unseen_routing = _unseen_family_routing(
            test["y_family"],
            method_predictions,
            scores >= threshold,
            set(bundle["family_labels"]),
        )
        lofo_family_labels, lofo_confidence, lofo_isolation = (
            _family_scores_batched(bundle, test["x"], scores, threshold)
        )
        lofo_confidence_labels = lofo_family_labels.copy()
        lofo_confidence_labels[
            (scores >= threshold)
            & (lofo_confidence < lofo_calibration["confidence_threshold"])
        ] = "UNKNOWN_ANOMALY"
        lofo_confidence_isolation_labels = lofo_family_labels.copy()
        lofo_confidence_isolation_labels[
            (scores >= threshold)
            & (
                (lofo_confidence < lofo_calibration["confidence_threshold"])
                | (lofo_isolation >= bundle["isolation_threshold"])
            )
        ] = "UNKNOWN_ANOMALY"
        lofo_routing = _unseen_family_routing(
            test["y_family"],
            {
                "lofo_confidence_only": lofo_confidence_labels,
                "lofo_confidence_plus_isolation_forest": (
                    lofo_confidence_isolation_labels
                ),
            },
            scores >= threshold,
            set(bundle["family_labels"]),
        )
        seen_outer = (
            (test["y_family"] != "Benign")
            & np.isin(test["y_family"], list(bundle["family_labels"]))
        )
        lofo_routing["seen_family_diagnostic"] = {
            "support": int(seen_outer.sum()),
            "methods": {
                name: {
                    "fraction_routed_unknown": float(np.mean(
                        predictions[seen_outer] == "UNKNOWN_ANOMALY"
                    )) if seen_outer.any() else None,
                    "family_recall": float(np.mean(
                        predictions[seen_outer] == test["y_family"][seen_outer]
                    )) if seen_outer.any() else None,
                }
                for name, predictions in {
                    "lofo_confidence_only": lofo_confidence_labels,
                    "lofo_confidence_plus_isolation_forest": (
                        lofo_confidence_isolation_labels
                    ),
                }.items()
            },
        }
        monday_metrics = _binary_metrics(
            test["y_binary"], scores, monday_reference["threshold"]
        )
        seen_dos_metrics = {
            name: next(
                (family for family in metrics["per_family"]
                 if family["attack_family"] == "DoS/DDoS"),
                None,
            )
            for name, metrics in method_metrics.items()
        }

        attack_support = int(np.sum(attack_outer))
        benign_support = int(np.sum(benign_outer))
        unseen = sorted(
            family["attack_family"] for family in family_before
            if not family["stage1_model_family_seen_in_training"]
        )
        rank_unseen = sorted(
            family["attack_family"] for family in family_rank
            if not family["stage1_model_family_seen_in_training"]
        )
        baseline_gap = (
            None if roc_1 is None or baseline["recall"] is None
            else float(roc_1["recall"] - baseline["recall"])
        )
        score_shift = bool(
            abs(baseline["false_positive_rate"] - 0.01) >= 0.01
            or (baseline_gap is not None and abs(baseline_gap) >= 0.10)
        )
        result = {
            "diagnostic_version": DIAGNOSTIC_VERSION,
            "status": "complete",
            "run_key": run_key,
            "outer_day": day,
            "config": {
                "inner_cap_per_day_family": int(
                    config["max_samples_per_day_family"]
                ),
                "outer_training_cap_per_day_family": int(
                    config["max_outer_train_samples_per_day_family"]
                ),
                "target_false_positive_rate": float(
                    config["max_false_positive_rate"]
                ),
                "seed": int(config["seed"]),
                "window_seconds": 60,
                "burst_group_seconds": 300,
            },
            "training_days": training["train_days"],
            "stage1_model": selected,
            "threshold": threshold,
            "support": {
                "attack": attack_support,
                "benign": benign_support,
                "eligible_for_mean": attack_support >= 500,
                "quantile_rows_sampled": int(len(outer_quantile_indices)),
                "total_outer_rows": int(len(test["x"])),
            },
            "score_quantiles_5_50_95": score_quantiles,
            "before": {
                "binary": baseline,
                "recall_at_1pct_fpr": roc_1,
                "recall_at_5pct_fpr": roc_5,
                "roc_analysis": {
                    "recall_at_1pct_fpr": (
                        None if roc_1 is None else roc_1["recall"]
                    ),
                    "recall_at_5pct_fpr": (
                        None if roc_5 is None else roc_5["recall"]
                    ),
                },
                "family_metrics": family_before,
            },
            "flow_rule_methods": {
                "score_weighted_policy": {
                    "ml_weight": 0.7,
                    "rule_weight": 0.3,
                    "threshold": weighted_rule_threshold,
                    "threshold_source": "training-fold OOF combined scores at target FPR",
                },
                "methods": method_metrics,
                "rule_fired_counts": {
                    name: int(sum(name in row for row in flow_rule_predictions.fired_rules))
                    for name in (
                        "syn_flood_rate",
                        "scan_breadth",
                        "brute_force_service_rate",
                        "high_request_rate",
                    )
                },
                "rule_calibration": flow_rule_detector.calibration,
            },
            "a1_lodo_seen_family": (
                {
                    "family": "DoS/DDoS",
                    "eligible": True,
                    "methods": seen_dos_metrics,
                }
                if day in {"Wednesday", "Friday"}
                else {"family": "DoS/DDoS", "eligible": False, "reason": "Not a requested A1 day"}
            ),
            "a2_unseen_family_routing": {
                **unseen_routing,
                "lofo_training_calibration": {
                    **lofo_calibration,
                    "isolation_forest_threshold": float(
                        bundle["isolation_threshold"]
                    ),
                    "methods": lofo_routing,
                },
            },
            "monday_benign_deployment_baseline": {
                **monday_reference,
                "metrics": monday_metrics,
            },
            "after_label_free_per_day_calibration": {
                "calibration_name": "label-free per-day calibration",
                "method": (
                    "Unlabeled outer-score 99th percentile; this limits alert "
                    "volume to about 1% of all rows, not benign FPR."
                ),
                "threshold": quantile_threshold,
                "binary": label_free,
                "family_metrics": family_calibrated,
            },
            "after_per_day_rank_normalization": {
                "method": (
                    "Unlabeled empirical percentile ranks, fitted independently "
                    "within each capture day before fold-fitted preprocessing."
                ),
                "stage1_model": rank_selected,
                "threshold": rank_threshold,
                "binary": rank_baseline,
                "recall_at_1pct_fpr": rank_roc_1,
                "recall_at_5pct_fpr": rank_roc_5,
                "roc_analysis": {
                    "recall_at_1pct_fpr": (
                        None if rank_roc_1 is None else rank_roc_1["recall"]
                    ),
                    "recall_at_5pct_fpr": (
                        None if rank_roc_5 is None else rank_roc_5["recall"]
                    ),
                },
                "family_metrics": family_rank,
            },
            "after_rank_normalization_and_label_free_calibration": {
                "calibration_name": "label-free per-day calibration",
                "threshold": rank_quantile_threshold,
                "binary": rank_label_free,
                "family_metrics": family_rank_calibrated,
            },
            "feature_shift": feature_shift,
            "causes": {
                "under_500_attack_flows": attack_support < 500,
                "unseen_families": unseen,
                "unseen_families_after_rank_normalization": rank_unseen,
                "broad_unlabeled_feature_shift": feature_shift["broad_feature_shift"],
                "threshold_or_score_shift_evidence": score_shift,
                "recall_gap_roc_1pct_minus_selected_threshold": baseline_gap,
                "interpretation": (
                    "ROC recall is descriptive only and does not change model "
                    "selection or the scored threshold."
                ),
            },
            "group_overlap": 0,
            "score_cache": _array_cache_metadata(score_path),
            "rank_score_cache": _array_cache_metadata(rank_score_path),
            "score_cache_hit": bool(cache_hit),
            "timings_seconds": timers,
        }
        plot_path = results_dir / f"diagnose_{day}_benign_scores.png"
        _plot_day(
            plot_path, day,
            np.asarray(candidate["oof_calibrated_scores"]),
            np.asarray(candidate["oof_truth"]),
            scores, test["y_binary"], threshold, quantile_threshold, rank_scores,
        )
        result["histogram_path"] = str(plot_path.relative_to(train.ROOT))
        result["elapsed_seconds"] = time.perf_counter() - day_started
        return result
    finally:
        train._threshold_at_fpr = original_threshold


def _evaluate_flow_methods(
    training: dict[str, Any],
    test: dict[str, Any],
    candidate: dict[str, Any],
    bundle: dict[str, Any],
    raw_scores: np.ndarray,
    scores: np.ndarray,
    max_fpr: float,
) -> dict[str, Any]:
    detector = FlowFeatureRuleDetector()
    weighted_threshold = _weighted_rule_threshold(
        training, candidate, detector, max_fpr
    )
    threshold = float(bundle["binary_threshold"])
    family_predictions = _family_predict_batched(
        bundle, test["x"], scores, [threshold, weighted_threshold]
    )
    ml_labels = _family_labels_at_threshold(family_predictions, scores, threshold)
    weighted_ml_labels = _family_labels_at_threshold(
        family_predictions, scores, weighted_threshold
    )
    rule_predictions = detector.predict(
        pd.DataFrame(test["x"], columns=test["feature_names"])
    )
    predictions = _flow_method_labels(
        ml_labels,
        weighted_ml_labels,
        rule_predictions.labels,
        rule_predictions.scores,
        scores,
        weighted_threshold,
    )
    return {
        "threshold": threshold,
        "weighted_threshold": weighted_threshold,
        "ml_score_metrics": _binary_metrics(
            test["y_binary"], scores, threshold
        ),
        "ml_recall_at_1pct_fpr": _best_recall_at_fpr(
            test["y_binary"], raw_scores, 0.01
        ),
        "ml_recall_at_5pct_fpr": _best_recall_at_fpr(
            test["y_binary"], raw_scores, 0.05
        ),
        "predictions": predictions,
        "methods": {
            name: _flow_prediction_metrics(test["y_family"], labels)
            for name, labels in predictions.items()
        },
        "unseen_family_routing": _unseen_family_routing(
            test["y_family"],
            predictions,
            scores >= threshold,
            set(bundle["family_labels"]),
        ),
        "rule_fired_counts": {
            name: int(sum(name in row for row in rule_predictions.fired_rules))
            for name in (
                "syn_flood_rate",
                "scan_breadth",
                "brute_force_service_rate",
                "high_request_rate",
            )
        },
        "rule_calibration": detector.calibration,
    }


def _evaluate_a1_direction(
    source_day: str,
    target_day: str,
    config: dict[str, Any],
    dataset_dir: Path,
    cache_dir: Path,
    results_dir: Path,
    run_key: str,
) -> dict[str, Any]:
    available = train._load_training_sample(
        dataset_dir,
        target_day,
        config,
        cache_dir,
        sample_cap=int(config["max_samples_per_day_family"]),
    )
    source_indices = np.flatnonzero(available["day_ids"] == source_day)
    if not len(source_indices):
        raise ValueError(f"No training rows available for {source_day}")
    training = train._dataset_subset(available, source_indices)
    raw_counts = Counter(training["raw_labels"].tolist())
    rare_labels = {
        label for label, count in raw_counts.items()
        if count < 50 and train.map_family(label) != "Benign"
    }
    training["rare_raw_labels"] = rare_labels
    training["y_family"] = np.asarray([
        train.map_family(label, rare_labels) for label in training["raw_labels"]
    ], dtype=object)
    training["y_binary"] = np.where(
        training["y_family"] == "Benign", "benign", "attack"
    )
    group_count = len(np.unique(training["group_ids"]))
    if group_count < 2:
        raise ValueError(f"{source_day} has fewer than two burst groups")
    cv = train._binary_cv(
        training,
        config,
        training["group_ids"],
        GroupKFold(n_splits=min(3, group_count)),
    )
    bundle = train._fit_selected_pipeline(
        training, cv, config, f"a1-{source_day}-to-{target_day}"
    )
    holdout = list(train._load_holdout(
        dataset_dir,
        target_day,
        config,
        bundle["feature_names"],
        available["seen_row_hashes"],
        available["duplicate_counts"],
        rare_labels,
        cache_dir,
    ))
    if not holdout:
        raise ValueError(f"No valid holdout rows for {target_day}")
    full_test = _make_dataset(holdout, target_day, training)
    train.assert_no_group_overlap(training["group_ids"], full_test["group_ids"])
    excluded_target_family_support = {
        str(family): int(np.sum(full_test["y_family"] == family))
        for family in sorted(set(full_test["y_family"]) - {"Benign", "DoS/DDoS"})
    }
    seen_family_mask = np.isin(
        full_test["y_family"], ["Benign", "DoS/DDoS"]
    )
    if not np.any(full_test["y_family"] == "DoS/DDoS"):
        raise ValueError(
            f"{target_day} has no DoS/DDoS support for the requested A1 direction"
        )
    test = train._dataset_subset(
        full_test, np.flatnonzero(seen_family_mask)
    )
    selected_features = list(bundle["preprocessor"].feature_names_)
    score_path = _score_cache_path(
        results_dir,
        run_key + f"-a1-{source_day}-to-{target_day}",
        f"{source_day}_to_{target_day}",
        cv["selected_binary_model"],
        selected_features,
    )
    raw_scores, scores, _, _, _, _ = _score_bundle(
        bundle,
        test["x"],
        score_path,
        run_key + f"-a1-{source_day}-to-{target_day}",
    )
    candidate = cv["binary_candidates"][cv["selected_binary_model"]]
    methods = _evaluate_flow_methods(
        training, test, candidate, bundle, raw_scores, scores,
        float(config["max_false_positive_rate"]),
    )
    dos_metrics = {
        name: next(
            (row for row in metrics["per_family"]
             if row["attack_family"] == "DoS/DDoS"),
            None,
        )
        for name, metrics in methods["methods"].items()
    }
    return {
        "status": "complete",
        "source_day": source_day,
        "target_day": target_day,
        "name": f"A1 cross-day seen-family: {source_day} -> {target_day}",
        "model": cv["selected_binary_model"],
        "grouped_inner_cv": "GroupKFold by source/day/5-minute flow burst",
        "training_rows": int(len(training["x"])),
        "target_rows": int(len(test["x"])),
        "attack_support": int(np.sum(test["y_binary"] == "attack")),
        "seen_family": "DoS/DDoS",
        "excluded_unseen_target_family_support": excluded_target_family_support,
        "ml_score_metrics": methods["ml_score_metrics"],
        "ml_recall_at_1pct_fpr": methods["ml_recall_at_1pct_fpr"],
        "ml_recall_at_5pct_fpr": methods["ml_recall_at_5pct_fpr"],
        "group_overlap": 0,
        "target_threshold_selected_on_source_only": True,
        "score_cache": _array_cache_metadata(score_path),
        "thresholds": {
            "ml": methods["threshold"],
            "score_weighted": methods["weighted_threshold"],
        },
        "DoS_DDoS": dos_metrics,
        "methods": methods["methods"],
    }


def _protocol_b_diagnostic(
    dataset_dir: Path,
    cache_dir: Path,
    config: dict[str, Any],
    results_dir: Path,
    run_key: str,
) -> dict[str, Any]:
    dataset = train._load_training_sample(
        dataset_dir,
        None,
        config,
        cache_dir,
        sample_cap=int(config["max_samples_per_day_family"]),
    )
    training, test, split_info = train._protocol_b_split(dataset)
    train.assert_no_group_overlap(training["group_ids"], test["group_ids"])
    split_by_day: dict[str, Any] = {
        day: {
            "status": "complete",
            **details,
        }
        for day, details in split_info["split_by_day"].items()
    }
    raw_counts = Counter(training["raw_labels"].tolist())
    rare_labels = {
        label for label, count in raw_counts.items()
        if count < 50 and train.map_family(label) != "Benign"
    }
    for partition in (training, test):
        partition["y_family"] = np.asarray([
            train.map_family(label, rare_labels)
            for label in partition["raw_labels"]
        ], dtype=object)
        partition["y_binary"] = np.where(
            partition["y_family"] == "Benign", "benign", "attack"
        )
    groups = len(np.unique(training["group_ids"]))
    if groups < 2:
        raise ValueError("Protocol B has fewer than two training burst groups")
    cv = train._binary_cv(
        training,
        config,
        training["group_ids"],
        GroupKFold(n_splits=min(3, groups)),
    )
    bundle = train._fit_selected_pipeline(
        training, cv, config, "protocol-b-diagnostic"
    )
    selected_features = list(bundle["preprocessor"].feature_names_)
    score_path = _score_cache_path(
        results_dir,
        run_key + "-protocol-b",
        "protocol_b",
        cv["selected_binary_model"],
        selected_features,
    )
    raw_scores, scores, _, _, _, _ = _score_bundle(
        bundle,
        test["x"],
        score_path,
        run_key + "-protocol-b",
    )
    candidate = cv["binary_candidates"][cv["selected_binary_model"]]
    methods = _evaluate_flow_methods(
        training, test, candidate, bundle, raw_scores, scores,
        float(config["max_false_positive_rate"]),
    )
    per_day: dict[str, Any] = {}
    for day in sorted(np.unique(test["day_ids"])):
        indices = np.flatnonzero(test["day_ids"] == day)
        subset_truth = test["y_family"][indices]
        subset_binary = test["y_binary"][indices]
        subset_raw_scores = raw_scores[indices]
        subset_scores = scores[indices]
        roc_1 = _best_recall_at_fpr(subset_binary, subset_raw_scores, 0.01)
        roc_5 = _best_recall_at_fpr(subset_binary, subset_raw_scores, 0.05)
        per_day[str(day)] = {
            "support": {
                "attack": int(np.sum(subset_truth != "Benign")),
                "benign": int(np.sum(subset_truth == "Benign")),
                "benign_only_check": bool(
                    np.sum(subset_truth != "Benign") == 0
                ),
            },
            "ml_score_metrics": _binary_metrics(
                subset_binary, subset_scores, methods["threshold"]
            ),
            "ml_recall_at_1pct_fpr": roc_1,
            "ml_recall_at_5pct_fpr": roc_5,
            "methods": {
                name: _flow_prediction_metrics(
                    subset_truth, prediction[indices]
                )
                for name, prediction in methods["predictions"].items()
            },
        }
    eligible_days = [
        row for row in per_day.values()
        if row["support"]["attack"] >= 500
    ]
    method_means: dict[str, Any] = {}
    for method in (
        "ml_only", "rules_only", "hybrid_or", "hybrid_score_weighted"
    ):
        for metric in ("recall", "precision", "false_positive_rate"):
            values = [
                row["methods"][method]["binary"][metric]
                for row in eligible_days
                if row["methods"][method]["binary"][metric] is not None
            ]
            method_means.setdefault(method, {})[metric] = (
                float(np.mean(values)) if values else None
            )
            method_means[method][f"worst_day_{metric}"] = (
                float(np.max(values) if metric == "false_positive_rate" else np.min(values))
                if values else None
            )
    return {
        "name": "B: in-distribution detection, not cross-day generalisation",
        "label": "in-distribution detection, not cross-day generalisation",
        "status": "complete",
        "selected_binary_model": cv["selected_binary_model"],
        "training_rows": int(len(training["x"])),
        "test_rows": int(len(test["x"])),
        "group_overlap": 0,
        "score_cache": _array_cache_metadata(score_path),
        "minimum_time_gap_seconds": 300,
        "split_by_day": split_by_day,
        "per_day": per_day,
        "eligible_days_at_least_500_attacks": [
            day for day, row in per_day.items()
            if row["support"]["attack"] >= 500
        ],
        "mean_and_worst_day_by_method": method_means,
        "method_metrics_pooled": methods["methods"],
        "rare_labels_mapped_using_training_partition_only": sorted(rare_labels),
    }


def _worker(args: argparse.Namespace) -> int:
    config = train._read_config(train.DEFAULT_CONFIG)
    config["max_samples_per_day_family"] = args.inner_cap
    config["max_outer_train_samples_per_day_family"] = args.outer_cap
    config["window_feature_mode"] = args.window_feature_mode
    config["max_false_positive_rate"] = 0.01
    config["diagnostic_n_jobs"] = 1
    if args.smoke:
        config["max_samples_per_day_family"] = min(args.inner_cap, 1000)
        config["max_outer_train_samples_per_day_family"] = min(args.outer_cap, 1000)
        config["binary_estimators"] = min(int(config["binary_estimators"]), 12)
        config["max_inner_cv_estimators"] = min(
            int(config["max_inner_cv_estimators"]), 12
        )
        config["outer_fit_estimators"] = min(
            int(config["outer_fit_estimators"]), 12
        )
        config["family_estimators"] = min(int(config["family_estimators"]), 16)
    dataset_dir = train._resolve_dataset_dir(config)
    cache_dir = Path(args.cache_dir)
    results_dir = Path(args.results_dir)
    try:
        result = _diagnose_day(
            args.worker, config, dataset_dir, cache_dir, results_dir, args.run_key
        )
        write_seconds, file_size_bytes = _json_write(
            results_dir / f"diagnose_{args.worker}.json", result
        )
        _progress(
            args.worker,
            "write_result",
            "done",
            write_seconds,
            result["support"]["total_outer_rows"],
            file_size_bytes,
        )
        return 0
    except Exception as error:
        _json_write(results_dir / f"diagnose_{args.worker}.json", {
            "diagnostic_version": DIAGNOSTIC_VERSION,
            "status": "error",
            "run_key": args.run_key,
            "outer_day": args.worker,
            "error": str(error),
            "traceback": traceback.format_exc(),
        })
        _progress(
            args.worker, "error", "done", 0.0, 0
        )
        print(f"ERROR {args.worker}: {error}", flush=True)
        return 1


def _write_log(stream: Any, line: str) -> None:
    stream.write(line.rstrip("\r\n") + "\n")
    stream.flush()


def _heartbeat_loop(
    stop_event: threading.Event,
    log_stream: Any,
    stage: str,
    day: str,
    started: float,
) -> None:
    while not stop_event.wait(30):
        elapsed = time.monotonic() - started
        _write_log(
            log_stream,
            f"still running, stage={stage}, day={day}, elapsed={elapsed:.1f}s",
        )


def _run_worker(
    day: str,
    cache_dir: Path,
    results_dir: Path,
    run_key: str,
    smoke: bool,
    inner_cap: int,
    outer_cap: int,
    window_feature_mode: str,
    timeout: float,
    log_stream: Any,
) -> dict[str, Any]:
    command = [
        sys.executable,
        "-u",
        str(Path(__file__).resolve()),
        "--worker",
        day,
        "--cache-dir",
        str(cache_dir),
        "--results-dir",
        str(results_dir),
        "--run-key",
        run_key,
        "--inner-cap",
        str(inner_cap),
        "--outer-cap",
        str(outer_cap),
        "--window-feature-mode",
        window_feature_mode,
    ]
    if smoke:
        command.append("--smoke")
    environment = os.environ.copy()
    ai_service = str(train.ROOT / "ai-service")
    existing = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = (
        ai_service + os.pathsep + existing if existing else ai_service
    )
    process = subprocess.Popen(
        command,
        cwd=train.ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    lines: queue.Queue[str | None] = queue.Queue()

    def read_output() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            lines.put(line)
        lines.put(None)

    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    started = time.monotonic()
    last_heartbeat = started
    current_stage = "worker_start"
    timed_out = False
    stream_closed = False
    checkpoint_write: dict[str, Any] = {}
    while process.poll() is None or not stream_closed:
        now = time.monotonic()
        if now - started >= timeout and process.poll() is None:
            timed_out = True
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            break
        try:
            line = lines.get(timeout=0.5)
        except queue.Empty:
            line = ""
        if line is None:
            stream_closed = True
        elif line:
            _write_log(log_stream, line)
            if line.startswith("PROGRESS "):
                try:
                    progress = json.loads(line[len("PROGRESS "):])
                    current_stage = str(progress["stage"])
                    if progress["status"] == "done":
                        if current_stage == "write_result":
                            checkpoint_write = {
                                "seconds": float(progress["elapsed_seconds"]),
                                "file_size_bytes": int(
                                    progress.get("file_size_bytes", 0)
                                ),
                            }
                        print(
                            f"{day} | {current_stage} | "
                            f"{progress['elapsed_seconds']:.1f}s | "
                            f"rows={progress['rows_processed']}"
                            + (
                                f" | bytes={progress['file_size_bytes']}"
                                if "file_size_bytes" in progress else ""
                            ),
                            flush=True,
                        )
                except (KeyError, json.JSONDecodeError, TypeError):
                    pass
        if now - last_heartbeat >= 30:
            heartbeat = (
                f"still running, stage={current_stage}, day={day}, "
                f"elapsed={now - started:.1f}s"
            )
            _write_log(log_stream, heartbeat)
            last_heartbeat = now
    if timed_out:
        error = {
            "diagnostic_version": DIAGNOSTIC_VERSION,
            "status": "error",
            "run_key": run_key,
            "outer_day": day,
            "error": f"Timed out after {timeout:.1f}s during {current_stage}",
            "elapsed_seconds": time.monotonic() - started,
        }
        _json_write(results_dir / f"diagnose_{day}.json", error)
        print(f"{day} | timeout | {timeout:.1f}s | rows=0", flush=True)
        _write_log(log_stream, error["error"])
        return error

    result_path = results_dir / f"diagnose_{day}.json"
    if not result_path.is_file():
        error = {
            "diagnostic_version": DIAGNOSTIC_VERSION,
            "status": "error",
            "run_key": run_key,
            "outer_day": day,
            "error": f"Worker exited with code {process.returncode} without a result",
            "elapsed_seconds": time.monotonic() - started,
        }
        _json_write(result_path, error)
        return error
    result = json.loads(result_path.read_text(encoding="utf-8"))
    if checkpoint_write:
        result.setdefault("timings_seconds", {})["write_result"] = (
            checkpoint_write["seconds"]
        )
        result["checkpoint_size_bytes"] = checkpoint_write["file_size_bytes"]
    if process.returncode and result.get("status") != "error":
        result["status"] = "error"
        result["error"] = f"Worker exited with code {process.returncode}"
        _json_write(result_path, result)
    return result


def _aggregate(
    day_results: dict[str, dict[str, Any]],
    variant_path: tuple[str, ...],
    metric_names: tuple[str, ...],
) -> dict[str, Any]:
    eligible = [
        result for result in day_results.values()
        if result.get("status") == "complete"
        and result.get("support", {}).get("attack", 0) >= 500
    ]
    selected = []
    for result in eligible:
        value: Any = result
        for key in variant_path:
            value = value.get(key, {}) if isinstance(value, dict) else {}
        selected.append(value)
    metrics: dict[str, Any] = {}
    for metric in metric_names:
        values = [
            row.get(metric) for row in selected
            if isinstance(row, dict) and row.get(metric) is not None
        ]
        metrics[metric] = float(np.mean(values)) if values else None
        metrics[f"worst_day_{metric}"] = (
            float(
                np.max(values) if "false_positive_rate" in metric
                else np.min(values)
            )
            if values else None
        )
    return {
        "eligible_days": [
            result["outer_day"] for result in eligible
        ],
        "excluded_days_under_500_attack_flows": [
            result["outer_day"] for result in day_results.values()
            if result.get("status") == "complete"
            and result.get("support", {}).get("attack", 0) < 500
        ],
        "mean_and_worst_day": metrics,
    }


def _run(args: argparse.Namespace) -> int:
    run_started = time.monotonic()
    config = train._read_config(train.DEFAULT_CONFIG)
    sample_fraction = None
    if args.smoke:
        sample_fraction = float(config["smoke_fraction"])
        args.inner_cap = min(args.inner_cap, 1000)
        args.outer_cap = min(args.outer_cap, 1000)
    config["max_samples_per_day_family"] = args.inner_cap
    config["max_outer_train_samples_per_day_family"] = args.outer_cap
    config["window_feature_mode"] = args.window_feature_mode
    dataset_dir = train._resolve_dataset_dir(config)
    data_cache_dir = train._cache_root(dataset_dir, config, sample_fraction)
    results_dir = (
        Path(args.results_dir).resolve()
        if args.results_dir
        else train.ROOT / "results" / "smoke"
        if args.smoke else train.ROOT / "results"
    )
    if args.smoke:
        cache_dir = results_dir / "cache" / data_cache_dir.name
    else:
        cache_dir = data_cache_dir
    cache_dir.parent.mkdir(parents=True, exist_ok=True)
    log_dir = train.ROOT / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = log_dir / f"diagnose_{timestamp}.log"
    log_stream = log_path.open("a", encoding="utf-8", buffering=1)
    log_stream.write(f"run started at {datetime.now().isoformat()}\n")
    log_stream.flush()

    manifest_path = cache_dir / "manifest.json"
    if not manifest_path.is_file():
        if args.smoke:
            manifest = train._prepare_day_cache(
                dataset_dir,
                config,
                sample_fraction=sample_fraction,
                cache_dir_override=cache_dir,
            )
        else:
            manifest = train._prepare_day_cache(
                dataset_dir,
                config,
                sample_fraction=sample_fraction,
            )
            cache_dir = manifest
    manifest_data = json.loads(
        (cache_dir / "manifest.json").read_text(encoding="utf-8")
    )
    days = sorted(manifest_data["files_by_day"])
    if "Monday" in days:
        days = [day for day in days if day != "Monday"] + ["Monday"]
    run_config = {
        "diagnostic_version": DIAGNOSTIC_VERSION,
        "smoke": bool(args.smoke),
        "sample_fraction": sample_fraction,
        "inner_cap": args.inner_cap,
        "outer_cap": args.outer_cap,
        "window_feature_mode": args.window_feature_mode,
        "lofo_max_family_estimators": int(
            config.get("lofo_max_family_estimators", 40)
        ),
        "lofo_max_family_train_rows": int(
            config.get("lofo_max_family_train_rows", 50_000)
        ),
        "lofo_preprocessor_fit_rows": int(
            config.get("lofo_preprocessor_fit_rows", 100_000)
        ),
        "seed": int(config["seed"]),
        "cache_key": data_cache_dir.name,
        "day_order": days,
    }
    run_key = hashlib.sha256(
        json.dumps(run_config, sort_keys=True).encode("utf-8")
    ).hexdigest()
    _write_log(
        log_stream,
        f"run_key={run_key} days={days} cache={cache_dir} timeout={args.timeout_per_day}s",
    )
    _migrate_legacy_score_caches(results_dir, run_key)

    day_results: dict[str, dict[str, Any]] = {}
    try:
        for day in days:
            result_path = results_dir / f"diagnose_{day}.json"
            if not args.force and result_path.is_file():
                saved = json.loads(result_path.read_text(encoding="utf-8"))
                if (
                    saved.get("status") == "complete"
                    and saved.get("run_key") == run_key
                ):
                    migrated = _upgrade_checkpoint_cache_paths(
                        saved, results_dir, run_key, day
                    )
                    if migrated:
                        migration_seconds, _ = _json_write(result_path, saved)
                        _write_log(
                            log_stream,
                            f"checkpoint_cache_metadata_upgraded day={day} "
                            f"write_seconds={migration_seconds:.3f}",
                        )
                    saved["timings_seconds"] = dict(
                        saved.get("timings_seconds", {})
                    )
                    saved["timings_seconds"].setdefault("write_result", None)
                    saved["checkpoint_size_bytes"] = result_path.stat().st_size
                    day_results[day] = saved
                    print(
                        f"{day} | resume-skip | write_time=not recorded | "
                        f"bytes={saved['checkpoint_size_bytes']}",
                        flush=True,
                    )
                    _write_log(
                        log_stream,
                        f"resume-skip day={day} "
                        f"checkpoint_bytes={saved['checkpoint_size_bytes']} "
                        "write_time=not_recorded",
                    )
                    continue
            day_results[day] = _run_worker(
                day,
                cache_dir,
                results_dir,
                run_key,
                args.smoke,
                args.inner_cap,
                args.outer_cap,
                args.window_feature_mode,
                args.timeout_per_day,
                log_stream,
            )
        a1_results: dict[str, dict[str, Any]] = {}
        for source_day, target_day in (
            ("Wednesday", "Friday"),
            ("Friday", "Wednesday"),
        ):
            key = f"{source_day.lower()}_to_{target_day.lower()}"
            result_path = results_dir / f"diagnose_a1_{key}.json"
            if source_day not in days or target_day not in days:
                a1_results[key] = {
                    "status": "excluded",
                    "reason": f"Required capture days are missing: {source_day}, {target_day}",
                }
                continue
            if not args.force and result_path.is_file():
                saved = json.loads(result_path.read_text(encoding="utf-8"))
                if saved.get("status") == "complete" and saved.get("run_key") == run_key:
                    a1_results[key] = saved
                    print(f"A1 {key} | resume-skip", flush=True)
                    continue
            _progress(f"{source_day}->{target_day}", "A1_pairwise", "start", 0.0)
            started = time.monotonic()
            try:
                result = _evaluate_a1_direction(
                    source_day,
                    target_day,
                    config,
                    dataset_dir,
                    cache_dir,
                    results_dir,
                    run_key,
                )
                result["run_key"] = run_key
                result["elapsed_seconds"] = time.monotonic() - started
                _json_write(result_path, result)
                a1_results[key] = result
                _progress(
                    f"{source_day}->{target_day}", "A1_pairwise", "done",
                    result["elapsed_seconds"], result["target_rows"],
                )
            except Exception as error:
                a1_results[key] = {
                    "status": "error",
                    "source_day": source_day,
                    "target_day": target_day,
                    "error": str(error),
                    "traceback": traceback.format_exc(),
                }
                _json_write(result_path, a1_results[key])
                _write_log(log_stream, f"A1 {key} failed: {error}")

        protocol_b_path = results_dir / "diagnose_protocol_b.json"
        if (
            not args.force
            and protocol_b_path.is_file()
            and (saved_b := json.loads(
                protocol_b_path.read_text(encoding="utf-8")
            )).get("status") == "complete"
            and saved_b.get("run_key") == run_key
        ):
            protocol_b = saved_b
            print("B protocol | resume-skip", flush=True)
        else:
            _progress("all-days", "protocol_b", "start", 0.0)
            started = time.monotonic()
            heartbeat_stop = threading.Event()
            heartbeat_thread = threading.Thread(
                target=_heartbeat_loop,
                args=(
                    heartbeat_stop,
                    log_stream,
                    "protocol_b",
                    "all-days",
                    started,
                ),
                daemon=True,
            )
            heartbeat_thread.start()
            try:
                protocol_b = _protocol_b_diagnostic(
                    dataset_dir, cache_dir, config, results_dir, run_key
                )
                protocol_b["run_key"] = run_key
                protocol_b["elapsed_seconds"] = time.monotonic() - started
                _json_write(protocol_b_path, protocol_b)
                _progress(
                    "all-days", "protocol_b", "done",
                    protocol_b["elapsed_seconds"], protocol_b["test_rows"],
                )
            except Exception as error:
                protocol_b = {
                    "status": "error",
                    "name": "B: in-distribution detection, not cross-day generalisation",
                    "error": str(error),
                    "traceback": traceback.format_exc(),
                    "run_key": run_key,
                }
                _json_write(protocol_b_path, protocol_b)
                _write_log(log_stream, f"Protocol B failed: {error}")
            finally:
                heartbeat_stop.set()
                heartbeat_thread.join()
        metric_names = (
            "recall", "precision", "false_positive_rate", "roc_auc", "pr_auc",
        )
        summary = {
            "diagnostic_version": DIAGNOSTIC_VERSION,
            "status": (
                "complete"
                if (
                    all(row.get("status") == "complete" for row in day_results.values())
                    and all(row.get("status") == "complete" for row in a1_results.values())
                    and protocol_b.get("status") == "complete"
                )
                else "incomplete"
            ),
            "run_key": run_key,
            "config": run_config,
            "smoke": bool(args.smoke),
            "smoke_sample_fraction": sample_fraction,
            "cache_key": data_cache_dir.name,
            "timeout_per_day_seconds": args.timeout_per_day,
            "total_runtime_seconds": time.monotonic() - run_started,
            "per_day": day_results,
            "a1_pairwise_seen_family": a1_results,
            "protocol_b": protocol_b,
            "small_sample_days": {
                day: {
                    "attack_support": result.get("support", {}).get("attack", 0),
                    "excluded_from_mean": result.get("support", {}).get("attack", 0) < 500,
                    "recall_ci95": result.get("before", {}).get("binary", {}).get("recall_ci95"),
                }
                for day, result in day_results.items()
                if result.get("status") == "complete"
            },
            "before": _aggregate(
                day_results, ("before", "binary"), metric_names
            ),
            "flow_method_aggregates": {
                method: _aggregate(
                    day_results,
                    ("flow_rule_methods", "methods", method, "binary"),
                    ("recall", "precision", "false_positive_rate"),
                )
                for method in (
                    "ml_only",
                    "rules_only",
                    "hybrid_or",
                    "hybrid_score_weighted",
                )
            },
            "monday_benign_deployment_baseline": {
                "policy": "p99 of Monday benign scores; deployment-baseline policy only",
                "per_day": {
                    day: result.get("monday_benign_deployment_baseline")
                    for day, result in day_results.items()
                    if result.get("status") == "complete"
                },
                "mean_and_worst_day": _aggregate(
                    day_results,
                    ("monday_benign_deployment_baseline", "metrics"),
                    metric_names,
                ),
            },
            "before_roc": _aggregate(
                day_results,
                ("before", "roc_analysis"),
                ("recall_at_1pct_fpr", "recall_at_5pct_fpr"),
            ),
            "after_label_free_per_day_calibration": _aggregate(
                day_results,
                ("after_label_free_per_day_calibration", "binary"),
                metric_names,
            ),
            "after_per_day_rank_normalization": _aggregate(
                day_results,
                ("after_per_day_rank_normalization", "binary"),
                metric_names,
            ),
            "after_rank_normalization_roc": _aggregate(
                day_results,
                ("after_per_day_rank_normalization", "roc_analysis"),
                ("recall_at_1pct_fpr", "recall_at_5pct_fpr"),
            ),
            "after_rank_normalization_and_label_free_calibration": _aggregate(
                day_results,
                ("after_rank_normalization_and_label_free_calibration", "binary"),
                metric_names,
            ),
            "outer_day_results_used_for_selection": False,
            "accuracy_headline_reported": False,
        }
        _json_write(results_dir / "diagnose_summary.json", summary)
        _write_log(
            log_stream,
            "total_runtime_seconds="
            + f"{summary['total_runtime_seconds']:.3f}",
        )
        print("\nTIMINGS (seconds)")
        stages = (
            ("load_training", "load_training"),
            ("feature/CV", "feature_selection_and_grouped_validation"),
            ("threshold", "threshold_tuning"),
            ("load_outer_train", "load_outer_training"),
            ("fit_outer", "fit_outer_model"),
            ("load_outer_day", "load_outer_day"),
            ("score_outer", "score_outer_day"),
            ("family_infer", "family_inference"),
            ("threshold_eval", "label_free_threshold_calibration"),
            ("rank_norm", "rank_normalization"),
            ("rank_CV", "rank_feature_selection_and_grouped_validation"),
            ("rank_threshold", "rank_threshold_tuning"),
            ("fit_rank", "fit_rank_normalized_outer_model"),
            ("score_rank", "score_rank_normalized_outer_day"),
            ("rank_family", "rank_family_inference"),
            ("ROC", "roc_analysis"),
            ("family_metrics", "family_metrics_and_quantiles"),
            ("write_result", "write_result"),
            ("total", "elapsed_seconds"),
        )
        print("day       " + " ".join(f"{label:>15}" for label, _ in stages))
        for day, result in day_results.items():
            timings = result.get("timings_seconds", {})
            values = {
                **timings,
                "elapsed_seconds": result.get("elapsed_seconds", 0.0),
            }
            formatted = []
            for _, key in stages:
                value = values.get(key, 0.0)
                formatted.append(
                    f"{float(value):15.3f}" if value is not None
                    else f"{'n/a':>15}"
                )
            print(f"{day:<9}" + " ".join(formatted))
        print(
            f"total runtime: {summary['total_runtime_seconds']:.1f}s; "
            f"log: {log_path}"
        )
        print(
            "mean recall before="
            f"{summary['before']['mean_and_worst_day']['recall']} "
            "after rank="
            f"{summary['after_per_day_rank_normalization']['mean_and_worst_day']['recall']}"
        )
        return 0 if summary["status"] == "complete" else 1
    finally:
        log_stream.close()


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--timeout-per-day", type=float, default=3600.0)
    parser.add_argument("--inner-cap", type=int, default=50000)
    parser.add_argument("--outer-cap", type=int, default=100000)
    parser.add_argument(
        "--window-feature-mode",
        choices=("full", "none", "ratios_only"),
        default="full",
    )
    parser.add_argument("--worker")
    parser.add_argument("--cache-dir")
    parser.add_argument("--results-dir")
    parser.add_argument("--run-key", default="")
    args = parser.parse_args()
    if args.timeout_per_day <= 0:
        parser.error("--timeout-per-day must be positive")
    if args.worker:
        for name in ("cache_dir", "results_dir"):
            if not getattr(args, name):
                parser.error(f"--{name.replace('_', '-')} is required with --worker")
    return args


if __name__ == "__main__":
    arguments = _arguments()
    exit_code = _worker(arguments) if arguments.worker else _run(arguments)
    raise SystemExit(exit_code)
