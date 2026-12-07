from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.inspection import permutation_importance
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ai-service"))
from detector import train
from detector.features import (
    ALL_DEST_WINDOW_FEATURE_NAMES,
    ALL_WINDOW_FEATURE_NAMES,
    DEST_WINDOW_RATIO_FEATURE_NAMES,
    WINDOW_RATIO_FEATURE_NAMES,
)

PERMUTATION_SAMPLE_LIMIT = 20_000
MODES = ("full", "none", "ratios_only", "log_capped")
PERMUTATION_AUDIT_VERSION = 2
SCORE_DUMP_DIRNAME = "scores"
FPR_TARGETS = (0.01, 0.05)


def _recall_at_fpr(
    scores: np.ndarray, truth: np.ndarray, target_fpr: float
) -> float | None:
    benign = scores[truth == "benign"]
    attack = scores[truth == "attack"]
    if len(benign) == 0 or len(attack) == 0:
        return None
    threshold = float(np.quantile(benign, 1.0 - target_fpr))
    return float(np.mean(attack >= threshold))


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    temporary.replace(path)


def _source_ip_audit(
    group_ids: np.ndarray,
    family_labels: np.ndarray,
) -> dict[str, Any]:
    counts: dict[str, list[int]] = {}
    for group_id, family in zip(group_ids, family_labels):
        pieces = str(group_id).split("|", 2)
        if len(pieces) != 3 or pieces[1].startswith("unknown:"):
            continue
        source_ip = pieces[1]
        row = counts.setdefault(source_ip, [0, 0])
        row[0 if family != "Benign" else 1] += 1

    shared = {
        source_ip: values for source_ip, values in counts.items()
        if values[0] and values[1]
    }
    dominant = sorted(
        counts.items(), key=lambda item: (-item[1][0], item[0])
    )[:10]
    return {
        "unique_source_ips": len(counts),
        "source_ips_with_attack_and_benign_flows": len(shared),
        "attack_flows_from_shared_source_ips": sum(
            values[0] for values in shared.values()
        ),
        "benign_flows_from_shared_source_ips": sum(
            values[1] for values in shared.values()
        ),
        "dominant_attacker_sources": [
            {
                "source_id": hashlib.sha256(source_ip.encode("utf-8")).hexdigest()[:12],
                "attack_flows": int(values[0]),
                "benign_flows": int(values[1]),
            }
            for source_ip, values in dominant
            if values[0]
        ],
    }


def _feature_importance(
    bundle: dict[str, Any],
    test: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    model = bundle["binary_model"]
    feature_names = list(bundle["preprocessor"].feature_names_)
    impurity = getattr(model, "feature_importances_", None)
    impurity_rows = []
    if impurity is not None:
        impurity_rows = [
            {"feature": name, "importance": float(value)}
            for name, value in zip(feature_names, impurity)
        ]
        impurity_rows.sort(key=lambda row: row["importance"], reverse=True)

    rows = len(test["x"])
    sample_count = min(rows, PERMUTATION_SAMPLE_LIMIT)
    if rows > sample_count:
        rng = np.random.default_rng(int(config["seed"]))
        indices = np.sort(rng.choice(rows, sample_count, replace=False))
    else:
        indices = np.arange(rows, dtype=np.int64)
    truth = (test["y_binary"][indices] == "attack").astype(int)
    if len(np.unique(truth)) < 2:
        return {
            "method": "held-out attack-class ROC-AUC permutation importance",
            "permutation_audit_version": PERMUTATION_AUDIT_VERSION,
            "sample_rows": int(sample_count),
            "top_model_importance": impurity_rows[:10],
            "window_permutation_importance": [],
            "permutation_skipped_reason": "held-out sample contains one class",
        }

    transformed = bundle["preprocessor"].transform(test["x"][indices])
    model_input = train._model_input(
        model, transformed, bundle["preprocessor"].feature_names_
    )
    result = permutation_importance(
        model,
        model_input,
        truth,
        scoring=_attack_auc_scorer,
        n_repeats=3,
        random_state=int(config["seed"]),
        n_jobs=1,
    )
    permutation_rows = [
        {
            "feature": name,
            "mean_roc_auc_drop": float(mean),
            "std_roc_auc_drop": float(std),
        }
        for name, mean, std in zip(
            feature_names, result.importances_mean, result.importances_std
        )
    ]
    permutation_rows.sort(
        key=lambda row: row["mean_roc_auc_drop"], reverse=True
    )
    window_names = {
        *ALL_WINDOW_FEATURE_NAMES,
        *WINDOW_RATIO_FEATURE_NAMES,
        *ALL_DEST_WINDOW_FEATURE_NAMES,
        *DEST_WINDOW_RATIO_FEATURE_NAMES,
    }
    by_name = {row["feature"]: row for row in permutation_rows}
    return {
        "method": (
            "held-out attack-class ROC-AUC permutation importance; diagnostic "
            "only, never used for feature/model selection"
        ),
        "permutation_audit_version": PERMUTATION_AUDIT_VERSION,
        "permutation_scoring": (
            "ROC-AUC using estimator.classes_ index for 'attack'; "
            "avoids the lexicographically last class default"
        ),
        "sample_rows": int(sample_count),
        "permutation_baseline_roc_auc": float(
            roc_auc_score(
                truth,
                model.predict_proba(model_input)[
                    :, list(model.classes_).index("attack")
                ],
            )
        ),
        "top_model_importance": impurity_rows[:10],
        "window_permutation_importance": [
            by_name[name] if name in by_name else {
                "feature": name,
                "mean_roc_auc_drop": None,
                "std_roc_auc_drop": None,
                "reason": "not selected by the training-fold preprocessor",
            }
            for name in sorted(window_names)
        ],
    }


def _attack_auc_scorer(
    estimator: Any,
    values: Any,
    truth: np.ndarray,
) -> float:
    classes = list(estimator.classes_)
    if "attack" not in classes:
        raise ValueError(f"Binary estimator lacks 'attack' class: {classes}")
    scores = estimator.predict_proba(values)[:, classes.index("attack")]
    return float(roc_auc_score(truth, scores))


def _outer_test(
    dataset_dir: Path,
    day: str,
    config: dict[str, Any],
    cache_dir: Path,
    training: dict[str, Any],
) -> dict[str, Any]:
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
    family_labels = np.concatenate([chunk[1] for chunk in chunks])
    raw_labels = np.concatenate([chunk[2] for chunk in chunks])
    groups = np.concatenate([chunk[3] for chunk in chunks])
    timestamps = np.concatenate([chunk[4] for chunk in chunks])
    train.assert_no_group_overlap(training["group_ids"], groups)
    return {
        "x": values.astype(np.float32, copy=False),
        "y_family": family_labels,
        "y_binary": np.where(family_labels == "Benign", "benign", "attack"),
        "raw_labels": raw_labels,
        "group_ids": groups,
        "timestamps": timestamps,
        "day_ids": np.full(len(values), day, dtype=object),
        "feature_names": training["feature_names"],
    }


def _evaluate_day(
    day: str,
    mode: str,
    dataset_dir: Path,
    cache_dir: Path,
    config: dict[str, Any],
    run_id: str,
    lofo_cache_dir: Path | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    inner = train._load_training_sample(
        dataset_dir,
        day,
        config,
        cache_dir,
        sample_cap=int(config["max_samples_per_day_family"]),
    )
    inner["x"] = inner["x"].astype(np.float32, copy=False)
    cv = train._binary_cv(
        inner,
        config,
        inner["day_ids"],
        train.LeaveOneGroupOut(),
        threshold_groups=inner["day_ids"],
    )
    training = train._load_training_sample(
        dataset_dir,
        day,
        config,
        cache_dir,
        sample_cap=int(config["max_outer_train_samples_per_day_family"]),
    )
    training["x"] = training["x"].astype(np.float32, copy=False)
    bundle = train._fit_selected_pipeline(
        training, cv, config, f"ablation-{mode}-{day}-{run_id[:8]}",
        lofo_cache_dir=lofo_cache_dir,
    )
    test = _outer_test(dataset_dir, day, config, cache_dir, training)
    prediction = train._prediction_arrays(bundle, test)
    scores = np.asarray(prediction["scores"], dtype=float)
    threshold = float(bundle["binary_threshold"])
    predicted = np.where(scores >= threshold, "attack", "benign")
    summary = train._binary_summary(test["y_binary"], predicted, scores)
    support = summary["support"]
    if support["attack"] == 0:
        summary.update({
            "recall": None,
            "precision": None,
            "roc_auc": None,
            "pr_auc": None,
        })
    recall_at_fpr = {
        f"fpr_{target}": _recall_at_fpr(scores, test["y_binary"], target)
        for target in FPR_TARGETS
    }
    score_path = (
        Path(__file__).resolve().parents[1]
        / "results" / "window_ablation" / SCORE_DUMP_DIRNAME
        / f"{mode}_{day}.npz"
    )
    score_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        score_path,
        scores=scores.astype(np.float32),
        y_binary=(test["y_binary"] == "attack").astype(np.int8),
        y_family=test["y_family"],
        family_confidence=np.asarray(
            prediction["family_confidence"], dtype=np.float32
        ),
        unknown=np.asarray(prediction["unknown"], dtype=bool),
        group_ids=test["group_ids"],
        timestamps=test["timestamps"],
    )
    feature_names = list(bundle["preprocessor"].feature_names_)
    return {
        "status": "complete",
        "run_id": run_id,
        "outer_day": day,
        "window_feature_mode": mode,
        "model": cv["selected_binary_model"],
        "threshold": threshold,
        "training_days": training["train_days"],
        "support": {
            "attack": int(support["attack"]),
            "benign": int(support["benign"]),
            "eligible_for_mean": int(support["attack"]) >= 500,
            "outer_rows": len(test["x"]),
        },
        "metrics": {
            name: summary.get(name)
            for name in (
                "recall", "precision", "false_positive_rate", "roc_auc", "pr_auc"
            )
        },
        "recall_at_fpr": recall_at_fpr,
        "scores_file": str(score_path),
        "selected_features": feature_names,
        "importance_audit": _feature_importance(bundle, test, config),
        "source_ip_audit": _source_ip_audit(
            test["group_ids"], test["y_family"]
        ),
        "group_overlap": 0,
        "elapsed_seconds": time.monotonic() - started,
    }


def _aggregate(results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    eligible = [
        row for row in results.values()
        if row.get("status") == "complete"
        and row.get("support", {}).get("attack", 0) >= 500
    ]
    metrics: dict[str, Any] = {}
    for name in (
        "recall", "false_positive_rate", "roc_auc", "pr_auc", "precision"
    ):
        values = [
            row["metrics"].get(name)
            for row in eligible
            if row["metrics"].get(name) is not None
        ]
        metrics[name] = float(np.mean(values)) if values else None
        metrics[f"worst_day_{name}"] = (
            float(np.max(values) if name == "false_positive_rate" else np.min(values))
            if values else None
        )
    return {
        "eligible_days": [row["outer_day"] for row in eligible],
        "excluded_days_under_500_attack_flows": [
            row["outer_day"] for row in results.values()
            if row.get("status") == "complete"
            and row.get("support", {}).get("attack", 0) < 500
        ],
        "mean_and_worst_day": metrics,
    }


def _refresh_permutation_audits(args: argparse.Namespace) -> int:
    root = Path(args.results_dir).resolve()
    summary_path = root / "summary.json"
    if not summary_path.is_file():
        raise FileNotFoundError(f"Missing completed ablation summary: {summary_path}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if summary.get("status") != "complete":
        raise ValueError("Permutation refresh requires a complete ablation run")

    run_info = summary["config"]
    if (
        args.inner_cap != int(run_info["inner_cap"])
        or args.outer_cap != int(run_info["outer_cap"])
    ):
        raise ValueError("Refresh caps must match the completed ablation run")
    config = train._read_config(train.DEFAULT_CONFIG)
    config["max_samples_per_day_family"] = args.inner_cap
    config["max_outer_train_samples_per_day_family"] = args.outer_cap
    config["diagnostic_n_jobs"] = 1
    dataset_dir = train._resolve_dataset_dir(config)
    dataset_manifest = [
        {
            "name": path.name,
            "size": path.stat().st_size,
            "modified_ns": path.stat().st_mtime_ns,
        }
        for path in sorted(dataset_dir.glob("*.csv"))
    ]
    if dataset_manifest != run_info["source_manifest"]:
        raise ValueError("Dataset files changed since the completed ablation")

    log_path = root / (
        f"permutation_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    )
    started = time.monotonic()
    with log_path.open("a", encoding="utf-8", buffering=1) as log:
        log.write(
            f"run_id={summary['run_id']} modes={args.modes} "
            f"scoring=attack_class_roc_auc\n"
        )
        for mode in args.modes:
            if mode not in summary["per_mode"]:
                raise ValueError(f"Mode {mode!r} is absent from the saved run")
            mode_config = {**config, "window_feature_mode": mode}
            cache_dir = train._cache_root(dataset_dir, mode_config)
            for day, saved in summary["per_mode"][mode]["per_day"].items():
                if saved.get("status") != "complete":
                    raise ValueError(f"Cannot refresh incomplete result: {mode}/{day}")
                print(f"{mode} {day}: refreshing permutation audit", flush=True)
                result = _evaluate_day(
                    day, mode, dataset_dir, cache_dir, mode_config,
                    summary["run_id"], lofo_cache_dir=root / "lofo_models",
                )
                for metric in ("recall", "false_positive_rate", "roc_auc", "pr_auc"):
                    prior = saved["metrics"].get(metric)
                    refreshed = result["metrics"].get(metric)
                    if prior is None or refreshed is None:
                        if prior != refreshed:
                            raise ValueError(
                                f"{mode}/{day} changed {metric}: "
                                f"{prior!r} -> {refreshed!r}"
                            )
                    elif not np.isclose(prior, refreshed, rtol=0.0, atol=1e-12):
                        raise ValueError(
                            f"{mode}/{day} changed {metric}: {prior!r} -> {refreshed!r}"
                        )
                if saved["model"] != result["model"]:
                    raise ValueError(
                        f"{mode}/{day} selected model changed: "
                        f"{saved['model']!r} -> {result['model']!r}"
                    )
                saved["importance_audit"] = result["importance_audit"]
                _atomic_json(root / mode / f"{day}.json", saved)
                log.write(
                    f"{mode} {day} refreshed "
                    f"elapsed={result['elapsed_seconds']:.1f}s\n"
                )
                print(
                    f"{mode} {day}: refreshed "
                    f"{result['elapsed_seconds']:.1f}s",
                    flush=True,
                )

        summary["permutation_audit_refresh"] = {
            "version": PERMUTATION_AUDIT_VERSION,
            "elapsed_seconds": time.monotonic() - started,
            "modes": list(args.modes),
            "scoring": (
                "ROC-AUC using estimator.classes_ index for 'attack'"
            ),
            "outer_labels_used_for_selection": False,
            "log": str(log_path),
        }
        _atomic_json(summary_path, summary)
        log.write(
            f"refresh_complete elapsed="
            f"{summary['permutation_audit_refresh']['elapsed_seconds']:.1f}s\n"
        )
    return 0


def _run(args: argparse.Namespace) -> int:
    if args.refresh_permutation:
        return _refresh_permutation_audits(args)
    run_started = time.monotonic()
    config = train._read_config(train.DEFAULT_CONFIG)
    config["max_samples_per_day_family"] = args.inner_cap
    config["max_outer_train_samples_per_day_family"] = args.outer_cap
    config["diagnostic_n_jobs"] = 1
    dataset_dir = train._resolve_dataset_dir(config)
    dataset_files = sorted(dataset_dir.glob("*.csv"))
    source_manifest = [
        {
            "name": path.name,
            "size": path.stat().st_size,
            "modified_ns": path.stat().st_mtime_ns,
        }
        for path in dataset_files
    ]
    run_info = {
        "ablation_version": 2,
        "dataset": str(dataset_dir.resolve()),
        "source_manifest": source_manifest,
        "cache_keys_by_mode": {
            mode: train._cache_key(
                {**config, "window_feature_mode": mode}, dataset_files
            )
            for mode in args.modes
        },
        "inner_cap": args.inner_cap,
        "outer_cap": args.outer_cap,
        "seed": int(config["seed"]),
        "folds": "LeaveOneGroupOut by capture day; flow groups remain indivisible",
        "modes": list(args.modes),
        "permutation_sample_limit": PERMUTATION_SAMPLE_LIMIT,
        "outer_labels_used_for_selection": False,
    }
    run_id = hashlib.sha256(
        json.dumps(run_info, sort_keys=True).encode("utf-8")
    ).hexdigest()
    root = Path(args.results_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    log_path = root / f"ablation_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    results_by_mode: dict[str, dict[str, Any]] = {}
    with log_path.open("a", encoding="utf-8", buffering=1) as log:
        log.write(f"run_id={run_id} config={json.dumps(run_info, sort_keys=True)}\n")
        for mode in args.modes:
            mode_config = {**config, "window_feature_mode": mode}
            cache_dir = train._cache_root(dataset_dir, mode_config)
            if not (cache_dir / "manifest.json").is_file():
                train._prepare_day_cache(dataset_dir, mode_config)
            days = sorted(json.loads(
                (cache_dir / "manifest.json").read_text(encoding="utf-8")
            )["files_by_day"])
            mode_results: dict[str, Any] = {}
            for day in days:
                path = root / mode / f"{day}.json"
                if path.is_file() and not args.force:
                    saved = json.loads(path.read_text(encoding="utf-8"))
                    if saved.get("status") == "complete" and saved.get("run_id") == run_id:
                        mode_results[day] = saved
                        print(f"{mode} {day}: resume-skip", flush=True)
                        continue
                print(f"{mode} {day}: running", flush=True)
                try:
                    result = _evaluate_day(
                        day, mode, dataset_dir, cache_dir, mode_config, run_id,
                        lofo_cache_dir=root / "lofo_models",
                    )
                except Exception as error:
                    result = {
                        "status": "error",
                        "run_id": run_id,
                        "outer_day": day,
                        "window_feature_mode": mode,
                        "error": str(error),
                        "traceback": traceback.format_exc(),
                    }
                _atomic_json(path, result)
                mode_results[day] = result
                log.write(
                    f"{mode} {day} status={result['status']} "
                    f"elapsed={result.get('elapsed_seconds', 0.0):.1f}s\n"
                )
                print(
                    f"{mode} {day}: {result['status']} "
                    f"{result.get('elapsed_seconds', 0.0):.1f}s",
                    flush=True,
                )
            results_by_mode[mode] = mode_results
        summary = {
            "status": (
                "complete"
                if all(
                    row.get("status") == "complete"
                    for mode_rows in results_by_mode.values()
                    for row in mode_rows.values()
                )
                else "incomplete"
            ),
            "run_id": run_id,
            "config": run_info,
            "elapsed_seconds": time.monotonic() - run_started,
            "per_mode": {
                mode: {
                    "per_day": rows,
                    "aggregate": _aggregate(rows),
                }
                for mode, rows in results_by_mode.items()
            },
            "log": str(log_path),
        }
        log.write(
            f"run_complete elapsed={summary['elapsed_seconds']:.1f}s "
            f"status={summary['status']}\n"
        )
        _atomic_json(root / "summary.json", summary)
    return 0 if summary["status"] == "complete" else 1


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run controlled CICIDS window-feature ablations."
    )
    parser.add_argument("--inner-cap", type=int, default=50000)
    parser.add_argument("--outer-cap", type=int, default=100000)
    parser.add_argument("--results-dir", default="results/window_ablation")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--refresh-permutation", action="store_true")
    parser.add_argument(
        "--modes", nargs="+", choices=MODES, default=list(MODES)
    )
    args = parser.parse_args()
    if args.inner_cap < 1 or args.outer_cap < args.inner_cap:
        parser.error("Sample caps must be positive and outer cap >= inner cap")
    return args


if __name__ == "__main__":
    raise SystemExit(_run(_arguments()))
