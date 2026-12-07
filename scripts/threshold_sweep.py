from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ai-service"))
from detector import train

DEFAULT_SCORES_DIR = Path("results/window_ablation/scores")
DEFAULT_RESULTS_DIR = Path("results/window_ablation")
DEFAULT_OUTPUT = Path("results/threshold_sweep.json")
DEFAULT_MODE = "full"
DEFAULT_DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday")
ELIGIBLE_ATTACK_SUPPORT = 500


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    temporary.replace(path)


def _parse_score_path(path: Path) -> tuple[str, str]:
    mode, day = path.stem.rsplit("_", 1)
    return mode, day


def _load_scores(
    scores_dir: Path,
    mode: str | None,
) -> tuple[dict[str, np.ndarray], list[str]]:
    if not scores_dir.is_dir():
        raise FileNotFoundError(f"Missing score directory: {scores_dir}")
    paths = sorted(scores_dir.glob("*.npz"))
    selected: list[tuple[str, Path]] = []
    for path in paths:
        file_mode, day = _parse_score_path(path)
        if mode is not None and file_mode != mode:
            continue
        selected.append((day, path))
    if not selected:
        raise ValueError(f"No score files found in {scores_dir} for mode={mode!r}")

    scores_parts: list[np.ndarray] = []
    truth_parts: list[np.ndarray] = []
    day_parts: list[np.ndarray] = []
    days: list[str] = []
    for day, path in selected:
        data = np.load(path, allow_pickle=False)
        scores = np.asarray(data["scores"], dtype=np.float64)
        labels = np.asarray(data["y_binary"], dtype=np.int8)
        truth = np.where(labels == 1, "attack", "benign").astype(object)
        scores_parts.append(scores)
        truth_parts.append(truth)
        day_parts.append(np.full(len(scores), day, dtype=object))
        days.append(day)
    return {
        "scores": np.concatenate(scores_parts),
        "truth": np.concatenate(truth_parts),
        "day_ids": np.concatenate(day_parts),
    }, days


def _day_indices(day_ids: np.ndarray, days: list[str]) -> dict[str, np.ndarray]:
    return {
        day: np.flatnonzero(day_ids == day)
        for day in days
    }


def _metrics_for_day(
    scores: np.ndarray,
    truth: np.ndarray,
    indices: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    day_scores = scores[indices]
    day_truth = truth[indices]
    predicted_attack = day_scores >= threshold
    attack = day_truth == "attack"
    benign = day_truth == "benign"
    tp = int(np.count_nonzero(predicted_attack & attack))
    fp = int(np.count_nonzero(predicted_attack & benign))
    attack_support = int(np.count_nonzero(attack))
    benign_support = int(np.count_nonzero(benign))
    return {
        "attack_support": attack_support,
        "benign_support": benign_support,
        "true_positives": tp,
        "false_positives": fp,
        "recall": (tp / attack_support) if attack_support else None,
        "precision": (tp / (tp + fp)) if (tp + fp) else None,
        "false_positive_rate": (fp / benign_support) if benign_support else None,
    }


def _aggregate(per_day: dict[str, dict[str, Any]]) -> dict[str, Any]:
    attack_days = [
        day for day, row in per_day.items() if row["attack_support"] > 0
    ]
    eligible_days = [
        day for day in attack_days
        if per_day[day]["attack_support"] >= ELIGIBLE_ATTACK_SUPPORT
    ]
    benign_days = [
        day for day, row in per_day.items() if row["benign_support"] > 0
    ]
    recalls = [per_day[day]["recall"] for day in attack_days]
    eligible_recalls = [per_day[day]["recall"] for day in eligible_days]
    fprs = [per_day[day]["false_positive_rate"] for day in benign_days]
    total_attack = sum(per_day[day]["attack_support"] for day in per_day)
    total_benign = sum(per_day[day]["benign_support"] for day in per_day)
    total_tp = sum(per_day[day]["true_positives"] for day in per_day)
    total_fp = sum(per_day[day]["false_positives"] for day in per_day)
    return {
        "attack_days": attack_days,
        "eligible_mean_days": eligible_days,
        "mean_recall": float(np.mean(recalls)) if recalls else None,
        "worst_day_recall": float(np.min(recalls)) if recalls else None,
        "eligible_mean_recall": (
            float(np.mean(eligible_recalls)) if eligible_recalls else None
        ),
        "mean_false_positive_rate": float(np.mean(fprs)) if fprs else None,
        "worst_day_false_positive_rate": float(np.max(fprs)) if fprs else None,
        "pooled_recall": (total_tp / total_attack) if total_attack else None,
        "pooled_false_positive_rate": (
            total_fp / total_benign if total_benign else None
        ),
        "pooled_precision": (
            total_tp / (total_tp + total_fp) if (total_tp + total_fp) else None
        ),
    }


def _evaluate_threshold_map(
    scores: np.ndarray,
    truth: np.ndarray,
    indices_by_day: dict[str, np.ndarray],
    thresholds: dict[str, float],
) -> dict[str, Any]:
    per_day = {
        day: _metrics_for_day(scores, truth, indices, thresholds[day])
        for day, indices in indices_by_day.items()
        if day in thresholds
    }
    return {
        "per_day": per_day,
        "aggregate": _aggregate(per_day),
    }


def _constant_threshold_map(days: list[str], threshold: float) -> dict[str, float]:
    return {day: float(threshold) for day in days}


def _selection_config(
    base_config: dict[str, Any],
    fpr: float,
    max_group_fpr: float | None,
) -> dict[str, Any]:
    config = dict(base_config)
    config["max_false_positive_rate"] = float(fpr)
    config["threshold_objective"] = "worst_day_recall"
    config["threshold_max_group_fpr"] = (
        float(max_group_fpr) if max_group_fpr is not None else float(fpr)
    )
    return config


def _saved_thresholds(
    results_dir: Path,
    days: list[str],
    mode: str | None,
) -> dict[str, float]:
    thresholds: dict[str, float] = {}
    for day in days:
        candidates = (
            [results_dir / mode / f"{day}.json"]
            if mode is not None
            else sorted(results_dir.glob(f"*/{day}.json"))
        )
        for path in candidates:
            if not path.is_file():
                continue
            payload = json.loads(path.read_text(encoding="utf-8"))
            threshold = payload.get("threshold")
            if threshold is not None:
                thresholds[day] = float(threshold)
            break
    return thresholds


def _run_policy(
    name: str,
    scores: np.ndarray,
    truth: np.ndarray,
    day_ids: np.ndarray,
    indices_by_day: dict[str, np.ndarray],
    days: list[str],
    threshold_map: dict[str, float],
    selection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    evaluated = _evaluate_threshold_map(scores, truth, indices_by_day, threshold_map)
    return {
        "policy": name,
        "thresholds": {day: float(value) for day, value in threshold_map.items()},
        "selection": selection,
        **evaluated,
    }


def _sweep_fpr(
    fpr: float,
    scores: np.ndarray,
    truth: np.ndarray,
    day_ids: np.ndarray,
    indices_by_day: dict[str, np.ndarray],
    days: list[str],
    base_config: dict[str, Any],
    max_group_fpr: float | None,
    saved_thresholds: dict[str, float],
) -> dict[str, Any]:
    config = _selection_config(base_config, fpr, max_group_fpr)
    policies: dict[str, Any] = {}

    saved_map = {
        day: threshold for day, threshold in saved_thresholds.items()
        if day in indices_by_day
    }
    if saved_map:
        policies["saved_thresholds"] = _run_policy(
            "saved_thresholds",
            scores,
            truth,
            day_ids,
            indices_by_day,
            days,
            saved_map,
            {"source": "results/window_ablation/<mode>/<Day>.json"},
        )

    _, pooled_selection = train._select_threshold(
        scores, truth, day_ids, config
    )
    pooled_threshold = float(pooled_selection["threshold"])
    policies["pooled_outer_day_oracle"] = _run_policy(
        "pooled_outer_day_oracle",
        scores,
        truth,
        day_ids,
        indices_by_day,
        days,
        _constant_threshold_map(days, pooled_threshold),
        pooled_selection,
    )

    monday = "Monday"
    if monday in indices_by_day:
        monday_indices = indices_by_day[monday]
        monday_benign = np.sort(scores[monday_indices][truth[monday_indices] == "benign"])
        monday_threshold = train._min_feasible_threshold(monday_benign, fpr)
        policies["monday_benign_reference"] = _run_policy(
            "monday_benign_reference",
            scores,
            truth,
            day_ids,
            indices_by_day,
            days,
            _constant_threshold_map(days, monday_threshold),
            {
                "reference_day": monday,
                "reference_benign_rows": int(len(monday_benign)),
                "max_false_positive_rate": fpr,
            },
        )

    per_day_thresholds: dict[str, float] = {}
    per_day_selections: dict[str, Any] = {}
    for day in days:
        indices = indices_by_day[day]
        benign = np.sort(scores[indices][truth[indices] == "benign"])
        per_day_thresholds[day] = train._min_feasible_threshold(benign, fpr)
        per_day_selections[day] = {
            "benign_rows": int(len(benign)),
            "max_false_positive_rate": fpr,
        }
    policies["per_day_benign_oracle"] = _run_policy(
        "per_day_benign_oracle",
        scores,
        truth,
        day_ids,
        indices_by_day,
        days,
        per_day_thresholds,
        {
            "diagnostic": "one threshold per outer day chosen from that day's benign scores",
            "days": per_day_selections,
        },
    )

    transfer_per_day: dict[str, dict[str, Any]] = {}
    for target in days:
        source_mask = day_ids != target
        if not np.any(source_mask):
            continue
        _, selection = train._select_threshold(
            scores[source_mask],
            truth[source_mask],
            day_ids[source_mask],
            config,
        )
        threshold = float(selection["threshold"])
        indices = indices_by_day[target]
        metrics = _metrics_for_day(scores, truth, indices, threshold)
        transfer_per_day[target] = {
            "threshold": threshold,
            "selection": selection,
            "metrics": metrics,
        }
    transfer_aggregate = _aggregate(
        {day: row["metrics"] for day, row in transfer_per_day.items()}
    )
    policies["leave_one_day_out_threshold_transfer"] = {
        "policy": "leave_one_day_out_threshold_transfer",
        "diagnostic": (
            "threshold selected on other cached outer-day scores; outer labels "
            "are used diagnostically, not as a deployable policy"
        ),
        "per_day": transfer_per_day,
        "aggregate": transfer_aggregate,
    }

    return {"fpr_target": float(fpr), "policies": policies}


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate threshold policies on cached outer-day detector scores. "
            "Oracle/pooled policies use outer-day labels diagnostically only."
        )
    )
    parser.add_argument("--scores-dir", type=Path, default=DEFAULT_SCORES_DIR)
    parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--mode", default=DEFAULT_MODE)
    parser.add_argument(
        "--all-modes",
        action="store_true",
        help="Load every mode_* score file instead of --mode only",
    )
    parser.add_argument(
        "--fpr-targets",
        type=float,
        nargs="+",
        default=[0.01, 0.02, 0.05, 0.10],
    )
    parser.add_argument(
        "--max-group-fpr",
        type=float,
        default=None,
        help="Per-day FPR cap for constrained threshold selection; defaults to each FPR target",
    )
    parser.add_argument(
        "--expected-days",
        nargs="+",
        default=list(DEFAULT_DAYS),
    )
    args = parser.parse_args()

    mode = None if args.all_modes else args.mode
    loaded, days = _load_scores(args.scores_dir, mode)
    scores = loaded["scores"]
    truth = loaded["truth"]
    day_ids = loaded["day_ids"]
    indices_by_day = _day_indices(day_ids, days)
    saved_thresholds = _saved_thresholds(args.results_dir, days, mode)
    base_config = train._read_config(train.DEFAULT_CONFIG)

    fpr_results = [
        _sweep_fpr(
            float(fpr),
            scores,
            truth,
            day_ids,
            indices_by_day,
            days,
            base_config,
            args.max_group_fpr,
            saved_thresholds,
        )
        for fpr in args.fpr_targets
    ]

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scores_dir": str(args.scores_dir),
        "results_dir": str(args.results_dir),
        "mode": mode if mode is not None else "all",
        "days_with_scores": days,
        "missing_expected_days": [
            day for day in args.expected_days if day not in days
        ],
        "eligible_attack_support": ELIGIBLE_ATTACK_SUPPORT,
        "outer_labels_used_for_selection": True,
        "deployable": False,
        "note": (
            "Pooled/per-day oracle and saved-threshold rows are diagnostic. "
            "Only inner-OOF threshold selection is deployable; these scores "
            "estimate threshold-transfer headroom on cached outer-day models."
        ),
        "fpr_targets": [float(fpr) for fpr in args.fpr_targets],
        "results": fpr_results,
    }
    _atomic_json(args.output, payload)

    for result in fpr_results:
        print(f"FPR target {result['fpr_target']:.2%}")
        for name, policy in result["policies"].items():
            aggregate = policy.get("aggregate")
            if aggregate is None:
                continue
            mean_recall = aggregate.get("mean_recall")
            worst_recall = aggregate.get("worst_day_recall")
            mean_fpr = aggregate.get("mean_false_positive_rate")
            worst_fpr = aggregate.get("worst_day_false_positive_rate")
            fmt = lambda value: "None" if value is None else f"{value:.4f}"
            print(
                f"  {name}: mean_recall={fmt(mean_recall)} "
                f"worst_recall={fmt(worst_recall)} "
                f"mean_fpr={fmt(mean_fpr)} worst_fpr={fmt(worst_fpr)}"
            )
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
