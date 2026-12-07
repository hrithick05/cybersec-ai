"""STEP 1: inner-only threshold policies evaluated on outer days.

Policies are chosen exclusively from each outer fold's inner day-grouped
out-of-fold scores (``results/inner_oof/inner_oof_<day>.npz`` produced by
``scripts/inner_oof_scores.py``) and then applied once to that fold's outer
day scores (``results/outer_scores/outer_scores_<day>.npz``). No outer-day
label or score influences any threshold.

Policies (per outer fold, per FPR target in {1%, 5%}):
  (a) fixed_inner_fpr      — threshold = inner benign-score quantile at
                             1 - target FPR (pooled across inner days).
  (b) worst_day_recall_cap — lowest threshold whose pooled inner FPR is at
                             most the target and whose per-inner-day FPR is
                             at most 2x the target (mirrors the deployed
                             constrained selector, evaluated at both caps).
  (c) day_quantile_mean    — per-inner-day benign quantile thresholds,
                             averaged (mean and median reported).

Usage:
    python scripts/threshold_policies.py \
        [--inner-dir results/inner_oof] [--outer-dir results/outer_scores] \
        [--output results/threshold_policies.json]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
DAYS = ("Friday", "Monday", "Thursday", "Tuesday", "Wednesday")
FPR_TARGETS = (0.01, 0.05)


def _metrics(scores: np.ndarray, truth: np.ndarray, threshold: float) -> dict:
    attack = scores[truth == "attack"]
    benign = scores[truth == "benign"]
    if len(attack) == 0:
        recall = None
    else:
        recall = float(np.mean(attack >= threshold))
    fpr = (
        float(np.mean(benign >= threshold)) if len(benign) else None
    )
    return {"threshold": float(threshold), "recall": recall, "fpr": fpr}


def _quantile_threshold(benign_scores: np.ndarray, fpr: float) -> float:
    """Lowest score threshold keeping at most ``fpr`` benign above it."""
    if len(benign_scores) == 0:
        return float("inf")
    return float(np.quantile(benign_scores, 1.0 - fpr))


def _policy_thresholds(oof: dict, fpr: float) -> dict[str, float]:
    scores = oof["oof_calibrated_scores"]
    truth = oof["oof_truth"]
    days = oof["day_ids"]
    benign = scores[truth == "benign"]
    attack = scores[truth == "attack"]

    # (a) fixed inner FPR target
    fixed = _quantile_threshold(benign, fpr)

    # (b) worst-day recall under an FPR ceiling: scan candidate thresholds
    # (all unique benign scores) and keep the one maximizing the worst
    # inner-day attack recall subject to pooled FPR <= fpr and every
    # inner-day benign FPR <= 2*fpr.
    candidates = np.unique(benign)
    best_threshold = float("inf")
    best_worst = -1.0
    day_list = sorted(set(days.tolist()))
    attack_by_day = {
        d: scores[(days == d) & (truth == "attack")] for d in day_list
    }
    benign_by_day = {
        d: scores[(days == d) & (truth == "benign")] for d in day_list
    }
    # Candidate thresholds: quantiles of benign scores (coarse grid is exact
    # enough for an upper-bound FPR constraint).
    grid = np.quantile(benign, np.linspace(0.80, 1.0, 400))
    for threshold in np.unique(grid):
        pooled_fpr = float(np.mean(benign >= threshold))
        if pooled_fpr > fpr:
            continue
        if any(
            len(b) and float(np.mean(b >= threshold)) > 2 * fpr
            for b in benign_by_day.values()
        ):
            continue
        worst = min(
            (float(np.mean(a >= threshold)) if len(a) else 1.0)
            for a in attack_by_day.values()
        )
        if worst > best_worst or (
            worst == best_worst and threshold < best_threshold
        ):
            best_worst = worst
            best_threshold = float(threshold)
    capped = best_threshold

    # (c) per-day quantile calibration averaged across inner days
    day_thresholds = [
        _quantile_threshold(benign_by_day[d], fpr) for d in day_list
    ]
    day_mean = float(np.mean(day_thresholds))
    day_median = float(np.median(day_thresholds))

    return {
        "fixed_inner_fpr": fixed,
        "worst_day_recall_cap": capped,
        "day_quantile_mean": day_mean,
        "day_quantile_median": day_median,
    }


def _outer_arrays(path: Path) -> tuple[np.ndarray, np.ndarray]:
    data = np.load(path, allow_pickle=True)
    scores = np.asarray(data["scores"], dtype=np.float64)
    y_binary = np.asarray(data["y_binary"])
    truth = np.where(y_binary == 1, "attack", "benign")
    return scores, truth


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inner-dir", type=Path,
                        default=ROOT / "results" / "inner_oof")
    parser.add_argument("--outer-dir", type=Path,
                        default=ROOT / "results" / "outer_scores")
    parser.add_argument("--days", nargs="+", default=list(DAYS))
    parser.add_argument("--output", type=Path,
                        default=ROOT / "results" / "threshold_policies.json")
    args = parser.parse_args(argv)

    report: dict[str, object] = {
        "note": (
            "Thresholds chosen only on inner day-grouped OOF scores; "
            "applied once per outer day. Outer labels never influence "
            "selection. recall_at_fixed_fpr columns are the outer-day "
            "ranking metric (oracle per-day threshold), shown for "
            "reference only."
        ),
        "fpr_targets": list(FPR_TARGETS),
        "per_day": {},
    }
    per_day = report["per_day"]
    assert isinstance(per_day, dict)

    for day in args.days:
        inner_path = args.inner_dir / f"inner_oof_{day}.npz"
        outer_path = args.outer_dir / f"outer_scores_{day}.npz"
        if not inner_path.is_file() or not outer_path.is_file():
            per_day[day] = {"status": "missing_scores",
                            "inner": inner_path.is_file(),
                            "outer": outer_path.is_file()}
            continue
        inner = np.load(inner_path, allow_pickle=True)
        oof = {
            "oof_calibrated_scores": np.asarray(
                inner["oof_calibrated_scores"], dtype=np.float64),
            "oof_truth": np.asarray(inner["oof_truth"]).astype(str),
            "day_ids": np.asarray(inner["day_ids"]).astype(str),
        }
        outer_scores, outer_truth = _outer_arrays(outer_path)
        day_report: dict[str, object] = {
            "selected_binary_model": str(inner["selected_binary_model"]),
            "saved_threshold": float(np.asarray(inner["threshold"])[0]),
            "policies": {},
            "outer_recall_at_fixed_fpr": {},
        }
        policies = day_report["policies"]
        assert isinstance(policies, dict)
        for fpr in FPR_TARGETS:
            thresholds = _policy_thresholds(oof, fpr)
            policies[f"fpr_{fpr}"] = {
                name: _metrics(outer_scores, outer_truth, value)
                for name, value in thresholds.items()
            }
            # Outer-day ranking reference (oracle; not deployable).
            benign = outer_scores[outer_truth == "benign"]
            day_report["outer_recall_at_fixed_fpr"][f"fpr_{fpr}"] = (
                float(np.mean(
                    outer_scores[outer_truth == "attack"]
                    >= np.quantile(benign, 1.0 - fpr)
                ))
                if (outer_truth == "attack").any() else None
            )
        per_day[day] = day_report

    # Aggregate mean/worst across attack days only (Monday is benign-only).
    attack_days = [
        day for day in args.days
        if isinstance(per_day.get(day), dict)
        and per_day[day].get("outer_recall_at_fixed_fpr") is not None
        and any(
            m is not None and m.get("recall") is not None
            for pol_set in per_day[day]["policies"].values()
            for m in pol_set.values()
        )
    ]
    aggregate: dict[str, object] = {}
    for fpr in FPR_TARGETS:
        for policy in ("fixed_inner_fpr", "worst_day_recall_cap",
                       "day_quantile_mean", "day_quantile_median"):
            recalls = []
            fprs = []
            for day in attack_days:
                entry = per_day[day]["policies"][f"fpr_{fpr}"][policy]
                if entry["recall"] is not None:
                    recalls.append(entry["recall"])
                if entry["fpr"] is not None:
                    fprs.append(entry["fpr"])
            aggregate[f"{policy}@fpr{fpr}"] = {
                "mean_recall": float(np.mean(recalls)) if recalls else None,
                "worst_day_recall": float(np.min(recalls)) if recalls else None,
                "mean_fpr": float(np.mean(fprs)) if fprs else None,
                "worst_day_fpr": float(np.max(fprs)) if fprs else None,
                "days": attack_days,
            }
    report["aggregate"] = aggregate

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"output": str(args.output),
                      "aggregate": aggregate}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
