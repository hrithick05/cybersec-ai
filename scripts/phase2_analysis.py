"""Phase 2 robustness analysis over dumped per-row outer-day scores.

Inputs (all produced by train.py / validate_window_ablation.py):
  results/outer_scores/outer_scores_<Day>.npz      (main LODO run)
  results/window_ablation/scores/<mode>_<Day>.npz  (ablation run)

Everything here is exploratory: the five capture days were seen during
development, so no result is a pristine held-out estimate.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
DAYS = ["Friday", "Monday", "Thursday", "Tuesday", "Wednesday"]


def _load_npz(path: Path) -> dict[str, np.ndarray]:
    with np.load(path, allow_pickle=False) as data:
        return {key: data[key] for key in data.files}


def _outer_threshold(day: str) -> float | None:
    path = RESULTS / f"outer_{day}.json"
    if not path.is_file():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    threshold = payload.get("threshold")
    return float(threshold) if threshold is not None else None


def _outer_training_families(day: str) -> set[str]:
    path = RESULTS / f"outer_{day}.json"
    if not path.is_file():
        return set()
    payload = json.loads(path.read_text(encoding="utf-8"))
    return set(payload.get("family_scored_labels") or [])


def _metrics_at(scores: np.ndarray, truth: np.ndarray, threshold: float) -> dict[str, float | None]:
    attack = truth == 1
    benign = truth == 0
    predicted = scores >= threshold
    tp = int(np.sum(predicted & attack))
    fp = int(np.sum(predicted & benign))
    fn = int(np.sum(~predicted & attack))
    tn = int(np.sum(~predicted & benign))
    return {
        "recall": tp / (tp + fn) if tp + fn else None,
        "precision": tp / (tp + fp) if tp + fp else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
        "threshold": float(threshold),
    }


def _quantile(scores: np.ndarray, truth: np.ndarray, q: float) -> float:
    return float(np.quantile(scores[truth == 0], q))


def analyze_main_scores() -> dict[str, Any]:
    """Per-day recall/FPR from raw outer scores under three threshold
    policies, plus open-set family-confidence analysis."""
    per_day: dict[str, Any] = {}
    benign_scores_by_day: dict[str, np.ndarray] = {}
    ablation_scores = RESULTS / "window_ablation" / "scores"
    for day in DAYS:
        path = RESULTS / "outer_scores" / f"outer_scores_{day}.npz"
        if not path.is_file():
            # The `full` ablation mode runs the identical pipeline (same
            # caps, folds, seed, window_feature_mode=full), so its score
            # dump is equivalent to the main-run dump.
            fallback = ablation_scores / f"full_{day}.npz"
            path = fallback if fallback.is_file() else path
        if not path.is_file():
            continue
        data = _load_npz(path)
        scores = data["scores"].astype(float)
        truth = data["y_binary"].astype(int)
        benign_scores_by_day[day] = scores[truth == 0]
        fold_threshold = _outer_threshold(day)
        entry: dict[str, Any] = {"n_rows": int(len(scores))}
        # recall at fixed FPR targets, from raw scores
        for target in (0.01, 0.05):
            benign = scores[truth == 0]
            attack = scores[truth == 1]
            if len(benign) and len(attack):
                thr = float(np.quantile(benign, 1.0 - target))
                entry[f"recall_at_fpr_{target}"] = float(np.mean(attack >= thr))
        if fold_threshold is not None:
            entry["fold_threshold_policy"] = _metrics_at(scores, truth, fold_threshold)
        per_day[day] = {"scores": scores, "truth": truth, "data": data, "entry": entry}

    # Threshold transfer policies. All thresholds are derived without using
    # the evaluated day's attack labels; benign-reference uses only benign
    # scores from the *other* four days (held-in relative to the day).
    policies: dict[str, dict[str, Any]] = {}
    fpr_target = 0.01
    for policy in ("fold_threshold", "benign_reference", "label_free_quantile"):
        day_rows = {}
        for day, bundle_ in per_day.items():
            scores, truth = bundle_["scores"], bundle_["truth"]
            if policy == "fold_threshold":
                thr = _outer_threshold(day)
                if thr is None:
                    continue
            elif policy == "benign_reference":
                reference = np.concatenate([
                    benign_scores_by_day[other]
                    for other in benign_scores_by_day
                    if other != day
                ])
                thr = float(np.quantile(reference, 1.0 - fpr_target))
            else:
                thr = float(np.quantile(scores, 1.0 - fpr_target))
            day_rows[day] = _metrics_at(scores, truth, thr)
        policies[policy] = {"threshold_rule": {
            "fold_threshold": "per-day threshold fitted on inner day-grouped CV (training folds only)",
            "benign_reference": f"{1 - fpr_target:.0%} percentile of pooled benign scores from the other four days",
            "label_free_quantile": f"{1 - fpr_target:.0%} percentile of all scores on the evaluated day (no labels)",
        }[policy], "per_day": day_rows}

    # Open-set: family-confidence AUROC separating seen- vs unseen-family
    # attacks, and UNKNOWN rates at the calibrated threshold.
    open_set: dict[str, Any] = {}
    for day, bundle_ in per_day.items():
        data = bundle_["data"]
        truth = bundle_["truth"]
        attack_mask = truth == 1
        if not attack_mask.any():
            continue
        families = data["y_family"]
        seen_families = _outer_training_families(day)
        seen_mask = attack_mask & np.isin(families, list(seen_families))
        unseen_mask = attack_mask & ~np.isin(families, list(seen_families))
        confidence = data["family_confidence"].astype(float)
        unknown = data["unknown"].astype(bool)
        entry: dict[str, Any] = {
            "seen_attack_rows": int(seen_mask.sum()),
            "unseen_attack_rows": int(unseen_mask.sum()),
        }
        if seen_mask.sum() and unseen_mask.sum():
            labels = np.concatenate([
                np.ones(int(seen_mask.sum())), np.zeros(int(unseen_mask.sum()))
            ])
            values = np.concatenate([
                confidence[seen_mask], confidence[unseen_mask]
            ])
            entry["auroc_seen_vs_unseen_by_confidence"] = float(
                roc_auc_score(labels, values)
            )
        if seen_mask.any():
            entry["unknown_rate_seen"] = float(unknown[seen_mask].mean())
        if unseen_mask.any():
            entry["unknown_rate_unseen"] = float(unknown[unseen_mask].mean())
        open_set[day] = entry

    return {
        "exploratory": True,
        "note": (
            "Five development days; thresholds policies compared post-hoc. "
            "Policy choice must come from inner validation, not these numbers."
        ),
        "per_day_score_summary": {
            day: {k: v for k, v in bundle_["entry"].items()}
            for day, bundle_ in per_day.items()
        },
        "threshold_transfer": policies,
        "open_set": open_set,
    }


def analyze_ablation_scores() -> dict[str, Any]:
    """Per-mode per-day recall@FPR from ablation score dumps, plus the
    score-max ensemble of full and ratios_only."""
    score_dir = RESULTS / "window_ablation" / "scores"
    modes: dict[str, dict[str, dict[str, Any]]] = {}
    raw: dict[str, dict[str, dict[str, np.ndarray]]] = {}
    if not score_dir.is_dir():
        return {"status": "missing_score_dumps", "score_dir": str(score_dir)}
    for path in sorted(score_dir.glob("*.npz")):
        mode, day = path.stem.rsplit("_", 1)
        data = _load_npz(path)
        raw.setdefault(mode, {})[day] = data
        scores = data["scores"].astype(float)
        truth = data["y_binary"].astype(int) == 1
        benign = scores[~truth]
        attack = scores[truth]
        row: dict[str, Any] = {"n_rows": int(len(scores))}
        for target in (0.01, 0.05):
            if len(benign) and len(attack):
                thr = float(np.quantile(benign, 1.0 - target))
                row[f"recall_at_fpr_{target}"] = float(np.mean(attack >= thr))
        modes.setdefault(mode, {})[day] = row

    # Ensemble: elementwise max of calibrated full and ratios_only scores.
    # Rows align because both modes score the same deterministic holdout.
    ensemble: dict[str, Any] = {}
    for day in DAYS:
        full = raw.get("full", {}).get(day)
        ratios = raw.get("ratios_only", {}).get(day)
        if full is None or ratios is None:
            continue
        if len(full["scores"]) != len(ratios["scores"]):
            ensemble[day] = {"status": "row_mismatch", "full": int(len(full["scores"])),
                             "ratios_only": int(len(ratios["scores"]))}
            continue
        scores = np.maximum(
            full["scores"].astype(float), ratios["scores"].astype(float)
        )
        truth = full["y_binary"].astype(int) == 1
        benign, attack = scores[~truth], scores[truth]
        row: dict[str, Any] = {"n_rows": int(len(scores)), "combination": "max"}
        for target in (0.01, 0.05):
            thr = float(np.quantile(benign, 1.0 - target))
            row[f"recall_at_fpr_{target}"] = float(np.mean(attack >= thr))
        ensemble[day] = row
    modes["ensemble_max_full_ratios_only"] = ensemble
    return {
        "exploratory": True,
        "score_dir": str(score_dir),
        "per_mode_per_day": modes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=RESULTS / "phase2_robustness.json")
    args = parser.parse_args(argv)
    payload = {
        "schema_version": 1,
        "main_lodo_scores": analyze_main_scores(),
        "ablation_scores": analyze_ablation_scores(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps({"output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
