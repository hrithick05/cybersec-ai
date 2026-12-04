"""A1 benign-only FPR analysis.

Rebuilds the exact masked target-day label set used by
``scripts/diagnose_cross_day.py::_evaluate_a1_direction`` (Benign + DoS/DDoS
only; unseen-family rows removed from numerator AND denominator), aligns it
with the cached calibrated score arrays, and reports:

* measured benign-only FPR at the source-day-selected threshold (must match
  ``ml_score_metrics.false_positive_rate`` in the A1 JSON);
* benign score quantiles on the target day;
* the oracle threshold that would give 1% benign FPR on the target day and
  the recall achievable there (descriptive only — never used for selection);
* the same-day LODO benign FPR from ``results/outer_<Day>.json`` for the
  source-vs-LODO comparison on identical benign flows.

Output: results/a1_fpr_analysis.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "ai-service"))

import diagnose_cross_day as diag  # noqa: E402
from detector import train  # noqa: E402

DIRECTIONS = (
    ("Wednesday", "Friday", "wednesday_to_friday"),
    ("Friday", "Wednesday", "friday_to_wednesday"),
)


def _masked_test_labels(
    source_day: str,
    target_day: str,
    config: dict,
    dataset_dir: Path,
    cache_dir: Path,
) -> tuple[np.ndarray, np.ndarray, dict]:
    """Reproduce the A1 masked test set labels (Benign + DoS/DDoS)."""
    available = train._load_training_sample(
        dataset_dir,
        target_day,
        config,
        cache_dir,
        sample_cap=int(config["max_samples_per_day_family"]),
    )
    source_indices = np.flatnonzero(available["day_ids"] == source_day)
    training = train._dataset_subset(available, source_indices)
    from collections import Counter

    raw_counts = Counter(training["raw_labels"].tolist())
    rare_labels = {
        label for label, count in raw_counts.items()
        if count < 50 and train.map_family(label) != "Benign"
    }
    holdout = list(train._load_holdout(
        dataset_dir,
        target_day,
        config,
        available["feature_names"],
        available["seen_row_hashes"],
        available["duplicate_counts"],
        rare_labels,
        cache_dir,
    ))
    full_test = diag._make_dataset(holdout, target_day, training)
    seen_family_mask = np.isin(full_test["y_family"], ["Benign", "DoS/DDoS"])
    test = train._dataset_subset(full_test, np.flatnonzero(seen_family_mask))
    return test["y_binary"], test["y_family"], {
        "full_test_rows": int(len(full_test["y_family"])),
        "masked_test_rows": int(len(test["y_family"])),
        "unseen_family_support": {
            str(family): int(np.sum(full_test["y_family"] == family))
            for family in sorted(
                set(full_test["y_family"]) - {"Benign", "DoS/DDoS"}
            )
        },
    }


def _score_quantiles(scores: np.ndarray) -> dict[str, float]:
    return {
        "p50": float(np.quantile(scores, 0.50)),
        "p90": float(np.quantile(scores, 0.90)),
        "p95": float(np.quantile(scores, 0.95)),
        "p99": float(np.quantile(scores, 0.99)),
        "max": float(np.max(scores)),
    }


def _fpr_at(scores: np.ndarray, benign: np.ndarray, threshold: float) -> float:
    return float(np.mean(scores[benign] >= threshold))


def _threshold_for_fpr(
    benign_scores: np.ndarray, target_fpr: float
) -> float:
    descending = np.sort(benign_scores)[::-1]
    allowed = int(np.floor(target_fpr * len(benign_scores)))
    if allowed == 0:
        return float(np.nextafter(descending[0], np.inf))
    return float(np.nextafter(descending[allowed - 1], np.inf))


def analyze_direction(
    source_day: str,
    target_day: str,
    key: str,
    config: dict,
    dataset_dir: Path,
    cache_dir: Path,
    results_dir: Path,
) -> dict:
    a1_path = results_dir / f"diagnose_a1_{key}.json"
    a1 = json.loads(a1_path.read_text(encoding="utf-8"))
    score_cache = a1["score_cache"]["path"]
    scores = np.load(ROOT / score_cache)["calibrated_scores"]

    y_binary, y_family, mask_info = _masked_test_labels(
        source_day, target_day, config, dataset_dir, cache_dir
    )
    if len(scores) != len(y_binary):
        raise ValueError(
            f"Score/label misalignment for {key}: "
            f"{len(scores)} scores vs {len(y_binary)} labels"
        )
    benign = y_binary == "benign"
    attack = y_binary == "attack"
    threshold = float(a1["thresholds"]["ml"])

    benign_scores = scores[benign]
    attack_scores = scores[attack]
    fpr_at_source_threshold = _fpr_at(scores, benign, threshold)
    recall_at_source_threshold = float(np.mean(attack_scores >= threshold))

    oracle_threshold = _threshold_for_fpr(benign_scores, 0.01)
    oracle_recall = float(np.mean(attack_scores >= oracle_threshold))
    oracle_fpr = _fpr_at(scores, benign, oracle_threshold)

    outer_path = results_dir / f"outer_{target_day}.json"
    lodo = {}
    if outer_path.is_file():
        outer = json.loads(outer_path.read_text(encoding="utf-8"))
        binary = outer.get("binary", {})
        lodo = {
            "artifact": str(outer_path),
            "status": outer.get("status"),
            "model": outer.get("selected_binary_model"),
            "threshold": outer.get("threshold"),
            "benign_support": (binary.get("support") or {}).get("benign"),
            "false_positive_rate": binary.get("false_positive_rate"),
            "recall": binary.get("recall"),
            "same_benign_flows": (
                "LODO scores all target-day rows; the benign subset is the "
                "same flows as the A1 masked set (unseen families are attacks)."
            ),
        }

    return {
        "direction": f"{source_day} -> {target_day}",
        "source_day": source_day,
        "target_day": target_day,
        "a1_json": str(a1_path),
        "score_cache": score_cache,
        "model": a1.get("model"),
        "masked_set": mask_info,
        "support": {
            "benign": int(benign.sum()),
            "attack_seen_family": int(attack.sum()),
        },
        "thresholds": {
            "source_day_selected_ml": threshold,
            "oracle_1pct_fpr_on_target_benign": oracle_threshold,
        },
        "at_source_day_threshold": {
            "benign_fpr": fpr_at_source_threshold,
            "attack_recall": recall_at_source_threshold,
            "json_reported_fpr": a1["ml_score_metrics"]["false_positive_rate"],
            "json_fpr_matches_recompute": bool(
                abs(fpr_at_source_threshold
                    - a1["ml_score_metrics"]["false_positive_rate"]) < 1e-9
            ),
        },
        "oracle_on_target_day": {
            "benign_fpr": oracle_fpr,
            "attack_recall": oracle_recall,
            "note": "descriptive only; computed with target-day labels, "
                    "never used for selection",
        },
        "score_distributions": {
            "benign_calibrated": _score_quantiles(benign_scores),
            "attack_calibrated": _score_quantiles(attack_scores),
        },
        "lodo_same_day": lodo,
        "ml_recall_at_1pct_fpr_from_a1_json": a1.get("ml_recall_at_1pct_fpr"),
        "ml_recall_at_5pct_fpr_from_a1_json": a1.get("ml_recall_at_5pct_fpr"),
    }


def main() -> int:
    config = train._read_config(train.DEFAULT_CONFIG)
    dataset_dir = train._resolve_dataset_dir(config)
    cache_dir = train._cache_root(dataset_dir, config, None)
    results_dir = ROOT / "results"
    output = {
        "analysis": "A1 benign-only FPR with unseen-family rows removed",
        "directions": [
            analyze_direction(
                source, target, key, config, dataset_dir, cache_dir,
                results_dir,
            )
            for source, target, key in DIRECTIONS
        ],
    }
    out_path = results_dir / "a1_fpr_analysis.json"
    out_path.write_text(json.dumps(output, indent=2), encoding="utf-8")
    for direction in output["directions"]:
        print(direction["direction"])
        print(
            "  benign FPR @ source threshold:",
            direction["at_source_day_threshold"]["benign_fpr"],
        )
        print(
            "  benign score quantiles:",
            direction["score_distributions"]["benign_calibrated"],
        )
        print(
            "  oracle 1% FPR recall:",
            direction["oracle_on_target_day"]["attack_recall"],
        )
        print("  LODO same-day:", direction["lodo_same_day"].get("false_positive_rate"))
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
