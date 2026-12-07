"""Compute recall at different FPR thresholds from existing ablation score files."""

import json
import numpy as np
from pathlib import Path
from typing import Any

SCORES_DIR = Path(__file__).resolve().parents[1] / "results" / "window_ablation" / "scores"
RESULTS_DIR = Path(__file__).resolve().parents[1] / "results" / "window_ablation"

MODES = ["full", "none", "ratios_only"]
DAYS = ["Tuesday", "Thursday"]


def _recall_at_fpr(
    scores: np.ndarray,
    truth: np.ndarray,
    target_fpr: float,
) -> float | None:
    """Calculate recall at a specific FPR threshold."""
    benign = scores[truth == 0]  # 0 = benign (converted from boolean)
    attack = scores[truth == 1]  # 1 = attack
    if len(benign) == 0 or len(attack) == 0:
        return None
    threshold = float(np.quantile(benign, 1.0 - target_fpr))
    return float(np.mean(attack >= threshold))


def main() -> int:
    results: dict[str, dict[str, Any]] = {}

    for mode in MODES:
        for day in DAYS:
            # Load existing result JSON
            result_path = RESULTS_DIR / mode / f"{day}.json"
            if not result_path.exists():
                print(f"Skipping {mode}/{day} - no result file", flush=True)
                continue

            with open(result_path, encoding="utf-8") as f:
                result_data = json.load(f)

            # Load score file
            score_path = SCORES_DIR / f"{mode}_{day}.npz"
            if not score_path.exists():
                print(f"Skipping {mode}/{day} - no score file", flush=True)
                continue

            scores_data = np.load(score_path)
            scores = scores_data["scores"].astype(np.float32)
            y_binary = scores_data["y_binary"].astype(np.int8)  # 0=benign, 1=attack

            # Compute recall at different FPR thresholds
            recall_at_1pct = _recall_at_fpr(scores, y_binary, 0.01)
            recall_at_5pct = _recall_at_fpr(scores, y_binary, 0.05)

            # Get deployed threshold metrics
            threshold = result_data.get("threshold")
            if threshold is not None:
                predicted = (scores >= threshold).astype(int)
                tp = ((predicted == 1) & (y_binary == 1)).sum()
                fn = ((predicted == 0) & (y_binary == 1)).sum()
                recall_at_threshold = tp / (tp + fn) if (tp + fn) > 0 else None
            else:
                recall_at_threshold = None

            results[f"{day}_{mode}"] = {
                "day": day,
                "mode": mode,
                "threshold": threshold,
                "recall_at_threshold": recall_at_threshold,
                "recall_at_1pct_fpr": recall_at_1pct,
                "recall_at_5pct_fpr": recall_at_5pct,
                "roc_auc": result_data["metrics"].get("roc_auc"),
                "fpr_at_threshold": result_data["metrics"].get("false_positive_rate"),
                "precision": result_data["metrics"].get("precision"),
                "support": result_data["support"],
            }

            recall_thr_str = f"{recall_at_threshold:.4f}" if recall_at_threshold is not None else "N/A"
            recall_1pct_str = f"{recall_at_1pct:.4f}" if recall_at_1pct is not None else "N/A"
            recall_5pct_str = f"{recall_at_5pct:.4f}" if recall_at_5pct is not None else "N/A"
            roc_auc_str = f"{result_data['metrics'].get('roc_auc'):.4f}" if result_data['metrics'].get('roc_auc') is not None else "N/A"
            fpr_str = f"{result_data['metrics'].get('false_positive_rate'):.4f}" if result_data['metrics'].get('false_positive_rate') is not None else "N/A"

            print(
                f"{day}/{mode}: "
                f"recall@thr={recall_thr_str}, "
                f"recall@1%={recall_1pct_str}, "
                f"recall@5%={recall_5pct_str}, "
                f"roc_auc={roc_auc_str}, "
                f"fpr@thr={fpr_str}",
                flush=True,
            )

    # Save results
    output_path = (
        Path(__file__).resolve().parents[1] / "results" / "ablation_metrics.json"
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, allow_nan=False)

    print(f"\nResults saved to {output_path}", flush=True)

    # Print summary table
    print("\n" + "=" * 130, flush=True)
    print(
        f"{'Day':<10} {'Mode':<15} {'Recall@Thr':<12} {'Recall@1%FPR':<14} {'Recall@5%FPR':<14} {'ROC-AUC':<10} {'FPR@Thr':<10} {'Precision':<10}",
        flush=True,
    )
    print("=" * 130, flush=True)
    for day in DAYS:
        for mode in MODES:
            key = f"{day}_{mode}"
            result = results.get(key, {})
            if not result:
                continue

            recall_thr_str = f"{result['recall_at_threshold']:.4f}" if result['recall_at_threshold'] is not None else "N/A"
            recall_1pct_str = f"{result['recall_at_1pct_fpr']:.4f}" if result['recall_at_1pct_fpr'] is not None else "N/A"
            recall_5pct_str = f"{result['recall_at_5pct_fpr']:.4f}" if result['recall_at_5pct_fpr'] is not None else "N/A"
            roc_auc_str = f"{result['roc_auc']:.4f}" if result['roc_auc'] is not None else "N/A"
            fpr_str = f"{result['fpr_at_threshold']:.4f}" if result['fpr_at_threshold'] is not None else "N/A"
            prec_str = f"{result['precision']:.4f}" if result['precision'] is not None else "N/A"

            print(
                f"{day:<10} {mode:<15} "
                f"{recall_thr_str:<12} "
                f"{recall_1pct_str:<14} "
                f"{recall_5pct_str:<14} "
                f"{roc_auc_str:<10} "
                f"{fpr_str:<10} "
                f"{prec_str:<10}",
                flush=True,
            )
    print("=" * 130, flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
