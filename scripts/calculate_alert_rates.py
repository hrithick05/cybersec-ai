"""Calculate false alerts per hour for both operating points on each day."""

import json
import numpy as np
from pathlib import Path
from collections import Counter

METRICS_PATH = Path(__file__).resolve().parents[1] / "models" / "metrics.json"


def _calculate_alerts_per_hour(
    false_positives: int,
    total_benign: int,
    duration_hours: float,
) -> dict[str, float]:
    """Calculate false alerts per hour."""
    if duration_hours <= 0:
        return {"false_alerts_per_hour": None, "fpr": None}
    fpr = false_positives / total_benign if total_benign > 0 else 0
    alerts_per_hour = false_positives / duration_hours
    return {
        "false_positives": false_positives,
        "total_benign": total_benign,
        "duration_hours": duration_hours,
        "fpr": fpr,
        "false_alerts_per_hour": alerts_per_hour,
    }


def main() -> int:
    with open(METRICS_PATH, encoding="utf-8") as f:
        metrics = json.load(f)

    # Get per-day metrics from Protocol A
    protocol_a = metrics["protocol_a"]["per_day"]

    # Assume 8-hour capture windows (typical for CICIDS2017 working hours)
    # Each capture file represents a working day session
    HOURS_PER_DAY = 8.0

    print("=== False Alerts Per Hour Analysis ===", flush=True)
    print(f"Assumption: {HOURS_PER_DAY} hours per capture day", flush=True)
    print()

    results = {}

    for day, day_metrics in protocol_a.items():
        if day_metrics.get("status") != "complete":
            continue

        binary = day_metrics["binary"]
        confusion = binary["confusion_matrix"]
        # confusion_matrix: [[TN, FP], [FN, TP]]
        tn, fp = confusion[0][0], confusion[0][1]
        total_benign = binary["support"]["benign"]
        fpr = binary["false_positive_rate"]

        alerts = _calculate_alerts_per_hour(fp, total_benign, HOURS_PER_DAY)
        results[day] = alerts

        print(f"{day}:", flush=True)
        print(f"  False positives: {fp}", flush=True)
        print(f"  Total benign: {total_benign}", flush=True)
        print(f"  FPR: {fpr:.4%}", flush=True)
        print(f"  False alerts/hour: {alerts['false_alerts_per_hour']:.2f}", flush=True)
        print()

    # Get operating points from deployment model
    deployment = metrics.get("deployment_model", {})
    operating_points = deployment.get("operating_points", {})

    print("=== Operating Points (Inner OOF Metrics) ===", flush=True)
    if isinstance(operating_points, dict):
        for op_name, op_metrics in operating_points.items():
            if isinstance(op_metrics, dict):
                print(f"{op_name}:", flush=True)
                print(f"  Threshold: {op_metrics.get('threshold')}", flush=True)
                oof_recall = op_metrics.get('oof_recall')
                oof_fpr = op_metrics.get('oof_fpr')
                recall_str = f"{oof_recall:.4%}" if oof_recall is not None else "N/A"
                fpr_str = f"{oof_fpr:.4%}" if oof_fpr is not None else "N/A"
                print(f"  OOF Recall: {recall_str}", flush=True)
                print(f"  OOF FPR: {fpr_str}", flush=True)
                print()
            else:
                print(f"{op_name}: {op_metrics}", flush=True)
    else:
        print(f"Operating points structure: {type(operating_points)}", flush=True)
        print(json.dumps(operating_points, indent=2)[:500], flush=True)

    # Save results
    output_path = Path(__file__).resolve().parents[1] / "results" / "alert_rates.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "hours_per_day_assumption": HOURS_PER_DAY,
                "per_day_alerts": results,
                "operating_points": operating_points,
            },
            f,
            indent=2,
            allow_nan=False,
        )

    print(f"Results saved to {output_path}", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
