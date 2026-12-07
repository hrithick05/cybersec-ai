"""Tuesday audit: destination concentration and benign traffic analysis.

This is an EXPLORATORY analysis - not production-ready.
"""

import json
import numpy as np
from pathlib import Path
from collections import Counter
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ai-service"))
from detector import train

SCORES_DIR = Path(__file__).resolve().parents[1] / "results" / "window_ablation" / "scores"


def _destination_concentration_analysis(
    group_ids: np.ndarray,
    y_family: np.ndarray,
    y_binary: np.ndarray,
) -> dict[str, any]:
    """Analyze destination IP concentration for Tuesday attacks."""
    # Extract destination IPs from group_ids (format: timestamp|source_ip|dest_ip|port)
    dest_ips = []
    for group_id in group_ids:
        parts = str(group_id).split("|")
        if len(parts) >= 3:
            dest_ips.append(parts[2])
        else:
            dest_ips.append("unknown")

    dest_ips = np.array(dest_ips)

    # Analyze attack flows
    attack_mask = y_binary == "attack"
    attack_dest_ips = dest_ips[attack_mask]
    attack_families = y_family[attack_mask]

    # Count flows per destination
    dest_counts = Counter(attack_dest_ips)
    total_attack_flows = len(attack_dest_ips)

    # Find dominant destination
    if dest_counts:
        top_dest, top_count = dest_counts.most_common(1)[0]
        top_fraction = top_count / total_attack_flows
    else:
        top_dest = None
        top_count = 0
        top_fraction = 0.0

    # Count distinct destinations
    distinct_dests = len(dest_counts)

    return {
        "total_attack_flows": int(total_attack_flows),
        "distinct_destinations": distinct_dests,
        "dominant_destination": top_dest,
        "dominant_destination_flows": int(top_count),
        "dominant_destination_fraction": float(top_fraction),
        "destination_distribution": [
            {"dest": dest, "count": count, "fraction": count / total_attack_flows}
            for dest, count in dest_counts.most_common(10)
        ],
    }


def _benign_destination_overlap(
    group_ids: np.ndarray,
    y_family: np.ndarray,
    y_binary: np.ndarray,
) -> dict[str, any]:
    """Check if attack destinations receive benign traffic at similar rates."""
    dest_ips = []
    for group_id in group_ids:
        parts = str(group_id).split("|")
        if len(parts) >= 3:
            dest_ips.append(parts[2])
        else:
            dest_ips.append("unknown")

    dest_ips = np.array(dest_ips)

    # Get attack destinations
    attack_mask = y_binary == "attack"
    attack_dests = set(dest_ips[attack_mask])

    # Get benign destinations
    benign_mask = y_binary == "benign"
    benign_dests = set(dest_ips[benign_mask])

    # Overlap
    overlap = attack_dests & benign_dests
    attack_only = attack_dests - benign_dests

    return {
        "attack_destinations": len(attack_dests),
        "benign_destinations": len(benign_dests),
        "overlapping_destinations": len(overlap),
        "attack_only_destinations": len(attack_only),
        "overlap_fraction": len(overlap) / len(attack_dests) if attack_dests else 0.0,
    }


def main() -> int:
    # Load Tuesday full model result
    result_path = (
        Path(__file__).resolve().parents[1]
        / "results"
        / "window_ablation"
        / "full"
        / "Tuesday.json"
    )

    if not result_path.exists():
        print("ERROR: Tuesday full result not found", flush=True)
        return 1

    with open(result_path, encoding="utf-8") as f:
        result = json.load(f)

    # Load score file if available
    score_path = SCORES_DIR / "full_Tuesday.npz"
    if score_path.exists():
        scores_data = np.load(score_path)
        group_ids = scores_data["group_ids"]
        y_family = scores_data["y_family"]
        y_binary = np.where(scores_data["y_binary"] == 1, "attack", "benign")

        print("=== EXPLORATORY ANALYSIS - Tuesday Destination Audit ===", flush=True)

        # Destination concentration
        dest_analysis = _destination_concentration_analysis(group_ids, y_family, y_binary)
        print("\nDestination Concentration:", flush=True)
        print(f"  Total attack flows: {dest_analysis['total_attack_flows']}", flush=True)
        print(f"  Distinct destinations: {dest_analysis['distinct_destinations']}", flush=True)
        print(f"  Dominant destination: {dest_analysis['dominant_destination']}", flush=True)
        print(f"  Dominant destination flows: {dest_analysis['dominant_destination_flows']}", flush=True)
        print(f"  Dominant destination fraction: {dest_analysis['dominant_destination_fraction']:.4f}", flush=True)
        print("\nTop 10 destinations:", flush=True)
        for item in dest_analysis["destination_distribution"]:
            print(f"  {item['dest']}: {item['count']} flows ({item['fraction']:.4f})", flush=True)

        # Benign overlap
        overlap_analysis = _benign_destination_overlap(group_ids, y_family, y_binary)
        print("\nBenign Destination Overlap:", flush=True)
        print(f"  Attack destinations: {overlap_analysis['attack_destinations']}", flush=True)
        print(f"  Benign destinations: {overlap_analysis['benign_destinations']}", flush=True)
        print(f"  Overlapping destinations: {overlap_analysis['overlapping_destinations']}", flush=True)
        print(f"  Attack-only destinations: {overlap_analysis['attack_only_destinations']}", flush=True)
        print(f"  Overlap fraction: {overlap_analysis['overlap_fraction']:.4f}", flush=True)

        # Permutation importance from existing result
        print("\nPermutation Importance (from existing result):", flush=True)
        perm_importance = result.get("importance_audit", {}).get("window_permutation_importance", [])
        for item in perm_importance[:10]:
            if item.get("mean_roc_auc_drop") is not None:
                print(f"  {item['feature']}: -{item['mean_roc_auc_drop']:.4f} ROC-AUC", flush=True)

        # Save results
        audit_result = {
            "status": "complete",
            "exploratory": True,
            "destination_concentration": dest_analysis,
            "benign_overlap": overlap_analysis,
            "permutation_importance_top": perm_importance[:10],
        }

        output_path = (
            Path(__file__).resolve().parents[1] / "results" / "tuesday_audit.json"
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(audit_result, f, indent=2, allow_nan=False)

        print(f"\nAudit saved to {output_path}", flush=True)
    else:
        print("ERROR: Tuesday score file not found", flush=True)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
