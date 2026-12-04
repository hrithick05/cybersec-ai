"""Compute open-set family-confidence metrics from ablation score dumps.

The leave-one-day-out ``full`` ablation mode runs the identical pipeline as
Protocol A (same cache, caps, seed, and ``_prediction_arrays``), so its
per-row score dumps are exact stand-ins for the outer-day predictions.
This script derives, per held-out day:

- AUROC separating seen-family attacks from unseen-family attacks using
  ``family_confidence`` (zero for stage-1-unflagged flows, matching serving)
- the share of seen-family attack flows routed to UNKNOWN_ANOMALY
- the share of unseen-family attack flows routed to UNKNOWN_ANOMALY

and writes the result into ``models/metrics.json`` under
``protocol_a.per_day[<day>].open_set_family_confidence`` (which is also
mirrored into ``per_held_out_day``).

Seen/unseen families come from each day's ``family_scored_labels`` /
``not_generalization_tested`` lists in ``results/outer_<day>.json``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
SCORES_DIR = ROOT / "results" / "window_ablation" / "scores"
DAYS = ("Friday", "Monday", "Thursday", "Tuesday", "Wednesday")


def _day_metrics(npz_path: Path, outer: dict) -> dict:
    data = np.load(npz_path, allow_pickle=False)
    attack = data["y_binary"].astype(bool)
    families = data["y_family"]
    confidence = data["family_confidence"].astype(float)
    unknown = data["unknown"].astype(bool)

    scored = set(outer.get("family_scored_labels") or [])
    not_gen = set(outer.get("not_generalization_tested") or [])
    # family_scored_labels = families present on the held-out day that also
    # appear in the training days; not_generalization_tested = families on the
    # held-out day absent from training. Together they partition the day's
    # attack families (families absent from the day have no rows to classify).
    seen = attack & np.isin(families, list(scored))
    unseen = attack & np.isin(families, list(not_gen))

    result: dict = {
        "seen_attack_rows": int(seen.sum()),
        "unseen_attack_rows": int(unseen.sum()),
        "provenance": (
            "results/window_ablation/scores/full_<day>.npz — identical "
            "pipeline to Protocol A outer-day evaluation"
        ),
    }
    if seen.sum() and unseen.sum():
        labels = np.concatenate(
            [np.ones(int(seen.sum())), np.zeros(int(unseen.sum()))]
        )
        values = np.concatenate([confidence[seen], confidence[unseen]])
        result["auroc_seen_vs_unseen"] = (
            float(roc_auc_score(labels, values))
            if len(np.unique(values)) > 1
            else None
        )
    if seen.sum():
        result["seen_family_unknown_share"] = float(unknown[seen].mean())
    if unseen.sum():
        result["unseen_family_unknown_share"] = float(unknown[unseen].mean())
    return result


def main() -> int:
    metrics_path = ROOT / "models" / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    per_day = metrics["protocol_a"]["per_day"]

    missing = []
    for day in DAYS:
        npz_path = SCORES_DIR / f"full_{day}.npz"
        outer_path = ROOT / "results" / f"outer_{day}.json"
        if not npz_path.exists() or not outer_path.exists():
            missing.append(day)
            continue
        outer = json.loads(outer_path.read_text(encoding="utf-8"))
        block = _day_metrics(npz_path, outer)
        per_day.setdefault(day, {})["open_set_family_confidence"] = block
        print(f"{day}: {json.dumps(block)}")

    if missing:
        print(f"missing score dumps for: {missing}", file=sys.stderr)
        return 1

    metrics_path.write_text(
        json.dumps(metrics, indent=2) + "\n", encoding="utf-8"
    )
    print(f"updated {metrics_path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
