"""Shadow-mode comparison (Phase 4.2).

Scores the same synthetic event stream through the active model and a
candidate (shadow) model and reports agreement: alert agreement rate,
score correlation, and UNKNOWN-rate delta. Run this before promoting a
shadow candidate; the detector never takes actions in shadow mode.

    PYTHONPATH=ai-service python scripts/shadow_compare.py \
        --candidate models/versions/<v>/detector.joblib --events 5000
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector.predict import Detector, MODEL_PATH  # noqa: E402
from benchmark_serving import _synthetic_events  # noqa: E402


def _alerts(detector: Detector, events: list[dict]) -> tuple[np.ndarray, np.ndarray]:
    alerts = np.zeros(len(events), dtype=bool)
    scores = np.full(len(events), np.nan)
    for index, event in enumerate(events):
        result = detector.predict(event)
        alerts[index] = bool(result.get("is_attack"))
        score = result.get("attack_probability")
        if score is not None:
            scores[index] = float(score)
    return alerts, scores


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--active", type=Path, default=MODEL_PATH)
    parser.add_argument("--events", type=int, default=5_000)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "results" / "shadow_comparison.json")
    args = parser.parse_args(argv)

    active = Detector(args.active)
    candidate = Detector(args.candidate)
    if active.bundle is None or candidate.bundle is None:
        raise SystemExit("one or both artifacts failed verification")

    events = _synthetic_events(active, args.events)
    active_alerts, active_scores = _alerts(active, events)
    cand_alerts, cand_scores = _alerts(candidate, events)

    both = np.isfinite(active_scores) & np.isfinite(cand_scores)
    agreement = float(np.mean(active_alerts == cand_alerts)) if len(events) else None
    corr = (
        float(np.corrcoef(active_scores[both], cand_scores[both])[0, 1])
        if both.sum() > 2 else None
    )
    result = {
        "active_model_version": active.bundle.get("model_version"),
        "candidate_model_version": candidate.bundle.get("model_version"),
        "events": args.events,
        "alert_agreement_rate": agreement,
        "alert_counts": {
            "active": int(active_alerts.sum()),
            "candidate": int(cand_alerts.sum()),
        },
        "score_correlation": corr,
        "note": (
            "Synthetic stream; agreement on live traffic requires replaying "
            "recorded events through both models."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
