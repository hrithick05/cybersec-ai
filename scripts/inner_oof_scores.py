"""Dump inner day-grouped OOF binary scores per Protocol-A outer fold.

For each held-out day this reproduces the inner-selection half of
``_evaluate_outer_day``: load the inner training sample (excluding the outer
day), run ``_binary_cv`` with LeaveOneGroupOut over inner days, and persist
the selected candidate's out-of-fold calibrated scores, truth, and inner day
ids. Outer-day labels are never used for threshold/policy selection; these
scores feed ``scripts/threshold_policies.py``.

Usage:
    PYTHONPATH=ai-service python scripts/inner_oof_scores.py \
        [--days Friday Monday] [--output results/inner_oof]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector import train as detector_train


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path,
                        default=detector_train.DEFAULT_CONFIG)
    parser.add_argument("--days", nargs="+", default=None)
    parser.add_argument("--cache-dir", type=Path, default=None,
                        help="Feature cache dir; default: prepare/load current key")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "results" / "inner_oof")
    args = parser.parse_args(argv)

    config = detector_train._read_config(args.config)
    dataset_dir = detector_train._resolve_dataset_dir(config)
    day_names = sorted({
        day
        for path in dataset_dir.glob("*.csv")
        if (day := detector_train._weekday(path.name)) is not None
    })
    days = args.days or day_names
    cache_dir = args.cache_dir or detector_train._prepare_day_cache(
        dataset_dir, config
    )
    args.output.mkdir(parents=True, exist_ok=True)

    for outer_day in days:
        started = time.perf_counter()
        target = args.output / f"inner_oof_{outer_day}.npz"
        if target.is_file():
            print(f"{outer_day}: exists, skipping", flush=True)
            continue
        inner_training = detector_train._load_training_sample(
            dataset_dir,
            outer_day,
            config,
            cache_dir,
            sample_cap=int(config["max_samples_per_day_family"]),
        )
        inner_training["x"] = inner_training["x"].astype(np.float32, copy=False)
        cv = detector_train._binary_cv(
            inner_training, config, inner_training["day_ids"],
            detector_train.LeaveOneGroupOut(),
            threshold_groups=inner_training["day_ids"],
        )
        selected = cv["selected_binary_model"]
        info = cv["binary_candidates"][selected]
        np.savez(
            target,
            outer_day=outer_day,
            selected_binary_model=selected,
            oof_calibrated_scores=np.asarray(
                info["oof_calibrated_scores"], dtype=np.float64),
            oof_raw_scores=np.asarray(info["oof_raw_scores"], dtype=np.float64),
            oof_truth=np.asarray(info["oof_truth"]).astype(str),
            day_ids=np.asarray(inner_training["day_ids"]).astype(str),
            group_ids=np.asarray(inner_training["group_ids"]).astype(str),
            threshold=np.asarray([float(info["threshold"])]),
            threshold_selection=np.asarray(
                [json.dumps(info.get("threshold_selection", {}))]),
        )
        meta = {
            "outer_day": outer_day,
            "selected_binary_model": selected,
            "inner_rows": int(len(inner_training["x"])),
            "elapsed_seconds": time.perf_counter() - started,
            "threshold": float(info["threshold"]),
            "saved": str(target.relative_to(ROOT)),
        }
        (args.output / f"inner_oof_{outer_day}.json").write_text(
            json.dumps(meta, indent=2), encoding="utf-8")
        print(json.dumps(meta), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
