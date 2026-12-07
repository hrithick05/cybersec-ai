from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.model_selection import LeaveOneGroupOut

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector import train


def main() -> int:
    config = train._read_config(train.DEFAULT_CONFIG)
    dataset_dir = train._resolve_dataset_dir(config)
    day_names = sorted({
        day
        for path in dataset_dir.glob("*.csv")
        if (day := train._weekday(path.name)) is not None
    })
    if len(day_names) != 5:
        raise ValueError(f"Deployment fit requires all five capture days; found {day_names}")

    started = time.monotonic()
    cache_dir = train._prepare_day_cache(dataset_dir, config)
    all_days = train._load_training_sample(dataset_dir, None, config, cache_dir)
    all_days["x"] = all_days["x"].astype(np.float32, copy=False)
    print(
        f"loaded {len(all_days['x'])} rows "
        f"({all_days['sampled_rows']} sampled) in {time.monotonic() - started:.1f}s",
        flush=True,
    )

    cv_started = time.monotonic()
    deployment_cv = train._binary_cv(
        all_days, config, all_days["day_ids"], LeaveOneGroupOut(),
        threshold_groups=all_days["day_ids"],
    )
    print(
        f"deployment CV selected {deployment_cv['selected_binary_model']} "
        f"in {time.monotonic() - cv_started:.1f}s",
        flush=True,
    )

    version = hashlib.sha256(
        json.dumps(config, sort_keys=True).encode("utf-8")
        + "|".join(day_names).encode("utf-8")
        + all_days["x"].tobytes()
        + "|".join(all_days["y_family"].tolist()).encode("utf-8")
    ).hexdigest()[:16]

    fit_started = time.monotonic()
    bundle = train._fit_selected_pipeline(
        all_days, deployment_cv, config, version,
        lofo_cache_dir=train.ROOT / "results" / "lofo_models",
    )
    print(f"final fit completed in {time.monotonic() - fit_started:.1f}s", flush=True)

    train.MODEL_DIR.mkdir(parents=True, exist_ok=True)
    saved_config = dict(config)
    saved_config["model_version"] = version
    saved_config["evaluation_protocols"] = [
        "nested_leave_one_day_out",
        "within_day_grouped_time_gap",
    ]
    (train.MODEL_DIR / "detector_config.json").write_text(
        json.dumps(saved_config, indent=2, sort_keys=True), encoding="utf-8"
    )
    joblib.dump(bundle, train.MODEL_DIR / "detector.joblib", compress=3)
    print(
        json.dumps({
            "model_version": version,
            "selected_binary_model": deployment_cv["selected_binary_model"],
            "feature_count": len(bundle["preprocessor"].feature_names_),
            "window_features": [
                name for name in bundle["preprocessor"].feature_names_
                if name.startswith("window_")
            ],
            "elapsed_seconds": time.monotonic() - started,
        }, indent=2),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
