"""Train the frozen base-features-only variant for CIC-IDS-2018 validation.

CIC-IDS-2018 "Processed Traffic Data for ML Algorithms" CSVs mostly lack
Src/Dst IP columns, so the deployed model's past-only per-source/per-destination
window features cannot be computed (see docs/external_validation.md). Per the
pre-stated protocol this script trains a **base-features-only** variant on the
five CICIDS2017 days with the same leave-one-day-out model-selection protocol
and sampling caps as the deployment run, freezes it as a NEW verified artifact
(``models/cic2018_baseonly.joblib`` — the deployed ``detector.joblib`` is never
touched), and records provenance in ``results/cic2018_baseonly.json``.

This model is explicitly **not the deployed model**: it has no window
features. Its 2017 LODO reference numbers are the ``window_feature_mode="none"``
rows of ``results/window_ablation/summary.json``.

Usage::

    PYTHONPATH=ai-service python scripts/train_cic2018_baseonly.py
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ai-service"))

import numpy as np  # noqa: E402
from sklearn.model_selection import LeaveOneGroupOut  # noqa: E402

from detector import artifacts, train  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "results"
MODEL_DIR = ROOT / "models"
ARTIFACT_NAME = "cic2018_baseonly.joblib"
CHECKPOINT = RESULTS_DIR / "cic2018_baseonly.json"

log = logging.getLogger("train_cic2018_baseonly")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    config = train._read_config(train.DEFAULT_CONFIG)
    config["window_feature_mode"] = "none"
    dataset_dir = train._resolve_dataset_dir(config)
    cache_dir = train._cache_root(dataset_dir, config)
    log.info("dataset_dir=%s cache_dir=%s", dataset_dir, cache_dir)
    if not (cache_dir / "manifest.json").is_file():
        log.info("building 'none'-mode day cache (first run only)")
        train._prepare_day_cache(dataset_dir, config)

    started = time.perf_counter()
    all_days = train._load_training_sample(
        dataset_dir, None, config, cache_dir,
        sample_cap=int(config["max_outer_train_samples_per_day_family"]),
    )
    all_days["x"] = all_days["x"].astype(np.float32, copy=False)
    log.info(
        "loaded %d rows, %d features, days=%s",
        len(all_days["x"]), len(all_days["feature_names"]),
        sorted(set(all_days["day_ids"].tolist())),
    )
    deployment_cv = train._binary_cv(
        all_days, config, all_days["day_ids"], LeaveOneGroupOut(),
        threshold_groups=all_days["day_ids"],
    )
    version = hashlib.sha256(
        json.dumps(config, sort_keys=True).encode("utf-8")
        + "|".join(sorted(set(all_days["day_ids"].tolist()))).encode("utf-8")
        + all_days["x"].tobytes()
        + "|".join(all_days["y_family"].tolist()).encode("utf-8")
        + b"|cic2018-baseonly-v1"
    ).hexdigest()[:16]
    bundle = train._fit_selected_pipeline(
        all_days,
        deployment_cv,
        config,
        version,
        lofo_cache_dir=RESULTS_DIR / "lofo_models_cic2018_baseonly",
    )

    model_dir = MODEL_DIR
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / ARTIFACT_NAME
    manifest = artifacts.build_manifest(
        model_version=version,
        bundle=bundle,
        config=config,
        data_cache_key=cache_dir.name,
        metrics_path=None,
        root=ROOT,
        extra={
            "held_out_estimate": "none — trained on all five capture days",
            "deployment": False,
            "purpose": "cic2018_external_validation_base_features_only",
            "warning": (
                "NO WINDOW FEATURES — not the deployed model; trained because "
                "CIC-IDS-2018 slices lack Src/Dst IP columns"
            ),
        },
    )
    manifest = artifacts.write_artifact(bundle, model_path, manifest)

    result = {
        "status": "complete",
        "model_version": version,
        "label": "no window features, not the deployed model",
        "window_feature_mode": "none",
        "trained_on": "CICIDS2017 five capture days",
        "protocol": "same leave-one-day-out model selection and caps as deployment",
        "selected_binary_model": deployment_cv["selected_binary_model"],
        "selected_features": list(bundle["preprocessor"].feature_names_),
        "n_input_features": len(bundle["feature_names"]),
        "binary_threshold": float(bundle["binary_threshold"]),
        "unknown_family_confidence": float(bundle["unknown_family_confidence"]),
        "operating_points": bundle.get("operating_points"),
        "training_rows": len(all_days["x"]),
        "artifact": str(model_path.relative_to(ROOT)),
        "manifest": str(
            model_path.with_suffix(".manifest.json").relative_to(ROOT)
        ),
        "artifact_sha256": manifest["artifact_sha256"],
        "elapsed_seconds": time.perf_counter() - started,
    }
    CHECKPOINT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    log.info("wrote %s and %s", model_path, CHECKPOINT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
