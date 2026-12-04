"""Shared unknown-family routing policy.

Single source of truth for the UNKNOWN_ANOMALY routing decision, used by
training (`detector.train`), the cross-day diagnostic
(`scripts/diagnose_cross_day.py`), the saved model bundle, and serving
(`detector.predict.Detector`).

Policy (v1): a stage-1-flagged flow is routed to UNKNOWN_ANOMALY when the
family classifier's maximum class probability is below a threshold that was
calibrated by leave-one-family-out (LOFO) on the training days only. The
threshold sits just above the maximum per-family 95th percentile of
held-out-family maximum probabilities, so ~95% of each held-out family's
flows route unknown during calibration. The Isolation Forest score is still
computed and reported as a diagnostic, but it is NOT part of the routing
decision: the diagnostic run showed it produced identical unseen-family
routing while only increasing seen-family unknown routing.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np

ROUTING_POLICY = "lofo_family_confidence_v1"

ROOT = Path(__file__).resolve().parents[2]


def _repo_relative(path: Path | None) -> str | None:
    """Project-root-relative POSIX path for JSON artifacts (no absolutes)."""
    if path is None:
        return None
    try:
        return str(Path(path).resolve().relative_to(ROOT)).replace("\\", "/")
    except Exception:  # noqa: BLE001 - never leak an absolute path
        return Path(path).name


def stratified_row_cap(
    indices: np.ndarray,
    families: np.ndarray,
    cap: int,
    seed: int,
) -> np.ndarray:
    """Seeded stratified subsample of `indices` preserving family shares."""
    if len(indices) <= cap:
        return indices
    rng = np.random.default_rng(seed)
    labels = families[indices]
    unique, counts = np.unique(labels, return_counts=True)
    exact = counts * (cap / len(indices))
    quotas = np.floor(exact).astype(np.int64)
    remainder = int(cap - quotas.sum())
    if remainder > 0:
        order = np.argsort(-(exact - quotas), kind="stable")
        quotas[order[:remainder]] += 1
    chosen: list[np.ndarray] = []
    for family, quota in zip(unique, quotas):
        family_idx = indices[labels == family]
        if int(quota) >= len(family_idx):
            chosen.append(family_idx)
        else:
            chosen.append(rng.choice(family_idx, int(quota), replace=False))
    return np.sort(np.concatenate(chosen))


def _training_signature(dataset: dict[str, Any]) -> str:
    """Fingerprint of the exact training rows used for LOFO calibration.

    The LOFO model cache key must cover the data itself: two training sets
    with the same days/families/features but different rows (e.g. Protocol B
    partitions vs. outer-fold training) must not share cached models.
    """
    digest = hashlib.sha256()
    digest.update(np.ascontiguousarray(dataset["x"], dtype=np.float32).tobytes())
    digest.update(np.asarray(dataset["y_binary"]).tobytes())
    digest.update(np.asarray(dataset["y_family"], dtype="U64").tobytes())
    return digest.hexdigest()[:16]


def lofo_model_cache_path(
    cache_dir: Path,
    training: dict[str, Any],
    config: dict[str, Any],
    heldout_family: str,
    fold: int,
    attack_families: list[str],
) -> Path:
    from detector import train  # deferred: detector.train imports this module

    estimators = min(
        int(config["family_estimators"]),
        int(config.get("lofo_max_family_estimators", 40)),
    )
    payload = {
        "train_days": sorted(str(day) for day in training.get("train_days", [])),
        "heldout_family": heldout_family,
        "fold_seed": int(config["seed"]) + fold,
        "family_estimators": estimators,
        "family_train_row_cap": int(
            config.get("lofo_max_family_train_rows", 50_000)
        ),
        "preprocessor_fit_rows": int(
            config.get("lofo_preprocessor_fit_rows", 100_000)
        ),
        "window_feature_mode": str(config.get("window_feature_mode", "full")),
        "feature_names": list(training["feature_names"]),
        "attack_families": attack_families,
        "training_signature": _training_signature(training),
    }
    key = hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:24]
    return cache_dir / f"{key}.joblib"


def calibrate_lofo_unknown_threshold(
    training: dict[str, Any],
    config: dict[str, Any],
    cache_dir: Path | None = None,
) -> dict[str, Any]:
    """Calibrate the UNKNOWN_ANOMALY confidence threshold on training data only.

    For each attack family present in `training`, a capped Extra Trees family
    model is fit on all other families and the held-out family's maximum
    class probabilities are collected. The routing threshold is placed just
    above the largest per-family 95th percentile so each held-out family
    routes unknown at ~95% during calibration.

    Fallback: with fewer than two attack families there is nothing to hold
    out; the static `unknown_family_confidence` config value is used and the
    result is marked `insufficient_family_support` (never silently trusted).
    """
    from detector import train  # deferred import to avoid a module cycle

    attack = np.asarray(training["y_binary"]) == "attack"
    families = np.asarray(training["y_family"], dtype=object)
    heldout_families = sorted(set(families[attack]))
    static_threshold = float(config["unknown_family_confidence"])
    if len(heldout_families) < 2:
        return {
            "policy": ROUTING_POLICY,
            "routing_status": "insufficient_family_support",
            "confidence_threshold": static_threshold,
            "target_heldout_family_routing_rate": 0.95,
            "family_model": "extra_trees_balanced",
            "family_estimators": min(
                int(config["family_estimators"]),
                int(config.get("lofo_max_family_estimators", 40)),
            ),
            "family_train_row_cap": int(
                config.get("lofo_max_family_train_rows", 50_000)
            ),
            "preprocessor_fit_rows": int(
                config.get("lofo_preprocessor_fit_rows", 100_000)
            ),
            "model_cache_dir": _repo_relative(cache_dir),
            "per_family": {},
            "training_families": heldout_families,
            "note": (
                "Fewer than two attack families in the training fold; "
                "LOFO calibration is impossible and the static config "
                "threshold is used instead."
            ),
        }

    max_estimators = min(
        int(config["family_estimators"]),
        int(config.get("lofo_max_family_estimators", 40)),
    )
    max_train_rows = int(config.get("lofo_max_family_train_rows", 50_000))
    max_preprocessor_rows = int(
        config.get("lofo_preprocessor_fit_rows", 100_000)
    )
    confidence_by_family: dict[str, np.ndarray] = {}
    for fold, heldout_family in enumerate(heldout_families):
        fit_rows = (families != heldout_family) & (
            (np.asarray(training["y_binary"]) == "benign") | attack
        )
        fit_attack = fit_rows & attack
        heldout_rows = attack & (families == heldout_family)
        known_families = sorted(set(families[fit_attack]))
        if not known_families or not heldout_rows.any():
            continue
        attack_family_labels = sorted(set(families[fit_attack]))

        cached = None
        cache_path = None
        if cache_dir is not None:
            cache_dir.mkdir(parents=True, exist_ok=True)
            cache_path = lofo_model_cache_path(
                cache_dir, training, config, str(heldout_family), fold,
                attack_family_labels,
            )
            if cache_path.is_file():
                cached = joblib.load(cache_path)

        if cached is not None:
            preprocessor = cached["preprocessor"]
            model = cached["model"]
        else:
            preprocessor = train._feature_preprocessor(
                config, int(config["seed"]) + fold
            )
            fit_indices = np.flatnonzero(fit_rows)
            preprocessor_rows = stratified_row_cap(
                fit_indices,
                families,
                max_preprocessor_rows,
                int(config["seed"]) + fold,
            )
            preprocessor.fit_transform(
                training["x"][preprocessor_rows],
                training["y_binary"][preprocessor_rows],
                training["feature_names"],
            )
            transformed = preprocessor.transform(training["x"][fit_rows])
            attack_positions = np.flatnonzero(fit_attack[fit_rows])
            subset_rows = np.flatnonzero(fit_rows)
            attack_global = subset_rows[attack_positions]
            if len(attack_global) > max_train_rows:
                kept_global = set(
                    stratified_row_cap(
                        attack_global,
                        families,
                        max_train_rows,
                        int(config["seed"]) + fold,
                    ).tolist()
                )
                keep = np.array(
                    [int(row) in kept_global for row in attack_global],
                    dtype=bool,
                )
            else:
                keep = np.ones(len(attack_global), dtype=bool)
            model = train._make_family_model(
                "extra_trees_balanced",
                int(config["seed"]) + fold,
                estimators=max_estimators,
                n_classes=len(known_families),
            )
            model.set_params(n_jobs=1)
            model.fit(
                np.asarray(transformed)[attack_positions[keep]],
                families[attack_global[keep]],
            )
            if cache_path is not None:
                temporary = cache_path.with_suffix(".tmp")
                joblib.dump(
                    {
                        "preprocessor": preprocessor,
                        "model": model,
                        "known_families": known_families,
                        "heldout_family": str(heldout_family),
                        "attack_train_rows": int(keep.sum()),
                    },
                    temporary,
                    compress=3,
                )
                temporary.replace(cache_path)
        heldout_values = preprocessor.transform(training["x"][heldout_rows])
        probabilities = model.predict_proba(np.asarray(heldout_values))
        confidence_by_family[str(heldout_family)] = probabilities.max(axis=1)
        del (
            preprocessor,
            model,
            heldout_values,
            probabilities,
        )

    if not confidence_by_family:
        return {
            "policy": ROUTING_POLICY,
            "routing_status": "calibration_produced_no_scores",
            "confidence_threshold": static_threshold,
            "target_heldout_family_routing_rate": 0.95,
            "family_model": "extra_trees_balanced",
            "model_cache_dir": _repo_relative(cache_dir),
            "per_family": {},
            "training_families": heldout_families,
        }
    family_p95 = {
        family: float(np.quantile(scores, 0.95))
        for family, scores in confidence_by_family.items()
    }
    confidence_threshold = float(
        np.nextafter(max(family_p95.values()), np.inf)
    )
    return {
        "policy": (
            "LOFO training-family confidence threshold; threshold is just above "
            "the maximum per-family 95th percentile of held-out-family maximum "
            "probabilities"
        ),
        "routing_policy_id": ROUTING_POLICY,
        "routing_status": "calibrated",
        "confidence_threshold": confidence_threshold,
        "target_heldout_family_routing_rate": 0.95,
        "family_model": "extra_trees_balanced",
        "family_estimators": max_estimators,
        "family_train_row_cap": max_train_rows,
        "preprocessor_fit_rows": max_preprocessor_rows,
        "model_cache_dir": _repo_relative(cache_dir),
        "per_family": {
            family: {
                "support": int(len(confidence_by_family[family])),
                "maximum_confidence_p95": family_p95[family],
                "calibration_fraction_routed_unknown": float(np.mean(
                    confidence_by_family[family] < confidence_threshold
                )),
            }
            for family in sorted(confidence_by_family)
        },
        "training_families": sorted(confidence_by_family),
    }


def family_confidence(
    bundle: dict[str, Any],
    transformed_values: np.ndarray,
) -> tuple[np.ndarray, np.ndarray]:
    """Family predictions and calibrated max-probability confidence.

    Shared by serving (`detector.predict`) so the family-confidence routing
    input is computed identically everywhere. Returns
    ``(predicted_family_labels, max_class_probability)``.
    """
    from detector.model_input import model_input_for_estimator

    preprocessor = bundle["preprocessor"]
    feature_names = getattr(
        preprocessor, "feature_names_", bundle.get("feature_names", [])
    )
    model_values = model_input_for_estimator(
        bundle["family_model"], transformed_values, feature_names
    )
    probabilities = bundle["family_model"].predict_proba(model_values)
    best = probabilities.argmax(axis=1)
    labels = np.asarray(bundle["family_labels"], dtype=object)[best]
    confidence = probabilities[np.arange(len(best)), best]
    return labels, confidence.astype(float)


def unknown_family_mask(
    flagged: np.ndarray,
    family_confidence: np.ndarray,
    confidence_threshold: float,
) -> np.ndarray:
    """The single UNKNOWN_ANOMALY routing rule shared by train and serve.

    `flagged` marks stage-1 attack predictions; only flagged rows can route
    unknown. Isolation-forest scores are intentionally not an input: the
    routing policy is confidence-only (see module docstring).
    """
    flagged = np.asarray(flagged, dtype=bool)
    confidence = np.asarray(family_confidence, dtype=float)
    return flagged & (confidence < float(confidence_threshold))
