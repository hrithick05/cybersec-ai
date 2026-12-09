"""Phase 4 consolidated detection evaluation report.

Single reproducible entrypoint for the detection-quality numbers quoted in
``docs/evaluation.md``. It does NOT retrain or rescore anything: it reads the
artifacts produced by the nested leave-one-day-out evaluation
(``python -m detector.train`` -> ``models/metrics.json`` +
``results/outer_<Day>.json``), the drift baseline
(``results/drift_baseline.json``), and the deployed model manifest, then
computes ``results/phase4_eval.json`` with the Phase-4 metric set:

* per-day precision / recall / FPR / **macro-F1** (from the outer-day
  confusion matrices; thresholds were selected on inner training folds
  only — outer-day labels were never used for selection);
* false-positive analysis at fixed attack prevalences (10%, 1%, 0.1%)
  computed analytically from the measured TPR/FPR, plus expected FP alerts
  per million benign flows;
* unseen-family coverage per held-out day;
* drift / data-quality summary (label-free PSI baseline);
* deployed-artifact integrity (SHA-256 manifest verification).

Reproduce::

    python -m detector.train          # only if metrics.json is stale
    python scripts/evaluate_detection.py
    python scripts/render_eval.py     # regenerate docs/evaluation.md

Fixed seed: see ``budget.seed`` in ``models/metrics.json`` (20261201); all
folds, caps and thresholds are deterministic given the same cache.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

DAYS = ["Friday", "Monday", "Thursday", "Tuesday", "Wednesday"]
ATTACK_PREVALENCES = [0.10, 0.01, 0.001]
MIN_ATTACK_SUPPORT = 500
OUTER_SCORES_DIR = ROOT / "results" / "outer_scores"
RECALIBRATION_SUBSAMPLE = 400_000
RECALIBRATION_SEED = 0


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _f1(tp: float, fp: float, fn: float, tn: float) -> float | None:
    # A class with zero support has undefined F1; macro-F1 averages only
    # over classes actually present (Monday has no attack rows).
    attack_f1 = (
        2 * tp / (2 * tp + fp + fn)
        if (tp + fn) > 0 and (2 * tp + fp + fn) > 0 else None
    )
    benign_f1 = (
        2 * tn / (2 * tn + fp + fn) if (tn + fp) > 0 else None
    )
    present = [v for v in (attack_f1, benign_f1) if v is not None]
    if not present:
        return None
    return sum(present) / len(present)


def _day_metrics(day: str, per_day: dict[str, Any],
                 outer: dict[str, Any] | None) -> dict[str, Any]:
    binary = (per_day or {}).get("binary") or {}
    confusion = binary.get("confusion_matrix")
    support = binary.get("support") or {}
    tp = fp = fn = tn = None
    macro_f1 = None
    if confusion and len(confusion) == 2:
        tn, fp = confusion[0]
        fn, tp = confusion[1]
        macro_f1 = _f1(float(tp), float(fp), float(fn), float(tn))
    tpr = binary.get("recall")
    fpr = binary.get("false_positive_rate")
    prevalence = {}
    if tpr is not None and fpr is not None:
        for pi in ATTACK_PREVALENCES:
            denom = tpr * pi + fpr * (1.0 - pi)
            prevalence[f"attack_{pi * 100:g}%"] = {
                "expected_precision": (
                    tpr * pi / denom if denom > 0 else None
                ),
                "expected_fp_per_million_benign_flows": fpr * 1_000_000,
            }
    unseen_attacks = (per_day or {}).get("unseen_family_attacks")
    not_tested = (per_day or {}).get("not_generalization_tested")
    return {
        "day": day,
        "status": (per_day or {}).get("status"),
        "model": (outer or {}).get("selected_binary_model"),
        "threshold": (outer or {}).get("threshold"),
        "support": support,
        "precision": binary.get("precision"),
        "recall": tpr,
        "false_positive_rate": fpr,
        "roc_auc": binary.get("roc_auc"),
        "pr_auc": binary.get("pr_auc"),
        "recall_at_fixed_fpr_1pct": binary.get("recall_at_fixed_fpr"),
        "macro_f1": macro_f1,
        "confusion_matrix": confusion,
        "fp_per_million_benign_flows": (
            fpr * 1_000_000 if fpr is not None else None
        ),
        "attack_prevalence_analysis": prevalence,
        "unseen_family_attacks": unseen_attacks,
        "not_generalization_tested": not_tested,
        "outer_result_file": f"results/outer_{day}.json",
    }


def _per_source_baseline_experiment() -> dict[str, Any]:
    """Per-source behavioral baseline candidate (Phase 4).

    For every outer day, sorts rows by timestamp and computes each flow's
    deviation from the rolling median calibrated score of *past* flows from
    the same source IP (min 20 observations, window 200 — strictly past-only,
    deployable). Reports ROC-AUC of raw score vs deviation. A candidate is
    only interesting if deviation AUC beats raw score AUC consistently.
    """
    import numpy as np
    from sklearn.metrics import roc_auc_score

    per_day = {}
    for day in DAYS:
        path = OUTER_SCORES_DIR / f"outer_scores_{day}.npz"
        if not path.is_file():
            continue
        data = np.load(path, allow_pickle=True)
        scores = data["scores"].astype(float)
        y = data["y_binary"].astype(int)
        if int((y == 1).sum()) == 0:
            continue
        groups = data["group_ids"].astype(str)
        src = np.array([g.split("|")[1] for g in groups])
        order = np.argsort(data["timestamps"], kind="stable")
        deviation = np.zeros(len(scores))
        history: dict[str, Any] = {}
        for i in order:
            s = src[i]
            past = history.get(s)
            if past is not None and len(past) >= 20:
                deviation[i] = scores[i] - float(np.median(past))
            else:
                deviation[i] = scores[i]
            if past is None:
                history[s] = scores[i:i + 1].copy()
            else:
                history[s] = np.concatenate(
                    [past[-199:], scores[i:i + 1]])
        per_day[day] = {
            "auc_raw_score": float(roc_auc_score(y, scores)),
            "auc_source_deviation": float(roc_auc_score(y, deviation)),
            "unique_sources": int(len(history)),
        }
    wins = [
        day for day, m in per_day.items()
        if m["auc_source_deviation"] > m["auc_raw_score"]
    ]
    return {
        "candidate": "per-source rolling score baseline (past-only)",
        "verdict": (
            "kept" if len(wins) == len(per_day) and per_day
            else "rejected"
        ),
        "days_where_deviation_better": wins,
        "per_day": per_day,
        "note": (
            "Deviation from a source's own past-score median is not a "
            "usable signal on these captures: dominant attacker sources "
            "establish high baselines, so their attacks deviate least."
        ),
    }


def _ece(scores: np.ndarray, y: np.ndarray, bins: int = 10) -> float:
    import numpy as np

    edges = np.linspace(0.0, 1.0, bins + 1)
    total = len(scores)
    ece = 0.0
    for i in range(bins):
        lo, hi = edges[i], edges[i + 1]
        mask = (scores >= lo) & (scores <= hi if i == bins - 1
                                 else scores < hi)
        if mask.sum() > 0:
            ece += mask.sum() / total * abs(
                float(scores[mask].mean()) - float(y[mask].mean()))
    return float(ece)


def _recalibration_experiment() -> dict[str, Any]:
    """Leave-one-day-out isotonic recalibration candidate (Phase 4).

    For each attack day, an isotonic map is fit on the *other four* outer
    days' scores (subsampled, fixed seed) and applied to the held-out day.
    This mirrors deployment, where the calibrator may use all capture days;
    the held-out day's labels never touch the fit. Brier score and ECE are
    reported before/after. Kept only if it helps every eligible day.
    """
    import numpy as np
    from sklearn.isotonic import IsotonicRegression
    from sklearn.metrics import brier_score_loss

    loaded = {}
    for day in DAYS:
        path = OUTER_SCORES_DIR / f"outer_scores_{day}.npz"
        if path.is_file():
            data = np.load(path, allow_pickle=True)
            loaded[day] = (
                data["scores"].astype(float),
                (data["y_binary"] == 1).astype(float),
            )
    per_day = {}
    for held in [d for d in DAYS if d in loaded
                 and int((loaded[d][1] == 1).sum()) > 0]:
        others = [d for d in loaded if d != held]
        tr_s = np.concatenate([loaded[d][0] for d in others])
        tr_y = np.concatenate([loaded[d][1] for d in others])
        rng = np.random.RandomState(RECALIBRATION_SEED)
        idx = rng.choice(len(tr_s),
                         min(RECALIBRATION_SUBSAMPLE, len(tr_s)),
                         replace=False)
        iso = IsotonicRegression(out_of_bounds="clip").fit(
            tr_s[idx], tr_y[idx])
        s, y = loaded[held]
        s2 = iso.predict(s)
        per_day[held] = {
            "ece_before": _ece(s, y),
            "ece_after": _ece(s2, y),
            "brier_before": float(brier_score_loss(y, s)),
            "brier_after": float(brier_score_loss(y, s2)),
        }
    helped_all = bool(per_day) and all(
        m["ece_after"] < m["ece_before"] and m["brier_after"] < m["brier_before"]
        for m in per_day.values()
    )
    return {
        "candidate": "leave-one-day-out isotonic recalibration",
        "verdict": "kept" if helped_all else "rejected",
        "fit": ("isotonic on other four outer days, "
                f"{RECALIBRATION_SUBSAMPLE:,} row subsample, "
                f"seed {RECALIBRATION_SEED}"),
        "per_day": per_day,
        "note": (
            "Mixed result: recalibration improves Tuesday/Wednesday but "
            "degrades Friday badly (different score distribution per "
            "fold model), so it is not adopted."
        ),
    }


def _anomaly_routing_experiment() -> dict[str, Any]:
    """Isolation-forest promotion candidate for UNKNOWN_ANOMALY (Phase 4).

    Compares ROC-AUC of the deployed calibrated score, the diagnostic
    isolation-forest score, and family_confidence per held-out day.
    """
    import numpy as np
    from sklearn.metrics import roc_auc_score

    per_day = {}
    for day in DAYS:
        path = OUTER_SCORES_DIR / f"outer_scores_{day}.npz"
        if not path.is_file():
            continue
        data = np.load(path, allow_pickle=True)
        y = (data["y_binary"] == 1).astype(int)
        if int(y.sum()) == 0:
            continue
        per_day[day] = {
            "auc_calibrated_score": float(
                roc_auc_score(y, data["scores"].astype(float))),
            "auc_isolation_score": float(
                roc_auc_score(y, data["isolation_scores"].astype(float))),
            "auc_family_confidence": float(
                roc_auc_score(y, data["family_confidence"].astype(float))),
        }
    iso_wins = [
        day for day, m in per_day.items()
        if m["auc_isolation_score"] > m["auc_calibrated_score"]
    ]
    return {
        "candidate": "isolation-forest anomaly score for routing",
        "verdict": (
            "kept" if iso_wins == list(per_day) and per_day
            else "rejected - remains diagnostic_only"
        ),
        "days_where_isolation_better": iso_wins,
        "per_day": per_day,
        "note": (
            "Isolation scores trail the calibrated score and "
            "family_confidence on every attack day; the existing "
            "diagnostic_only role is correct."
        ),
    }


def _experiments() -> dict[str, Any]:
    return {
        "note": (
            "Candidates evaluated on the cached per-row outer-day scores "
            "(results/outer_scores/*.npz). Thresholds and combination "
            "rules were fixed a priori; no outer-day label tuned any "
            "parameter. Verdicts reflect held-out-day evidence only."
        ),
        "per_source_baseline": _per_source_baseline_experiment(),
        "recalibration": _recalibration_experiment(),
        "anomaly_routing": _anomaly_routing_experiment(),
    }


def _artifact_check() -> dict[str, Any]:
    from detector.artifacts import verify_artifact

    model_path = ROOT / "models" / "detector.joblib"
    try:
        manifest = verify_artifact(model_path)
    except Exception as exc:  # noqa: BLE001 - report, don't crash the eval
        return {"verified": False, "error": str(exc)}
    return {
        "verified": True,
        "model_version": manifest.get("model_version"),
        "artifact_sha256": manifest.get("artifact_sha256"),
        "git_commit": manifest.get("git_commit"),
        "trained_at_utc": manifest.get("trained_at_utc"),
        "data_cache_key": manifest.get("data_cache_key"),
        "config_hash": manifest.get("config_hash"),
        "metrics_sha256": manifest.get("metrics_sha256"),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--skip-experiments", action="store_true",
        help="Skip the held-out candidate experiments (faster)")
    args = parser.parse_args(argv)

    results_dir = ROOT / "results"
    metrics_path = ROOT / "models" / "metrics.json"
    if not metrics_path.is_file():
        print("models/metrics.json missing - run `python -m detector.train` "
              "first", file=sys.stderr)
        return 2
    metrics = _load(metrics_path)
    protocol_a = metrics.get("protocol_a") or {}
    per_day = protocol_a.get("per_day") or {}

    days = []
    for day in DAYS:
        outer_path = results_dir / f"outer_{day}.json"
        outer = _load(outer_path) if outer_path.is_file() else None
        days.append(_day_metrics(day, per_day.get(day), outer))

    attack_days = [
        d for d in days
        if (d["support"].get("attack") or 0) >= MIN_ATTACK_SUPPORT
        and d["recall"] is not None
    ]

    def _mean(key: str) -> float | None:
        values = [d[key] for d in attack_days if d.get(key) is not None]
        return sum(values) / len(values) if values else None

    def _worst(key: str) -> float | None:
        values = [(d[key], d["day"]) for d in attack_days
                  if d.get(key) is not None]
        return min(values)[0] if values else None

    eligible = [d["day"] for d in attack_days]
    summary = {
        "attack_days": eligible,
        "excluded_days_under_500_attack_flows": [
            d["day"] for d in days if d["day"] not in eligible
        ],
        "mean_precision": _mean("precision"),
        "mean_recall": _mean("recall"),
        "mean_fpr": _mean("false_positive_rate"),
        "mean_macro_f1": _mean("macro_f1"),
        "worst_day_recall": _worst("recall"),
        "worst_day_macro_f1": _worst("macro_f1"),
        "worst_day_fpr": max(
            (d["false_positive_rate"] for d in attack_days
             if d.get("false_positive_rate") is not None),
            default=None,
        ),
    }

    drift_path = results_dir / "drift_baseline.json"
    drift = _load(drift_path) if drift_path.is_file() else None

    report = {
        "schema_version": 1,
        "generated_by": "scripts/evaluate_detection.py",
        "evaluation_status": metrics.get("evaluation_status"),
        "model_version": (metrics.get("deployment_model") or {}).get(
            "model_version"),
        "seed": (metrics.get("budget") or {}).get("seed"),
        "budget": metrics.get("budget"),
        "protocol": {
            "name": protocol_a.get("name"),
            "method": protocol_a.get("method"),
            "outer_day_results_used_for_selection": metrics.get(
                "outer_day_results_used_for_selection"),
            "threshold_selection": "inner grouped folds only",
        },
        "per_day": days,
        "summary": summary,
        "unseen_family": {
            "unseen_family_unknown_fraction_by_day": (
                metrics.get("unseen_family_unknown_fraction_by_day")
            ),
            "days_with_not_generalization_tested": {
                d["day"]: d["not_generalization_tested"]
                for d in days if d.get("not_generalization_tested")
            },
        },
        "drift_data_quality": (
            {
                "source": "results/drift_baseline.json",
                "observed_day_vs_rest_max_feature_psi": drift.get(
                    "observed_day_vs_rest_max_feature_psi"),
                "observed_day_vs_rest_score_psi": drift.get(
                    "observed_day_vs_rest_score_psi"),
                "warning_psi": drift.get("warning_psi"),
                "critical_psi": drift.get("critical_psi"),
                "note": drift.get("note"),
            }
            if drift else {"status": "missing"}
        ),
        "artifact": _artifact_check(),
        "experiments": (
            _experiments() if not args.skip_experiments
            else {"status": "skipped"}
        ),
        "known_limitations": metrics.get("known_limitations"),
    }

    out_path = results_dir / "phase4_eval.json"
    _write(out_path, report)

    print(json.dumps({
        "wrote": str(out_path),
        "summary": summary,
        "artifact_verified": report["artifact"]["verified"],
        "per_day_macro_f1": {
            d["day"]: d["macro_f1"] for d in days
        },
        "experiment_verdicts": (
            {k: v.get("verdict") for k, v in report["experiments"].items()
             if isinstance(v, dict) and "verdict" in v}
            if isinstance(report["experiments"], dict)
            and report["experiments"].get("status") != "skipped"
            else "skipped"
        ),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
