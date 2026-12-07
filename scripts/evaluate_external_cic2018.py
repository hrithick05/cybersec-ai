"""External validation: score the frozen model on the CIC-IDS-2018 slice.

Reads the slice manifest + CSVs produced by ``scripts/fetch_cic2018.py``
(``$CIC2018_DIR``, default ``C:\\datasets\\cic2018``), maps the 2018 schema to
the canonical feature names via ``detector.external.cic2018``, verifies the
model artifact SHA-256 through ``detector.artifacts.load_verified_bundle``,
and scores with frozen operating points — nothing is tuned on this data.

Writes ``results/external_cic2018.json`` (no absolute paths) and prints a
summary. ``docs/external_validation.md`` is updated separately from the JSON.

Usage::

    PYTHONPATH=ai-service python scripts/evaluate_external_cic2018.py \
        [--slice-dir smoke] [--model models/cic2018_baseonly.joblib]
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector import artifacts, routing, train  # noqa: E402
from detector.drift import bin_proportions, psi_from_histograms  # noqa: E402
from detector.external import cic2018  # noqa: E402
from detector.features import (  # noqa: E402
    make_features,
    normalize_name,
)
from detector.model_input import model_input_for_estimator  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402

RESULTS_DIR = ROOT / "results"
MODELS_DIR = ROOT / "models"
DEFAULT_SLICE_DIR = Path(r"C:\datasets\cic2018")

log = logging.getLogger("evaluate_external_cic2018")


def wilson_interval(successes: int, total: int, z: float = 1.959964) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1 + z * z / total
    centre = p + z * z / (2 * total)
    margin = z * np.sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    return [float(max(0.0, (centre - margin) / denom)),
            float(min(1.0, (centre + margin) / denom))]


def metrics_at_threshold(
    scores: np.ndarray, truth_attack: np.ndarray, threshold: float
) -> dict:
    predicted = scores >= threshold
    tp = int(np.sum(predicted & truth_attack))
    fp = int(np.sum(predicted & ~truth_attack))
    fn = int(np.sum(~predicted & truth_attack))
    tn = int(np.sum(~predicted & ~truth_attack))
    return {
        "threshold": float(threshold),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "recall": float(tp / max(1, tp + fn)),
        "precision": float(tp / max(1, tp + fp)),
        "fpr": float(fp / max(1, fp + tn)),
        "recall_wilson95": wilson_interval(tp, tp + fn),
    }


def recall_at_fpr(
    scores: np.ndarray,
    truth_attack: np.ndarray,
    fpr: float,
    attack_mask: np.ndarray | None = None,
):
    """Threshold achieving <= fpr benign FPR, then attack recall.

    ``attack_mask`` optionally restricts which attack rows count toward
    recall (used by the gate to exclude label-quality-risk attacks); benign
    rows are always ``~truth_attack``.
    """
    labels = np.where(truth_attack, "attack", "benign")
    threshold = train._threshold_at_fpr(scores, labels, fpr)
    predicted = scores >= threshold
    recall_mask = truth_attack if attack_mask is None else attack_mask
    tp = int(np.sum(predicted & recall_mask))
    fn = int(np.sum(~predicted & recall_mask))
    benign = ~truth_attack
    fp = int(np.sum(predicted & benign))
    return {
        "fpr_target": float(fpr),
        "threshold": float(threshold),
        "recall": float(tp / max(1, tp + fn)),
        "recall_wilson95": wilson_interval(tp, tp + fn),
        "recall_support": int(recall_mask.sum()),
        "achieved_fpr": float(fp / max(1, int(benign.sum()))),
    }


def score_frame(bundle: dict, features: pd.DataFrame) -> dict:
    """Score one feature frame exactly as detector.predict does (frozen)."""
    preprocessor = bundle["preprocessor"]
    values = features.to_numpy(dtype=np.float32)
    transformed = preprocessor.transform(values)
    selected_names = list(
        getattr(preprocessor, "feature_names_", bundle["feature_names"])
    )
    ensemble = bundle.get("binary_models")
    if ensemble:
        member_scores = []
        for member in ensemble:
            member_model = member["model"]
            member_values = model_input_for_estimator(
                member_model, transformed, selected_names
            )
            classes = list(member_model.classes_)
            member_scores.append(
                member_model.predict_proba(member_values)[
                    :, classes.index("attack")
                ]
            )
        raw_score = np.mean(member_scores, axis=0)
    else:
        model = bundle["binary_model"]
        kind = bundle["binary_model_kind"]
        model_values = model_input_for_estimator(
            model, transformed, selected_names
        )
        if kind == "isolation_forest":
            raw_score = -model.score_samples(model_values)
        else:
            classes = list(model.classes_)
            raw_score = model.predict_proba(model_values)[
                :, classes.index("attack")
            ]
    probability = bundle["binary_calibrator"].predict_proba(
        raw_score.reshape(-1, 1)
    )[:, 1]
    family_labels, family_conf = routing.family_confidence(bundle, transformed)
    points = bundle.get("operating_points") or {}
    hp = points.get("high_precision") or {}
    hr = points.get("high_recall") or {}
    hp_threshold = float(hp.get("threshold", bundle["binary_threshold"]))
    hr_threshold = hr.get("threshold")
    flagged = probability >= hp_threshold
    flagged_hr = (
        probability >= float(hr_threshold)
        if hr_threshold is not None else flagged
    )
    unknown_threshold = float(bundle["unknown_family_confidence"])
    unknown = flagged & (family_conf < unknown_threshold)
    return {
        "transformed": transformed,
        "selected_names": selected_names,
        "raw_score": raw_score,
        "attack_probability": probability,
        "family_labels": family_labels,
        "family_confidence": family_conf,
        "thresholds": {
            "high_precision": hp_threshold,
            "high_recall": (
                float(hr_threshold) if hr_threshold is not None else None
            ),
        },
        "flagged_high_precision": flagged,
        "flagged_high_recall": flagged_hr,
        "unknown_anomaly": unknown,
        "predicted_threat_class": np.where(
            flagged,
            np.where(unknown, "UNKNOWN_ANOMALY", family_labels),
            "benign",
        ),
    }


def prepare_slice(
    csv_path: Path,
    bundle_feature_names: list[str],
    selected_feature_names: list[str] | None = None,
) -> dict:
    """Load one slice CSV, map schema, clean like the 2017 pipeline."""
    frame = pd.read_csv(csv_path, encoding="cp1252", low_memory=False)
    frame.columns = [str(c).strip() for c in frame.columns]
    renamed, mapped, unmapped = cic2018.rename_frame(frame)

    label_col = next(
        (c for c in renamed.columns if normalize_name(c) == "label"), None
    )
    if label_col is None:
        raise ValueError(f"{csv_path.name}: no Label column")
    raw_labels = renamed[label_col].map(cic2018.normalize_raw_label)

    metadata_cols = {
        "timestamp", "source_ip", "destination_ip", "source_port",
        "destination_port", "flow_id",
    }
    feature_source_columns = [
        c for c in renamed.columns
        if c != label_col and normalize_name(c) not in metadata_cols
        and normalize_name(c) != "label"
    ]
    features = make_features(
        renamed,
        feature_source_columns,
        window_feature_mode="none",
    )
    produced_columns = list(features.columns)
    availability = cic2018.feature_availability(
        bundle_feature_names, produced_columns
    )
    selected_availability = cic2018.selected_feature_availability(
        selected_feature_names or bundle_feature_names, produced_columns
    )

    # Same cleaning as detector.train._read_capture_chunks: coerce to numeric,
    # inf->NaN, drop rows with any NaN across the *computed* feature set.
    numeric = features.apply(pd.to_numeric, errors="coerce")
    numeric = numeric.replace([np.inf, -np.inf], np.nan)
    valid = numeric.notna().all(axis=1) & raw_labels.notna()
    clean_features = numeric.loc[valid]
    clean_labels = raw_labels.loc[valid].astype(str)

    # Align to the bundle's expected input columns; unmapped/missing features
    # stay NaN (median-imputed by the preprocessor, as in serving).
    aligned = clean_features.reindex(columns=bundle_feature_names)

    label_info = [cic2018.map_cic2018_label(v) for v in clean_labels]
    families = np.asarray([info["family"] for info in label_info], dtype=object)
    explicit = np.asarray([info["explicit"] for info in label_info], dtype=bool)

    has_src = any(normalize_name(c) in {"srcip", "sourceip"} for c in renamed.columns)
    has_dst = any(normalize_name(c) in {"dstip", "destinationip"} for c in renamed.columns)
    has_ts = any(normalize_name(c) == "timestamp" for c in renamed.columns)

    return {
        "features": aligned,
        "raw_labels": clean_labels.to_numpy(),
        "families": families,
        "label_explicit": explicit,
        "rows_in": int(len(frame)),
        "rows_clean": int(len(aligned)),
        "rows_dropped": int((~valid).sum()),
        "unmapped_columns": unmapped,
        "mapped_columns": mapped,
        "has_src_ip": bool(has_src),
        "has_dst_ip": bool(has_dst),
        "has_timestamp": bool(has_ts),
        "availability": availability,
        "selected_availability": selected_availability,
        "label_column": label_col,
    }


def per_label_metrics(
    prepared: dict, scores_out: dict, fpr_thresholds: dict[str, float]
) -> dict:
    """One-vs-rest per-original-label metrics at both operating points and at
    the file-level 1%/5% FPR thresholds."""
    raw_labels = prepared["raw_labels"]
    scores = scores_out["attack_probability"]
    thresholds = scores_out["thresholds"]
    result: dict[str, dict] = {}
    for label in sorted(set(raw_labels)):
        if label == "Benign":
            continue
        mask = raw_labels == label
        support = int(mask.sum())
        if support == 0:
            continue
        entry: dict[str, Any] = {"support": support}
        for point_name in ("high_precision", "high_recall"):
            threshold = thresholds.get(point_name)
            if threshold is None:
                continue
            predicted = scores >= threshold
            tp = int(np.sum(predicted & mask))
            fp = int(np.sum(predicted & ~mask))
            fn = int(np.sum(~predicted & mask))
            tn = int(np.sum(~predicted & ~mask))
            entry[point_name] = {
                "recall": float(tp / max(1, tp + fn)),
                "precision": float(tp / max(1, tp + fp)),
                "fpr": float(fp / max(1, fp + tn)),
                "recall_wilson95": wilson_interval(tp, tp + fn),
            }
        for fpr_target, threshold in fpr_thresholds.items():
            predicted = scores >= threshold
            tp = int(np.sum(predicted & mask))
            fn = int(np.sum(~predicted & mask))
            entry[f"recall_at_{fpr_target}"] = {
                "threshold": float(threshold),
                "recall": float(tp / max(1, tp + fn)),
                "recall_wilson95": wilson_interval(tp, tp + fn),
            }
        result[label] = entry
    return result


def drift_psi(
    transformed: np.ndarray, selected_names: list[str]
) -> dict:
    reference = json.loads(
        (MODELS_DIR / "drift_reference.json").read_text(encoding="utf-8")
    )
    feature_edges = reference.get("feature_edges") or {}
    expected = reference.get("expected_feature_proportions") or {}
    per_feature: dict[str, float] = {}
    missing_reference: list[str] = []
    for index, name in enumerate(selected_names):
        if name not in feature_edges or name not in expected:
            missing_reference.append(name)
            continue
        actual = bin_proportions(
            transformed[:, index], np.asarray(feature_edges[name], dtype=float)
        )
        per_feature[name] = psi_from_histograms(expected[name], actual)
    critical = float(reference.get("critical_psi", 0.25))
    over = {k: v for k, v in per_feature.items() if v > critical}
    return {
        "per_feature": per_feature,
        "n_features_with_reference": len(per_feature),
        "n_selected_features": len(selected_names),
        "missing_reference": missing_reference,
        "critical_psi": critical,
        "n_over_critical": len(over),
        "over_critical": over,
    }


def score_reference() -> dict:
    """2017 reference score distribution from pooled LODO outer-day scores."""
    benign_scores, attack_scores = [], []
    for path in sorted((RESULTS_DIR / "outer_scores").glob("outer_scores_*.npz")):
        data = np.load(path)
        scores = data["scores"].astype(np.float64)
        y = data["y_binary"]
        attack = y == 1
        attack_scores.append(scores[attack])
        benign_scores.append(scores[~attack])
    benign = np.concatenate(benign_scores)
    attack = np.concatenate(attack_scores)

    def quantiles(values):
        return {
            "n": int(len(values)),
            "p05": float(np.quantile(values, 0.05)),
            "p50": float(np.quantile(values, 0.50)),
            "p95": float(np.quantile(values, 0.95)),
            "mean": float(np.mean(values)),
        }
    return {
        "source": "results/outer_scores/*.npz — 2017 leave-one-day-out outer-day scores",
        "reference_model": (
            "deployed detector.joblib (WITH window features) — the tested "
            "base-only variant has no window features, so this comparison "
            "is indicative only, not like-for-like"
        ),
        "benign": quantiles(benign),
        "attack": quantiles(attack),
    }


def family_results(
    prepared: dict, scores_out: dict, bundle_family_labels: list[str]
) -> dict:
    bundle_family_labels = set(bundle_family_labels)
    truth_attack = prepared["families"] != "Benign"
    flagged = scores_out["flagged_high_precision"]
    unknown = scores_out["unknown_anomaly"]
    predicted_families = scores_out["family_labels"]
    mapped_family = prepared["families"]
    result: dict[str, Any] = {"seen": {}, "unseen": {}}
    for family in sorted(set(mapped_family[truth_attack])):
        mask = truth_attack & (mapped_family == family)
        support = int(mask.sum())
        if support == 0:
            continue
        flagged_mask = mask & flagged
        top = pd.Series(predicted_families[flagged_mask]).value_counts()
        entry = {
            "support": support,
            "seen_in_training": family in bundle_family_labels,
            "recall_high_precision": float(np.mean(flagged[mask])),
            "recall_wilson95": wilson_interval(
                int(np.sum(flagged[mask])), support
            ),
            "unknown_anomaly_share": float(np.mean(unknown[mask])),
            "predicted_family_top": (
                {str(k): int(v) for k, v in top.head(5).items()}
            ),
        }
        bucket = "seen" if family in bundle_family_labels else "unseen"
        result[bucket][family] = entry
    seen_attack = truth_attack & np.isin(
        mapped_family, list(bundle_family_labels)
    )
    unseen_attack = truth_attack & ~np.isin(mapped_family, list(bundle_family_labels))
    result["seen_family_unknown_routing_rate"] = (
        float(np.mean(unknown[seen_attack])) if seen_attack.any() else None
    )
    result["unseen_family_unknown_routing_rate"] = (
        float(np.mean(unknown[unseen_attack])) if unseen_attack.any() else None
    )
    result["unseen_family_support"] = int(unseen_attack.sum())
    return result


def compute_gate(file_reports: dict[str, Any]) -> dict[str, Any]:
    """Evaluate the pre-stated external-validation pass rule (step 7).

    PASS iff, on attack files with >=500 eligible attack rows (excluding
    label-quality-risk attacks: FTP-BruteForce, DoS-SlowHTTPTest, and any
    label with <500 rows in the slice):
      1. mean binary recall at 1% FPR >= 70%
      2. worst-file recall at 1% FPR >= 50%
      3. benign FPR at high_precision <= 5% on every file
    """
    gate_files = {}
    for name, report in file_reports.items():
        metrics = report["metrics"]
        attack_support = metrics["support"]["attack"]
        risk_attack = sum(
            info["count"] for info in metrics["label_mapping"].values()
            if info["label_quality_risk"] and info["family"] != "Benign"
        )
        gate_files[name] = {
            "attack_rows": attack_support,
            "risk_attack_rows_excluded": risk_attack,
            "eligible_attack_rows": attack_support - risk_attack,
            "recall_at_1pct_fpr": metrics["gate"][
                "recall_at_1pct_fpr_excluding_risks"
            ],
            "benign_fpr_high_precision": metrics["operating_points"][
                "high_precision"
            ]["fpr"],
        }
    eligible = {
        name: g for name, g in gate_files.items()
        if g["eligible_attack_rows"] >= 500
    }
    recalls = [g["recall_at_1pct_fpr"] for g in eligible.values()]
    fprs = [g["benign_fpr_high_precision"] for g in eligible.values()]
    gate = {
        "rule": (
            "PASS iff on attack files with >=500 eligible attack rows "
            "(excluding label-quality-risk attacks): mean recall@1%FPR >= 0.70, "
            "worst-file recall@1%FPR >= 0.50, benign FPR@high_precision <= 0.05 "
            "on every file"
        ),
        "files": gate_files,
        "eligible_files": sorted(eligible),
        "mean_recall_at_1pct_fpr": (
            float(np.mean(recalls)) if recalls else None
        ),
        "worst_file_recall_at_1pct_fpr": (
            float(np.min(recalls)) if recalls else None
        ),
        "max_benign_fpr_high_precision": (
            float(np.max(fprs)) if fprs else None
        ),
        "result": None,
    }
    if not eligible:
        gate["result"] = "FAIL (no eligible attack files)"
    elif (
        gate["mean_recall_at_1pct_fpr"] >= 0.70
        and gate["worst_file_recall_at_1pct_fpr"] >= 0.50
        and gate["max_benign_fpr_high_precision"] <= 0.05
    ):
        gate["result"] = "PASS"
    else:
        gate["result"] = "FAIL"
    return gate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slice-dir", default="",
                        help="subdirectory of CIC2018_DIR (e.g. 'smoke')")
    parser.add_argument("--model", default=str(MODELS_DIR / "cic2018_baseonly.joblib"))
    parser.add_argument("--out", default=str(RESULTS_DIR / "external_cic2018.json"))
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    slice_root = Path(os.environ.get("CIC2018_DIR", str(DEFAULT_SLICE_DIR)))
    if args.slice_dir:
        slice_root = slice_root / args.slice_dir
    manifest_path = (
        slice_root / "manifest_smoke.json"
        if args.slice_dir == "smoke" else slice_root / "manifest.json"
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    model_path = Path(args.model)
    bundle = artifacts.load_verified_bundle(model_path)
    bundle_feature_names = list(bundle["feature_names"])
    selected_names = list(bundle["preprocessor"].feature_names_)
    log.info(
        "artifact verified: %s (%d input features, %d selected)",
        model_path.name, len(bundle_feature_names), len(selected_names),
    )

    reference = score_reference()
    file_reports: dict[str, Any] = {}
    pooled = {
        "features": [], "raw_labels": [], "families": [],
        "scores": None, "transformed": [],
    }
    per_file_rows = []

    for file_report in manifest["files"]:
        csv_path = slice_root / file_report["slice_csv"]
        log.info("scoring %s", csv_path.name)
        prepared = prepare_slice(
            csv_path, bundle_feature_names, selected_names
        )
        scores_out = score_frame(bundle, prepared["features"])
        truth_attack = prepared["families"] != "Benign"
        scores = scores_out["attack_probability"]

        file_metrics = {
            "support": {
                "rows_in": prepared["rows_in"],
                "rows_clean": prepared["rows_clean"],
                "rows_dropped": prepared["rows_dropped"],
                "benign": int((~truth_attack).sum()),
                "attack": int(truth_attack.sum()),
            },
            "has_src_ip": prepared["has_src_ip"],
            "has_dst_ip": prepared["has_dst_ip"],
            "has_timestamp": prepared["has_timestamp"],
            "unmapped_columns": prepared["unmapped_columns"],
            "availability": prepared["availability"],
            "selected_availability": prepared["selected_availability"],
            "label_counts": {
                str(k): int(v) for k, v in
                pd.Series(prepared["raw_labels"]).value_counts().items()
            },
            "label_mapping": {},
            "operating_points": {},
            "recall_at_fpr": {},
            "ranking": {},
            "calibration_ece": None,
            "score_distribution": {},
            "drift_psi": None,
            "family_results": None,
            "per_label": None,
        }
        # label mapping audit
        unique_labels = sorted(set(prepared["raw_labels"]))
        risk_label_names = set()
        for label in unique_labels:
            info = cic2018.map_cic2018_label(label)
            is_risk = (
                cic2018.is_label_quality_risk(label)
                or int(np.sum(prepared["raw_labels"] == label)) < 500
            )
            if is_risk and info["family"] != "Benign":
                risk_label_names.add(label)
            file_metrics["label_mapping"][label] = {
                "family": info["family"],
                "explicit": info["explicit"],
                "count": int(np.sum(prepared["raw_labels"] == label)),
                "label_quality_risk": bool(is_risk),
            }

        # Gate metrics: recall@1%FPR excluding label-quality-risk attack rows,
        # exactly as the pre-registered rule states.
        risk_mask = np.isin(prepared["raw_labels"], list(risk_label_names))
        eligible_attack = truth_attack & ~risk_mask
        gate_entry = recall_at_fpr(
            scores, truth_attack, 0.01, attack_mask=eligible_attack
        )
        file_metrics["gate"] = {
            "recall_at_1pct_fpr_excluding_risks": gate_entry["recall"],
            "recall_support": gate_entry["recall_support"],
            "excluded_risk_attack_rows": int(
                np.sum(truth_attack & risk_mask)
            ),
            "threshold": gate_entry["threshold"],
        }

        for point_name, flagged in (
            ("high_precision", scores_out["flagged_high_precision"]),
            ("high_recall", scores_out["flagged_high_recall"]),
        ):
            threshold = scores_out["thresholds"][point_name]
            if threshold is None:
                continue
            file_metrics["operating_points"][point_name] = metrics_at_threshold(
                scores, truth_attack, threshold
            )

        fpr_thresholds: dict[str, float] = {}
        for fpr_target in (0.01, 0.05):
            entry = recall_at_fpr(scores, truth_attack, fpr_target)
            file_metrics["recall_at_fpr"][f"fpr_{int(fpr_target*100)}pct"] = entry
            fpr_thresholds[f"fpr_{int(fpr_target*100)}pct"] = entry["threshold"]

        try:
            file_metrics["ranking"] = {
                "roc_auc": float(roc_auc_score(truth_attack.astype(int), scores)),
                "pr_auc": float(average_precision_score(
                    truth_attack.astype(int), scores
                )),
            }
        except ValueError:
            file_metrics["ranking"] = {"roc_auc": None, "pr_auc": None}
        ece, _bins = train._ece(
            np.where(truth_attack, "attack", "benign"), scores
        )
        file_metrics["calibration_ece"] = float(ece)

        for group_name, mask in (("benign", ~truth_attack), ("attack", truth_attack)):
            if mask.any():
                file_metrics["score_distribution"][group_name] = {
                    "n": int(mask.sum()),
                    "p05": float(np.quantile(scores[mask], 0.05)),
                    "p50": float(np.quantile(scores[mask], 0.50)),
                    "p95": float(np.quantile(scores[mask], 0.95)),
                    "mean": float(np.mean(scores[mask])),
                }

        file_metrics["drift_psi"] = drift_psi(
            scores_out["transformed"], scores_out["selected_names"]
        )
        file_metrics["family_results"] = family_results(
            prepared, scores_out, list(bundle["family_labels"])
        )
        file_metrics["per_label"] = per_label_metrics(
            prepared, scores_out, fpr_thresholds
        )

        file_reports[file_report["file"]] = {
            "source_key": file_report["source_key"],
            "size_bytes": file_report["size_bytes"],
            "bytes_downloaded": file_report["bytes_downloaded"],
            "byte_ranges": [
                {"byte_start": c["byte_start"], "byte_end": c["byte_end"],
                 "rows_kept": c.get("rows_kept")}
                for c in file_report["chunks"]
            ],
            "metrics": file_metrics,
        }
        per_file_rows.append((file_report["file"], prepared, scores_out))

    # Pooled metrics across files (natural class mix within each chunk kept).
    all_labels = np.concatenate([p["raw_labels"] for _, p, _ in per_file_rows])
    all_families = np.concatenate([p["families"] for _, p, _ in per_file_rows])
    all_scores = np.concatenate(
        [s["attack_probability"] for _, _, s in per_file_rows]
    )
    all_truth = all_families != "Benign"
    pooled_prepared = {
        "raw_labels": all_labels, "families": all_families,
    }
    hp_threshold = per_file_rows[0][2]["thresholds"]["high_precision"]
    hr_threshold = per_file_rows[0][2]["thresholds"]["high_recall"]
    pooled_flagged_hp = all_scores >= hp_threshold
    pooled_flagged_hr = (
        all_scores >= hr_threshold if hr_threshold is not None
        else pooled_flagged_hp
    )
    pooled_scores_out = {
        "attack_probability": all_scores,
        "thresholds": per_file_rows[0][2]["thresholds"],
        "flagged_high_precision": pooled_flagged_hp,
        "flagged_high_recall": pooled_flagged_hr,
        "unknown_anomaly": np.concatenate(
            [s["unknown_anomaly"] for _, _, s in per_file_rows]
        ),
        "family_labels": np.concatenate(
            [s["family_labels"] for _, _, s in per_file_rows]
        ),
    }
    pooled_metrics = {
        "support": {
            "rows": int(len(all_scores)),
            "benign": int((~all_truth).sum()),
            "attack": int(all_truth.sum()),
        },
        "operating_points": {},
        "recall_at_fpr": {},
        "ranking": {},
        "calibration_ece": None,
        "score_distribution": {},
    }
    for point_name in ("high_precision", "high_recall"):
        threshold = pooled_scores_out["thresholds"][point_name]
        if threshold is None:
            continue
        pooled_metrics["operating_points"][point_name] = metrics_at_threshold(
            all_scores, all_truth, threshold
        )
    pooled_fpr_thresholds: dict[str, float] = {}
    for fpr_target in (0.01, 0.05):
        entry = recall_at_fpr(all_scores, all_truth, fpr_target)
        pooled_metrics["recall_at_fpr"][f"fpr_{int(fpr_target*100)}pct"] = entry
        pooled_fpr_thresholds[f"fpr_{int(fpr_target*100)}pct"] = entry["threshold"]
    pooled_metrics["ranking"] = {
        "roc_auc": float(roc_auc_score(all_truth.astype(int), all_scores)),
        "pr_auc": float(average_precision_score(
            all_truth.astype(int), all_scores
        )),
    }
    ece, _ = train._ece(
        np.where(all_truth, "attack", "benign"), all_scores
    )
    pooled_metrics["calibration_ece"] = float(ece)
    for group_name, mask in (("benign", ~all_truth), ("attack", all_truth)):
        pooled_metrics["score_distribution"][group_name] = {
            "n": int(mask.sum()),
            "p05": float(np.quantile(all_scores[mask], 0.05)),
            "p50": float(np.quantile(all_scores[mask], 0.50)),
            "p95": float(np.quantile(all_scores[mask], 0.95)),
            "mean": float(np.mean(all_scores[mask])),
        }
    pooled_metrics["family_results"] = family_results(
        pooled_prepared, pooled_scores_out, list(bundle["family_labels"])
    )
    pooled_metrics["per_label"] = per_label_metrics(
        pooled_prepared, pooled_scores_out, pooled_fpr_thresholds
    )

    # ---- gate (pre-stated rule; evaluated mechanically, not tuned) --------
    gate = compute_gate(file_reports)

    output = {
        "schema_version": 1,
        "evaluation": "external_validation_cic2018",
        "model": {
            "path": str(Path(args.model).relative_to(ROOT))
            if Path(args.model).is_relative_to(ROOT) else Path(args.model).name,
            "artifact_verified_sha256": True,
            "label": "no window features, not the deployed model",
            "window_feature_mode": "none",
            "deployed_model_tested": False,
            "deployed_model_note": (
                "CIC-IDS-2018 slice files lack Src/Dst IP columns, so the "
                "deployed model's window features cannot be computed; the "
                "frozen base-features-only variant is scored instead."
            ),
        },
        "slice": {
            "manifest": manifest_path.name,
            "smoke": bool(manifest.get("smoke")),
            "bucket": manifest.get("bucket"),
            "note": (
                "Non-random sample: 4 ranged ~40MB chunks per file. Indicative "
                "numbers only, not a full-dataset benchmark."
            ),
        },
        "score_reference_2017": reference,
        "files": file_reports,
        "pooled": pooled_metrics,
        "gate": gate,
    }
    out_path = Path(args.out)
    out_path.write_text(
        json.dumps(output, indent=2, allow_nan=False), encoding="utf-8"
    )
    print(json.dumps({
        "gate": gate["result"],
        "mean_recall_at_1pct_fpr": gate["mean_recall_at_1pct_fpr"],
        "worst_file_recall_at_1pct_fpr": gate["worst_file_recall_at_1pct_fpr"],
        "max_benign_fpr_high_precision": gate["max_benign_fpr_high_precision"],
        "out": str(out_path),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
