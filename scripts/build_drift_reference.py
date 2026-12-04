"""Build the serving drift reference and calibrate PSI thresholds.

Samples the cleaned day caches, transforms rows through the *deployment*
bundle's preprocessor (same scale the DriftMonitor observes), pools them
into decile-bin references for every selected feature and the calibrated
attack score, then measures the observed day-to-day PSI (each day vs the
pooled other four) to set warning/critical thresholds.

Outputs:
  models/drift_reference.json      — consumed by detector.drift.DriftMonitor
  results/drift_baseline.json      — observed PSI numbers + threshold rule
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector import artifacts, drift, train  # noqa: E402

DAYS = ["Friday", "Monday", "Thursday", "Tuesday", "Wednesday"]
ROWS_PER_DAY = 20_000
CHUNK = 20_000


def _iter_day_rows(cache_dir: Path, day: str, cap: int, benign_only: bool):
    """Yield up to ``cap`` rows for ``day``; deterministic file order.

    ``benign_only`` keeps only ``families == "Benign"`` rows: drift
    thresholds are calibrated on benign traffic so attack-mix changes do
    not masquerade as feature drift.
    """
    day_dir = cache_dir / day
    if not day_dir.is_dir():
        return
    files = sorted(day_dir.glob("*.npz"))
    if not files:
        return
    # Evenly spaced quota per file avoids early-capture time bias.
    quota = max(1, cap // len(files))
    for path in files:
        with np.load(path, allow_pickle=False) as data:
            x = data["x"]
            if benign_only and "families" in data.files:
                mask = data["families"] == "Benign"
                x = x[mask]
        if len(x) <= quota:
            yield x
        else:
            indices = np.linspace(0, len(x) - 1, quota).astype(int)
            yield x[indices]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path,
                        default=ROOT / "models" / "detector.joblib")
    parser.add_argument("--rows-per-day", type=int, default=ROWS_PER_DAY)
    parser.add_argument("--reference-out", type=Path,
                        default=ROOT / "models" / "drift_reference.json")
    parser.add_argument("--baseline-out", type=Path,
                        default=ROOT / "results" / "drift_baseline.json")
    args = parser.parse_args(argv)

    config = train._read_config(train.DEFAULT_CONFIG)
    dataset_dir = train._resolve_dataset_dir(config)
    cache_dir = train._cache_root(dataset_dir, config)
    manifest = json.loads((cache_dir / "manifest.json").read_text())
    print(f"cache: {cache_dir} ({manifest.get('cache_key', '?')})")

    bundle = artifacts.load_verified_bundle(args.model)
    preprocessor = bundle["preprocessor"]
    feature_names = list(getattr(preprocessor, "feature_names_",
                                 bundle["feature_names"]))

    day_blocks: dict[str, np.ndarray] = {}
    pooled_parts = []
    for day in DAYS:
        parts = [block for block in _iter_day_rows(
            cache_dir, day, args.rows_per_day, benign_only=True
        ) if len(block)]
        if not parts:
            continue
        x = np.concatenate(parts).astype(np.float32)
        transformed_parts = []
        for start in range(0, len(x), CHUNK):
            transformed_parts.append(
                preprocessor.transform(x[start:start + CHUNK])
            )
        transformed = np.vstack(transformed_parts)
        day_blocks[day] = transformed
        pooled_parts.append(transformed)
        print(f"{day}: {len(transformed)} rows -> {transformed.shape[1]} features")

    pooled = np.vstack(pooled_parts)
    print(f"pooled reference rows: {len(pooled)}")

    # Score reference + per-day benign scores for observed score PSI.
    def _scores(matrix: np.ndarray) -> np.ndarray:
        parts = []
        for start in range(0, len(matrix), CHUNK):
            block = matrix[start:start + CHUNK]
            raw = train._raw_score(
                bundle["binary_model"], block, bundle["binary_model_kind"]
            )
            parts.append(
                bundle["binary_calibrator"].predict_proba(
                    raw.reshape(-1, 1)
                )[:, 1]
            )
        return np.concatenate(parts)

    pooled_scores = _scores(pooled)
    day_scores = {day: _scores(matrix) for day, matrix in day_blocks.items()}

    reference = drift.build_reference(
        pooled, feature_names, pooled_scores
    )

    # Observed day-to-day PSI: each day vs pooled-other-days, per feature,
    # reported as the max per day (worst-feature drift).
    edges = {
        name: np.asarray(edges_, dtype=float)
        for name, edges_ in reference["feature_edges"].items()
    }
    expected = reference["expected_feature_proportions"]
    observed_max = {}
    observed_mean = {}
    observed_score_max = {}
    score_edges = np.asarray(reference["score_edges"], dtype=float)
    for day, matrix in day_blocks.items():
        others = np.vstack([
            other for other_day, other in day_blocks.items()
            if other_day != day
        ])
        # Reference proportions from the other-days sample itself.
        psis = []
        for index, name in enumerate(feature_names):
            if name not in edges:
                continue
            ref_props = drift.bin_proportions(others[:, index], edges[name])
            day_props = drift.bin_proportions(matrix[:, index], edges[name])
            psis.append(drift.psi_from_histograms(ref_props, day_props))
        observed_max[day] = float(max(psis)) if psis else None
        observed_mean[day] = float(np.mean(psis)) if psis else None
        if len(score_edges):
            other_scores = np.concatenate([
                day_scores[other_day] for other_day in day_blocks
                if other_day != day
            ])
            ref_score_props = drift.bin_proportions(other_scores, score_edges)
            day_score_props = drift.bin_proportions(
                day_scores[day], score_edges
            )
            observed_score_max[day] = float(drift.psi_from_histograms(
                ref_score_props, day_score_props
            ))

    finite_max = [
        v for v in list(observed_max.values()) + list(observed_score_max.values())
        if v is not None
    ]
    max_observed = max(finite_max) if finite_max else 0.0
    # Threshold rule (documented): warning = max(0.10, 1.5x worst observed
    # day-vs-rest max-feature PSI); critical = max(0.25, 4x). Floors match
    # the conventional PSI interpretation bands.
    warning = max(0.10, 1.5 * max_observed)
    critical = max(0.25, 4.0 * max_observed)
    reference["warning_psi"] = float(warning)
    reference["critical_psi"] = float(critical)
    reference["threshold_rule"] = (
        "warning=max(0.10,1.5*max_observed_day_vs_rest_max_feature_psi); "
        "critical=max(0.25,4*same)"
    )
    drift.save_reference(reference, args.reference_out)

    baseline = {
        "schema_version": 1,
        "rows_per_day_cap": args.rows_per_day,
        "pooled_rows": int(len(pooled)),
        "feature_count": len(feature_names),
        "observed_day_vs_rest_max_feature_psi": observed_max,
        "observed_day_vs_rest_mean_feature_psi": observed_mean,
        "observed_day_vs_rest_score_psi": observed_score_max,
        "max_observed_max_psi": max_observed,
        "warning_psi": float(warning),
        "critical_psi": float(critical),
        "note": (
            "Feature and score PSI references use benign rows only "
            "(families == 'Benign') from the cleaned day caches through "
            "the deployment preprocessor. Serving-time PSI is therefore "
            "measured against benign traffic drift; attack-mix shifts "
            "will still move the score PSI and are expected to alert."
        ),
    }
    args.baseline_out.parent.mkdir(parents=True, exist_ok=True)
    args.baseline_out.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
    print(json.dumps(baseline, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
