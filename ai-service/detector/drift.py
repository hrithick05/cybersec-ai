"""Label-free drift monitoring (Phase 4).

Population Stability Index (PSI) per feature and on the calibrated attack
score, computed over a rolling window against a stored training reference.
No labels are used. Warning/critical thresholds are derived from the
observed day-to-day PSI across the five CICIDS capture days; see
``results/drift_baseline.json`` and docs/evaluation.md for how they were
chosen.
"""

from __future__ import annotations

import json
import logging
from collections import deque
from pathlib import Path
from typing import Any

import numpy as np

logger = logging.getLogger("detector.drift")

PSI_EPSILON = 1e-6
DEFAULT_BINS = 10


def psi_from_histograms(
    expected: np.ndarray, actual: np.ndarray, epsilon: float = PSI_EPSILON
) -> float:
    """PSI between two bin-proportion vectors (must sum to ~1)."""
    expected = np.clip(np.asarray(expected, dtype=float), epsilon, None)
    actual = np.clip(np.asarray(actual, dtype=float), epsilon, None)
    expected = expected / expected.sum()
    actual = actual / actual.sum()
    return float(np.sum((actual - expected) * np.log(actual / expected)))


def bin_proportions(
    values: np.ndarray, edges: np.ndarray
) -> np.ndarray:
    """Fraction of values falling into each bin defined by ``edges``.

    Out-of-range values are clipped into the edge bins so drifted data
    lands in the tails instead of vanishing (np.histogram would drop it).
    """
    values = np.asarray(values, dtype=float)
    values = values[np.isfinite(values)]
    if len(values) == 0 or len(edges) == 0:
        return np.zeros(len(edges) + 1)
    clipped = np.clip(values, edges[0], edges[-1])
    counts = np.histogram(clipped, bins=edges)[0].astype(float)
    total = counts.sum()
    if total == 0:
        return np.zeros(len(edges) + 1)
    return counts / total


def decile_edges(values: np.ndarray, bins: int = DEFAULT_BINS) -> np.ndarray:
    """Interior bin edges at equal-mass quantiles of the reference sample."""
    values = np.asarray(values, dtype=float)
    values = values[np.isfinite(values)]
    if len(values) == 0:
        return np.array([], dtype=float)
    quantiles = np.linspace(0.0, 1.0, bins + 1)[1:-1]
    edges = np.unique(np.quantile(values, quantiles))
    return edges.astype(float)


class DriftMonitor:
    """Rolling PSI monitor over selected model features plus the score.

    ``reference`` is a JSON-able dict::

        {
          "feature_names": [...],
          "feature_edges": {name: [edge, ...]},
          "score_edges": [edge, ...],
          "expected_feature_proportions": {name: [p, ...]},
          "expected_score_proportions": [p, ...],
          "warning_psi": float,
          "critical_psi": float,
        }

    ``observe`` is called once per successfully scored event; it never
    raises into the serving path.
    """

    def __init__(
        self,
        reference: dict[str, Any],
        *,
        window_size: int = 10_000,
        min_window: int = 500,
    ) -> None:
        self.reference = reference
        self.window_size = int(window_size)
        self.min_window = int(min_window)
        self.feature_names = list(reference.get("feature_names", []))
        self.feature_edges = {
            name: np.asarray(edges, dtype=float)
            for name, edges in (reference.get("feature_edges") or {}).items()
        }
        self.score_edges = np.asarray(
            reference.get("score_edges") or [], dtype=float
        )
        self.expected_features = {
            name: np.asarray(props, dtype=float)
            for name, props in (
                reference.get("expected_feature_proportions") or {}
            ).items()
        }
        self.expected_score = np.asarray(
            reference.get("expected_score_proportions") or [], dtype=float
        )
        self.warning_psi = float(reference.get("warning_psi", 0.10))
        self.critical_psi = float(reference.get("critical_psi", 0.25))
        self._values: dict[str, deque[float]] = {
            name: deque(maxlen=self.window_size) for name in self.feature_names
        }
        self._scores: deque[float] = deque(maxlen=self.window_size)
        self._name_to_index = {
            name: index for index, name in enumerate(self.feature_names)
        }

    def observe(
        self,
        *,
        feature_names: list[str],
        values: np.ndarray,
        score: float,
    ) -> None:
        values = np.asarray(values, dtype=float)
        if values.ndim != 1:
            return
        for name, value in zip(feature_names, values):
            if name in self._name_to_index:
                self._values[name].append(float(value))
        if np.isfinite(score):
            self._scores.append(float(score))

    def evaluate(self) -> dict[str, Any]:
        if len(self._scores) < self.min_window:
            return {
                "status": "insufficient_window",
                "window_size": len(self._scores),
                "min_window": self.min_window,
                "level": "ok",
            }
        feature_psi: dict[str, float] = {}
        for name, window in self._values.items():
            if name not in self.feature_edges or name not in self.expected_features:
                continue
            if len(window) < self.min_window:
                continue
            actual = bin_proportions(np.asarray(window), self.feature_edges[name])
            feature_psi[name] = psi_from_histograms(
                self.expected_features[name], actual
            )
        score_psi = None
        if len(self.score_edges) and len(self.expected_score):
            score_psi = psi_from_histograms(
                self.expected_score,
                bin_proportions(np.asarray(self._scores), self.score_edges),
            )
        all_psi = [
            value for value in (
                list(feature_psi.values())
                + ([score_psi] if score_psi is not None else [])
            )
            if value is not None and np.isfinite(value)
        ]
        max_psi = max(all_psi) if all_psi else 0.0
        mean_psi = float(np.mean(all_psi)) if all_psi else 0.0
        level = (
            "critical" if max_psi >= self.critical_psi
            else "warning" if max_psi >= self.warning_psi
            else "ok"
        )
        worst = sorted(feature_psi.items(), key=lambda item: -item[1])[:5]
        return {
            "status": "ok",
            "level": level,
            "window_size": len(self._scores),
            "max_psi": float(max_psi),
            "mean_psi": mean_psi,
            "score_psi": score_psi,
            "warning_psi": self.warning_psi,
            "critical_psi": self.critical_psi,
            "top_features": [
                {"feature": name, "psi": float(value)} for name, value in worst
            ],
        }

    def health(self) -> dict[str, Any]:
        return {
            "window_size": len(self._scores),
            "min_window": self.min_window,
            "warning_psi": self.warning_psi,
            "critical_psi": self.critical_psi,
            "tracked_features": len(self.feature_names),
        }


def build_reference(
    feature_matrix: np.ndarray,
    feature_names: list[str],
    scores: np.ndarray | None = None,
    *,
    bins: int = DEFAULT_BINS,
) -> dict[str, Any]:
    """Construct a drift reference from reference-distribution samples."""
    matrix = np.asarray(feature_matrix, dtype=np.float64)
    feature_edges: dict[str, list[float]] = {}
    expected: dict[str, list[float]] = {}
    for index, name in enumerate(feature_names):
        column = matrix[:, index] if matrix.ndim == 2 else matrix
        edges = decile_edges(column, bins)
        feature_edges[name] = [float(edge) for edge in edges]
        proportions = bin_proportions(column, edges)
        expected[name] = [float(value) for value in proportions]
    score_edges: list[float] = []
    expected_score: list[float] = []
    if scores is not None:
        score_array = np.asarray(scores, dtype=np.float64)
        edges = decile_edges(score_array, bins)
        score_edges = [float(edge) for edge in edges]
        expected_score = [
            float(value) for value in bin_proportions(score_array, edges)
        ]
    return {
        "feature_names": list(feature_names),
        "feature_edges": feature_edges,
        "score_edges": score_edges,
        "expected_feature_proportions": expected,
        "expected_score_proportions": expected_score,
    }


def save_reference(reference: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(reference, indent=2), encoding="utf-8")


def load_reference(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
