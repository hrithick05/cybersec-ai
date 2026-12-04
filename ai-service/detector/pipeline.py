from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.feature_selection import mutual_info_classif
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import RobustScaler

from detector.features import is_shortcut


@dataclass
class FoldPreprocessor:
    max_selected_features: int = 40
    correlation_threshold: float = 0.95
    near_constant_variance: float = 1e-8
    seed: int = 20261201

    def fit(self, values: np.ndarray, labels: np.ndarray, feature_names: list[str]) -> "FoldPreprocessor":
        if values.ndim != 2 or len(values) != len(labels):
            raise ValueError("Feature matrix and labels must have matching rows")
        shortcut_features = [
            name for name in feature_names
            if is_shortcut(name)
        ]
        if shortcut_features:
            raise ValueError(f"Shortcut feature(s) are not allowed: {shortcut_features}")
        if values.shape[1] != len(feature_names):
            raise ValueError("Feature names must match the feature matrix columns")

        self.feature_names_in_ = list(feature_names)
        self.imputer_ = SimpleImputer(strategy="median", keep_empty_features=True)
        imputed = self.imputer_.fit_transform(values)
        self.scaler_ = RobustScaler()
        scaled = self.scaler_.fit_transform(imputed)

        variance = np.nanvar(scaled, axis=0)
        keep = np.flatnonzero(variance > self.near_constant_variance).tolist()
        if not keep:
            raise ValueError("No non-constant features remain in the training fold")
        correlated = set()
        for offset, left in enumerate(keep):
            if left in correlated:
                continue
            for right in keep[offset + 1:]:
                if right in correlated:
                    continue
                correlation = np.corrcoef(scaled[:, left], scaled[:, right])[0, 1]
                if np.isfinite(correlation) and abs(correlation) > self.correlation_threshold:
                    correlated.add(right)
        keep = [index for index in keep if index not in correlated]
        scores = mutual_info_classif(
            scaled[:, keep],
            labels,
            discrete_features=False,
            random_state=self.seed,
        )
        selected_count = min(self.max_selected_features, len(keep))
        order = np.argsort(scores)[::-1][:selected_count]
        self.selected_indices_ = np.asarray([keep[index] for index in order], dtype=int)
        self.feature_names_ = [self.feature_names_in_[index] for index in self.selected_indices_]
        self.n_features_in_ = values.shape[1]
        self.fit_samples_ = len(values)
        return self

    def transform(self, values: np.ndarray) -> np.ndarray:
        if not hasattr(self, "selected_indices_"):
            raise RuntimeError("Preprocessor must be fitted before transform")
        if values.ndim != 2 or values.shape[1] != self.n_features_in_:
            raise ValueError("Input feature shape does not match the fitted preprocessor")
        scaled = self.scaler_.transform(self.imputer_.transform(values))
        return scaled[:, self.selected_indices_]

    def fit_transform(
        self,
        values: np.ndarray,
        labels: np.ndarray,
        feature_names: list[str],
    ) -> np.ndarray:
        return self.fit(values, labels, feature_names).transform(values)


def positive_probability(model: Any, values: np.ndarray, positive_label: Any) -> np.ndarray:
    probabilities = model.predict_proba(values)
    class_index = list(model.classes_).index(positive_label)
    return probabilities[:, class_index]
