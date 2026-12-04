from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd


@dataclass(frozen=True)
class FlowRulePredictions:
    labels: np.ndarray
    scores: np.ndarray
    fired_rules: tuple[tuple[str, ...], ...]


class FlowFeatureRuleDetector:
    DEFAULT_THRESHOLDS = {
        "syn_flood_rate": 20.0,
        "scan_breadth": 1.0,
        "brute_force_service_rate": 1.0,
        "high_request_rate": 120.0,
    }

    def __init__(self) -> None:
        self.thresholds = dict(self.DEFAULT_THRESHOLDS)
        self.calibration: dict[str, object] | None = None

    @staticmethod
    def _values(features: pd.DataFrame) -> dict[str, np.ndarray]:
        return {
            name: pd.to_numeric(features[name], errors="coerce").fillna(0).to_numpy()
            if name in features.columns else np.zeros(len(features), dtype=float)
            for name in (
                "window_flow_count",
                "window_distinct_dst_ports",
                "window_distinct_dst_ips",
                "window_short_flow_share",
                "window_syn_only_flow_count",
                "window_same_service_flow_count",
                "flow_duration",
                "syn_flag_count",
                "ack_flag_count",
            )
        }

    @classmethod
    def _severity_scores(cls, features: pd.DataFrame) -> dict[str, np.ndarray]:
        values = cls._values(features)
        syn_valid = (
            (values["syn_flag_count"] > 0) & (values["ack_flag_count"] <= 0)
        )
        breadth = np.maximum(
            values["window_distinct_dst_ports"],
            values["window_distinct_dst_ips"],
        )
        scan_valid = (
            (values["window_flow_count"] >= cls.DEFAULT_THRESHOLDS["scan_breadth"])
            & (breadth > 0)
        )
        brute_valid = values["flow_duration"] < 1_000_000
        return {
            "syn_flood_rate": np.where(
                syn_valid, values["window_syn_only_flow_count"], 0.0
            ),
            "scan_breadth": np.where(
                scan_valid,
                np.minimum(
                    values["window_flow_count"] / 20.0,
                    breadth / 20.0,
                ),
                0.0,
            ),
            "brute_force_service_rate": np.where(
                brute_valid,
                np.minimum(
                    values["window_same_service_flow_count"] / 8.0,
                    values["window_short_flow_share"] / 0.5,
                ),
                0.0,
            ),
            "high_request_rate": values["window_flow_count"],
        }

    def fit(
        self,
        features: pd.DataFrame,
        binary_labels: np.ndarray,
        target_fpr: float = 0.01,
    ) -> "FlowFeatureRuleDetector":
        if not 0 < target_fpr < 1:
            raise ValueError("target_fpr must be between zero and one")
        labels = np.asarray(binary_labels)
        if len(labels) != len(features):
            raise ValueError("Features and labels must have the same number of rows")
        benign = labels == "benign"
        if not benign.any():
            raise ValueError("Rule calibration requires benign training rows")

        severities = self._severity_scores(features)
        thresholds: dict[str, float] = {}
        observed_fprs: dict[str, float] = {}
        for name, scores in severities.items():
            benign_scores = np.sort(scores[benign])
            max_allowed = int(
                np.floor(target_fpr * len(benign_scores) + 1e-12)
            )
            index = len(benign_scores) - max_allowed - 1
            if index < 0:
                boundary = benign_scores[-1]
            else:
                boundary = benign_scores[index]
            threshold = max(
                self.DEFAULT_THRESHOLDS[name],
                float(np.nextafter(boundary, np.inf)),
            )
            firing = benign_scores >= threshold
            while (
                firing.any()
                and float(firing.mean()) > target_fpr + 1e-12
            ):
                threshold = float(
                    np.nextafter(benign_scores[firing].max(), np.inf)
                )
                firing = benign_scores >= threshold
            thresholds[name] = threshold
            observed_fprs[name] = float(np.mean(scores[benign] >= threshold))
            if observed_fprs[name] > target_fpr + 1e-12:
                raise RuntimeError(
                    f"Rule {name} calibration exceeded its training FPR target"
                )
        self.thresholds = thresholds
        self.calibration = {
            "policy": "training-only per-rule benign FPR calibration",
            "target_fpr": float(target_fpr),
            "benign_rows": int(benign.sum()),
            "thresholds": thresholds.copy(),
            "training_benign_fpr_by_rule": observed_fprs,
        }
        return self

    def predict(self, features: pd.DataFrame) -> FlowRulePredictions:
        values = self._values(features)

        severity = self._severity_scores(features)
        syn_flood = (
            (severity["syn_flood_rate"] >= self.thresholds["syn_flood_rate"])
            & (values["syn_flag_count"] > 0)
            & (values["ack_flag_count"] <= 0)
        )
        scan_breadth = (
            severity["scan_breadth"] >= self.thresholds["scan_breadth"]
        )
        brute_force = (
            severity["brute_force_service_rate"]
            >= self.thresholds["brute_force_service_rate"]
        )
        high_request_rate = (
            severity["high_request_rate"] >= self.thresholds["high_request_rate"]
        )

        rules = (
            ("syn_flood_rate", syn_flood, "DoS/DDoS", 0.98),
            ("scan_breadth", scan_breadth, "Recon", 0.92),
            ("brute_force_service_rate", brute_force, "BruteForce", 0.90),
            ("high_request_rate", high_request_rate, "UNKNOWN_ANOMALY", 0.80),
        )
        labels = np.full(len(features), "Benign", dtype=object)
        scores = np.zeros(len(features), dtype=np.float32)
        fired: list[list[str]] = [[] for _ in range(len(features))]
        for rule_name, mask, label, score in rules:
            for index in np.flatnonzero(mask):
                fired[index].append(rule_name)
                if score > scores[index]:
                    labels[index] = label
                    scores[index] = score
        return FlowRulePredictions(
            labels=labels,
            scores=scores,
            fired_rules=tuple(tuple(row) for row in fired),
        )
