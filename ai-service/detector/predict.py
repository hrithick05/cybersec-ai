from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from detector.features import (
    WINDOW_FEATURE_NAMES,
    WINDOW_RATIO_FEATURE_NAMES,
    StreamingSourceWindowFeatures,
    normalize_name,
)
from detector.model_input import model_input_for_estimator

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "detector.joblib"


class Detector:
    """Two-stage CICIDS detector with a dictionary-compatible predict interface."""

    def __init__(self, model_path: Path = MODEL_PATH):
        self.model_path = Path(model_path)
        self.bundle: dict[str, Any] | None = None
        self._source_windows = StreamingSourceWindowFeatures()
        self._source_windows_lock = threading.Lock()
        if self.model_path.exists():
            self.bundle = joblib.load(self.model_path)

    def predict(self, event: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(event, dict):
            raise TypeError("Detector.predict expects an event dictionary")
        if self.bundle is None:
            return {"available": False, "reason": "model_not_trained"}
        event_features = event.get("features", event)
        if not isinstance(event_features, dict):
            raise TypeError("event.features must be a feature-name/value mapping")

        features = dict(event)
        features.update(event_features)
        normalized = {
            normalize_name(name): value
            for name, value in features.items()
            if value is not None
        }
        feature_names = self.bundle["feature_names"]
        window_names = {
            normalize_name(name)
            for name in (*WINDOW_FEATURE_NAMES, *WINDOW_RATIO_FEATURE_NAMES)
        }
        if any(normalize_name(name) in window_names for name in feature_names):
            aliases = {
                "source_ip": ("sourceip", "srcip"),
                "destination_ip": ("destinationip", "dstip"),
                "destination_port": ("destinationport", "dstport"),
                "timestamp": ("timestamp",),
                "duration_us": ("flowduration",),
                "forward_packets": ("totalfwdpackets",),
                "backward_packets": ("totalbackwardpackets",),
                "forward_bytes": ("totallengthoffwdpackets", "subflowfwdbytes"),
                "backward_bytes": ("totallengthofbwdpackets", "subflowbwdbytes"),
                "rst_flag_count": ("rstflagcount",),
                "syn_flag_count": ("synflagcount",),
                "ack_flag_count": ("ackflagcount",),
            }
            metadata: dict[str, Any] = {}
            missing = []
            for name, candidates in aliases.items():
                found = next(
                    (normalized[candidate] for candidate in candidates
                     if candidate in normalized),
                    None,
                )
                if found is None:
                    missing.append(name)
                else:
                    metadata[name] = found
            if missing:
                return {
                    "available": False,
                    "reason": "window_metadata_incomplete",
                    "missing_fields": missing,
                }
            try:
                with self._source_windows_lock:
                    window_values = self._source_windows.observe(metadata)
            except ValueError as exc:
                return {
                    "available": False,
                    "reason": "invalid_window_flow",
                    "detail": str(exc),
                }
            window_by_name = dict(zip(WINDOW_FEATURE_NAMES, window_values.tolist()))
            window_by_name["window_ports_per_flow"] = (
                window_values[1] / window_values[0]
                if window_values[0] > 0 else 0.0
            )
            window_by_name["window_hosts_per_flow"] = (
                window_values[2] / window_values[0]
                if window_values[0] > 0 else 0.0
            )
            normalized.update({
                normalize_name(name): value
                for name, value in window_by_name.items()
            })

        row_values: list[float] = []
        found = 0
        for name in feature_names:
            key = normalize_name(name)
            value = normalized.get(key)
            if value is None:
                value = self._ratio_value(key, normalized)
                if value is not None:
                    found += 1
            else:
                found += 1
            try:
                row_values.append(float(value) if value is not None else float("nan"))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Feature {name!r} must be numeric") from exc

        coverage = found / max(1, len(feature_names))
        if coverage < 0.5:
            return {
                "available": False,
                "reason": "feature_vector_incomplete",
                "feature_coverage": coverage,
            }
        transformed = self.bundle["preprocessor"].transform(
            np.asarray([row_values], dtype=np.float32)
        )
        feature_names = list(
            getattr(
                self.bundle["preprocessor"],
                "feature_names_",
                self.bundle["feature_names"],
            )
        )
        model = self.bundle["binary_model"]
        model_kind = self.bundle["binary_model_kind"]
        model_values = model_input_for_estimator(
            model, transformed, feature_names
        )
        if model_kind == "isolation_forest":
            raw_score = -model.score_samples(model_values)
        else:
            classes = list(model.classes_)
            if "attack" not in classes:
                raise ValueError(f"Binary model has no attack class: {classes}")
            raw_score = model.predict_proba(model_values)[:, classes.index("attack")]
        attack_probability = float(
            self.bundle["binary_calibrator"].predict_proba(raw_score.reshape(-1, 1))[0, 1]
        )
        threshold = float(self.bundle["binary_threshold"])
        is_attack = attack_probability >= threshold
        attack_family: str | None = None
        confidence = 1.0 - attack_probability if not is_attack else 0.0
        isolation_score = float(
            -self.bundle["isolation_model"].score_samples(
                model_input_for_estimator(
                    self.bundle["isolation_model"], transformed, feature_names
                )
            )[0]
        )
        isolation_high = isolation_score >= float(self.bundle["isolation_threshold"])
        threat_class = "benign"
        if is_attack:
            family_values = model_input_for_estimator(
                self.bundle["family_model"], transformed, feature_names
            )
            probabilities = self.bundle["family_model"].predict_proba(
                family_values
            )[0]
            best_index = int(np.argmax(probabilities))
            confidence = float(probabilities[best_index])
            if (
                confidence < float(self.bundle["unknown_family_confidence"])
                or isolation_high
            ):
                attack_family = "UNKNOWN_ANOMALY"
            else:
                attack_family = str(self.bundle["family_labels"][best_index])
            threat_class = attack_family
        return {
            "available": True,
            "threat_class": threat_class,
            "attack_family": attack_family,
            "is_attack": bool(is_attack),
            "confidence": float(confidence),
            "feature_coverage": coverage,
            "attack_probability": attack_probability,
            "attack_threshold": threshold,
            "isolation_score": isolation_score,
            "model_version": self.bundle["model_version"],
        }

    @staticmethod
    def _ratio_value(key: str, features: dict[str, Any]) -> float | None:
        pairs = {
            "ratiofwdbwdpackets": ("totalfwdpackets", "totalbackwardpackets"),
            "ratiofwdbwdbytes": ("totallengthoffwdpackets", "totallengthofbwdpackets"),
            "ratiofwdbytesperpacket": ("totallengthoffwdpackets", "totalfwdpackets"),
            "ratiobwdbytesperpacket": ("totallengthofbwdpackets", "totalbackwardpackets"),
            "ratiosynack": ("synflagcount", "ackflagcount"),
        }
        operands = pairs.get(key)
        if key == "ratioflagactivity":
            flags = ("finflagcount", "synflagcount", "ackflagcount", "rstflagcount")
            if any(name not in features for name in flags):
                return None
            try:
                total = sum(abs(float(features[name])) for name in flags)
            except (TypeError, ValueError):
                return None
            return total / (total + 1.0)
        if operands is None or any(name not in features for name in operands):
            return None
        try:
            numerator, denominator = (float(features[name]) for name in operands)
        except (TypeError, ValueError):
            return None
        return numerator / (abs(denominator) + 1.0)


_default_detector: Detector | None = None


def predict_event(event: dict[str, Any]) -> dict[str, Any]:
    global _default_detector
    if _default_detector is None:
        _default_detector = Detector()
    return _default_detector.predict(event)
