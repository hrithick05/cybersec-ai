from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import joblib

MODEL_DIR = Path(__file__).resolve().parents[2] / "models"


def _legacy_predict_event(event: dict[str, Any]) -> dict[str, Any]:
    model_path = MODEL_DIR / "classifier.joblib"
    if not model_path.exists():
        return {"available": False, "reason": "model_not_trained"}
    model = joblib.load(model_path)
    metrics_path = MODEL_DIR / "metrics.json"
    if not metrics_path.exists():
        return {"available": False, "reason": "feature_metadata_missing"}
    feature_names = json.loads(metrics_path.read_text(encoding="utf-8")).get("feature_names", [])
    features = event.get("features", {})
    normalized_features = {
        re.sub(r"[^a-z0-9]", "", str(name).lower()): value
        for name, value in features.items()
    }
    matched = [
        normalized_features.get(re.sub(r"[^a-z0-9]", "", str(name).lower()))
        for name in feature_names
    ]
    coverage = sum(value is not None for value in matched) / max(1, len(feature_names))
    if coverage < 0.5:
        return {
            "available": False,
            "reason": "feature_vector_incomplete",
            "feature_coverage": coverage,
        }
    row = [[float(value) if value is not None else 0.0 for value in matched]]
    probabilities = model.predict_proba(row)[0]
    classes = model.classes_
    best_index = int(probabilities.argmax())
    result = {
        "available": True,
        "threat_class": str(classes[best_index]),
        "confidence": float(probabilities[best_index]),
        "feature_coverage": coverage,
    }
    binary_path = MODEL_DIR / "binary_detector.joblib"
    if binary_path.exists():
        binary_model = joblib.load(binary_path)
        binary_probabilities = binary_model.predict_proba(row)[0]
        binary_classes = list(binary_model.classes_)
        attack_index = binary_classes.index("attack")
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        threshold = float(metrics.get("binary_detection", {}).get("threshold", 0.5))
        attack_probability = float(binary_probabilities[attack_index])
        result["is_attack"] = attack_probability >= threshold
        result["attack_probability"] = attack_probability
        result["attack_threshold"] = threshold
    return result


def predict_event(event: dict[str, Any]) -> dict[str, Any]:
    detector_model_path = MODEL_DIR / "detector.joblib"
    if detector_model_path.exists():
        from detector.predict import predict_event as predict_two_stage

        return predict_two_stage(event)
    return _legacy_predict_event(event)
