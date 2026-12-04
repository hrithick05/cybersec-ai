"""Streaming detector service.

Serving path for live flow events. Window features are computed by the same
past-only 60-second implementation used during training
(`detector.features.StreamingSourceWindowFeatures` / the offline
`compute_past_source_window_features` batch equivalent), inside
`detector.predict.Detector`. State is kept in memory per Detector instance;
callers that need durability should swap the store, the feature logic is
identical either way.
"""

from __future__ import annotations

from pathlib import Path

from detector.predict import MODEL_PATH, Detector, predict_event

__all__ = ["MODEL_PATH", "Detector", "DetectorService", "predict_event"]


class DetectorService:
    """Thin streaming wrapper around the two-stage Detector."""

    def __init__(self, model_path: Path = MODEL_PATH):
        self.detector = Detector(model_path)

    def predict(self, event: dict) -> dict:
        return self.detector.predict(event)
