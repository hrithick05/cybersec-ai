import os
from pathlib import Path

from detector.drift import DriftMonitor, load_reference
from detector_service import MODEL_PATH, DetectorService
from detectors.rule_detector import SyntheticRuleDetector
from fastapi import FastAPI
from ml.predict import predict_event
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    generate_latest,
)
from simulation.scenarios import generate_events

app = FastAPI(title="AegisMesh AI Service", version="1.0")

_drift_reference_path = Path("models/drift_reference.json")
_drift_monitor = (
    DriftMonitor(load_reference(_drift_reference_path))
    if _drift_reference_path.is_file()
    else None
)

# The CICIDS detector service. SHADOW_MODE=true scores and logs alerts
# without raising incidents (Phase 4 shadow mode).
service = DetectorService(
    MODEL_PATH,
    shadow_mode=os.environ.get("SHADOW_MODE", "false").lower() == "true",
    dlq_path=Path(os.environ["DLQ_PATH"]) if os.environ.get("DLQ_PATH") else None,
    drift_monitor=_drift_monitor,
)

_events = Counter("aegismesh_events_total", "Flow events scored")
_alerts = Counter("aegismesh_alerts_total", "Alerts raised (not in shadow mode)")
_unknown = Counter("aegismesh_unknown_family_total", "UNKNOWN_ANOMALY alerts")
_skipped = Counter("aegismesh_events_skipped_total", "Malformed events skipped")
_dlq = Counter("aegismesh_dlq_total", "Events sent to dead-letter queue")
_latency = Gauge("aegismesh_inference_latency_seconds", "Inference latency")
_model_version = Gauge(
    "aegismesh_model_version_info", "Model version", ["version"]
)
_degraded = Gauge("aegismesh_degraded", "Detector degraded status (1=degraded)")


@app.get("/health")
def health() -> dict:
    snapshot = service.health()
    _degraded.set(1 if snapshot["detector"].get("degraded") else 0)
    version = snapshot["detector"].get("model_version") or "none"
    _model_version.labels(version=version).set(1)
    return snapshot


@app.get("/metrics")
def metrics():
    from fastapi.responses import Response

    snapshot = service.metrics_snapshot()
    _events.set(snapshot["events_total"])
    _alerts.set(snapshot["alerts_total"])
    _unknown.set(snapshot["unknown_family_alerts_total"])
    _skipped.set(snapshot["skipped_events_total"])
    _dlq.set(snapshot["dlq_count"])
    if snapshot["mean_latency_seconds"] is not None:
        _latency.set(snapshot["mean_latency_seconds"])
    version = snapshot.get("model_version") or "none"
    _model_version.labels(version=version).set(1)
    _degraded.set(1 if snapshot.get("degraded") else 0)
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/investigate")
def investigate(threat_class: str = "unknown_anomaly", seed: int = 42) -> dict:
    events = generate_events(threat_class, seed=seed)
    detector = SyntheticRuleDetector()
    signals = [signal for event in events for signal in detector.process(event)]
    return {
        "incident_id": f"synthetic-{threat_class}",
        "signals": signals,
        "ml_predictions": [predict_event(event) for event in events[:5]],
        "grounding": "all signal claims cite synthetic evidence IDs",
        "mode": "offline-synthetic",
    }


@app.post("/predict")
def predict(event: dict) -> dict:
    return service.ingest(event)
