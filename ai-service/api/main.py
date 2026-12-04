from fastapi import FastAPI
from prometheus_client import make_asgi_app
from detectors.rule_detector import SyntheticRuleDetector
from simulation.scenarios import generate_events
from ml.predict import predict_event

app = FastAPI(title="AegisMesh AI Service", version="1.0")
app.mount("/metrics", make_asgi_app())


@app.get("/health")
def health() -> dict:
    return {"status": "healthy", "llm_provider": "mock"}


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
    return predict_event(event)
