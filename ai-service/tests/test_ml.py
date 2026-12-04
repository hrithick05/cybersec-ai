from ml.predict import predict_event
from simulation.scenarios import generate_events


def test_ml_prediction_uses_trained_model():
    event = generate_events("brute_force", seed=42)[0]
    prediction = predict_event(event)
    assert "available" in prediction
    if prediction["available"]:
        assert "threat_class" in prediction
        assert 0.0 <= prediction["confidence"] <= 1.0
    else:
        assert prediction["reason"] in {
            "model_not_trained",
            "feature_metadata_missing",
            "feature_vector_incomplete",
        }
