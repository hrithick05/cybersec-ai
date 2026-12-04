from detectors.rule_detector import SyntheticRuleDetector
from simulation.scenarios import generate_events


def test_detector_positive_and_negative():
    detector = SyntheticRuleDetector()
    positive = generate_events("brute_force", seed=1)[0]
    signals = detector.process(positive)
    assert len(signals) == 1
    assert signals[0]["threat_class"] == "brute_force"

    negative = dict(positive)
    negative["labels"] = {}
    assert detector.process(negative) == []
