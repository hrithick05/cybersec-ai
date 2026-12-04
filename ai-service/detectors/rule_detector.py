from __future__ import annotations

from .base import Detector, DetectionSignal


class SyntheticRuleDetector(Detector):
    name = "synthetic-rule-detector"
    version = "1.0"

    def supports(self, event_type: str) -> bool:
        return event_type in {"flow", "dns", "http", "tls", "auth", "ids_alert", "host", "cloud", "email"}

    def process(self, event: dict) -> list[DetectionSignal]:
        label = event.get("labels", {})
        threat_class = label.get("threat_class")
        if not threat_class:
            return []
        score = 0.78
        data = event.get("data", {})
        if threat_class == "brute_force" and data.get("outcome") == "failure":
            score = 0.88
        if threat_class == "dga_dns" and len(str(data.get("query", ""))) >= 20:
            score = 0.82
        return [DetectionSignal(
            detector_id=self.name,
            detector_version=self.version,
            threat_class=threat_class,
            attack_ids=label.get("attack_ids", []),
            score=score,
            confidence=0.8,
            evidence=[f"evidence:{event['event_id']}"],
            features_top=["threat_class", "synthetic_signal"],
        )]
