"""Pydantic schemas for the Kafka event contracts.

Network events are produced by ``streaming.producer`` onto ``network.events``.
Detection alerts are produced by ``streaming.detector_service`` onto
``alerts.detected``. Both schemas allow extra fields so producers can attach
operational metadata (capture file, partition hints) without breaking
consumers.
"""

from __future__ import annotations

import math
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class NetworkEvent(BaseModel):
    """One flow record streamed from the CICIDS2017 replay producer."""

    model_config = ConfigDict(extra="allow")

    event_id: str
    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | int | None = None
    features: dict[str, float] = Field(default_factory=dict)
    demo_label: str | None = None

    @field_validator("protocol", mode="before")
    @classmethod
    def normalize_integral_protocol_float(cls, value: Any) -> Any:
        if isinstance(value, float) and math.isfinite(value) and value.is_integer():
            return int(value)
        return value


class DetectionAlert(BaseModel):
    """Alert emitted when the detector scores an event as suspicious."""

    model_config = ConfigDict(extra="allow")

    alert_id: str
    event_id: str
    timestamp: str
    src_ip: str
    dst_ip: str
    attack_type: str
    confidence: float
    model_version: str | None = None
    tenant_id: str


def dumps_model(model: BaseModel) -> str:
    """Serialize a schema model to a JSON string for Kafka payloads."""
    return model.model_dump_json()


def event_to_detector_input(event: NetworkEvent) -> dict[str, Any]:
    """Translate a validated network event into the detector's input shape.

    The detector reads flow metadata (IPs, ports, timestamp, protocol) from
    the top level of the event and numeric features from ``event["features"]``;
    window features are derived inside ``detector.predict`` from the same
    past-only logic used at training time.
    """
    return {
        "correlation_id": event.event_id,
        "event_id": event.event_id,
        "timestamp": event.timestamp,
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "src_port": event.src_port,
        "dst_port": event.dst_port,
        "protocol": event.protocol,
        "features": dict(event.features),
    }
