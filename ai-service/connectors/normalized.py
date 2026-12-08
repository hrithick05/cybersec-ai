"""Normalized event model for Phase 3 connectors.

Mirrors ``contracts/normalized-event.schema.json`` v2: the five connector
event classes (``network_flow``, ``auth_log``, ``firewall_alert``,
``endpoint_event``, ``server_log``) plus the legacy classes remain valid.
``src``/``dst`` are free-form objects so host/user-only events (e.g. Windows
security logs without an IP) still validate.
"""
from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "2.0"

EventClass = Literal[
    "network_flow",
    "auth_log",
    "firewall_alert",
    "endpoint_event",
    "server_log",
]

# Legacy classes kept for backward compatibility with v1 producers.
LegacyEventType = Literal[
    "flow", "dns", "http", "tls", "auth", "ids_alert", "host", "cloud", "email",
]

EventType = EventClass | LegacyEventType


class Endpoint(BaseModel):
    model_config = ConfigDict(extra="allow")

    ip: str | None = None
    host: str | None = None
    user: str | None = None
    port: int | None = None


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="allow")

    schema_version: str = SCHEMA_VERSION
    event_id: str
    timestamp: str
    source: str
    event_type: EventType
    src: Endpoint = Field(default_factory=Endpoint)
    dst: Endpoint = Field(default_factory=Endpoint)
    protocol: str | None = None
    direction: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    raw_ref: str | None = None
    tenant_id: str | None = None


def content_ref(raw: Any) -> str:
    """Stable short reference for the raw record (no raw content stored)."""
    digest = hashlib.sha256(repr(raw).encode("utf-8", errors="replace")).hexdigest()
    return digest[:16]


def event_id_for(raw: Any, timestamp: str, source: str) -> str:
    digest = hashlib.sha256(
        f"{source}|{timestamp}|{content_ref(raw)}".encode()
    ).hexdigest()
    return f"conn-{digest[:24]}"
