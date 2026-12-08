"""Security data connectors (Phase 3).

Parsers turn raw log records into :class:`NormalizedEvent` objects matching
``contracts/normalized-event.schema.json`` v2; the auth rule engine turns
those into detection signals; :class:`ConnectorConsumer` wires it to Kafka.
"""
