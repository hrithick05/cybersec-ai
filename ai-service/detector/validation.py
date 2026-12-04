"""Serving-side input validation.

Every event is schema-checked before it reaches the model: required keys,
numeric types and ranges, NaN/Inf rejection, and (when present) protocol
whitelist checks. Malformed events are skipped and logged; poison events are
routed to the dead-letter queue by the caller. No free-text field is ever
used as a model feature.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

import numpy as np

# Protocol values accepted when an event carries an explicit protocol field.
# CICIDS flow records do not include one; the check only fires when present.
KNOWN_PROTOCOLS = {
    "tcp", "udp", "icmp", "icmpv6", "igmp", "gre", "ip", "ipv6", "sctp",
    6, 17, 1, 58, 2, 47, 132,  # common IANA protocol numbers
}

# Generous physical bounds used only to reject corrupt/poison values; they do
# not encode attack knowledge.
_NUMERIC_BOUNDS = {
    "duration_us": (0.0, 86_400_000_000.0),          # <= 1 day in microseconds
    "forward_packets": (0.0, 10_000_000.0),
    "backward_packets": (0.0, 10_000_000.0),
    "forward_bytes": (0.0, 1_000_000_000_000.0),
    "backward_bytes": (0.0, 1_000_000_000_000.0),
}
_FLAG_FIELDS = (
    "rst_flag_count", "syn_flag_count", "ack_flag_count",
    "fin_flag_count", "psh_flag_count", "urg_flag_count",
)


# Aliases from raw CICIDS column names (normalized) to the canonical bounded
# fields, mirroring detector.predict's metadata aliases.
_CANONICAL_ALIASES = {
    "flowduration": "duration_us",
    "totalfwdpackets": "forward_packets",
    "totalbackwardpackets": "backward_packets",
    "totallengthoffwdpackets": "forward_bytes",
    "totallengthofbwdpackets": "backward_bytes",
    "subflowfwdbytes": "forward_bytes",
    "subflowbwdbytes": "backward_bytes",
}


@dataclass
class ValidationResult:
    ok: bool
    features: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    poison: bool = False


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float, np.integer, np.floating)):
        return False
    number = float(value)
    return math.isfinite(number)


def validate_flow_event(
    event: dict[str, Any],
    feature_names: list[str] | None = None,
) -> ValidationResult:
    """Validate one flow event. Never raises on bad input."""
    result = ValidationResult(ok=False)
    if not isinstance(event, dict):
        result.errors.append("event is not a mapping")
        result.poison = True
        return result

    features = event.get("features", event)
    if not isinstance(features, dict):
        result.errors.append("event.features is not a mapping")
        result.poison = True
        return result

    normalized: dict[str, Any] = {}
    for name, value in features.items():
        if value is None:
            continue
        key = "".join(
            ch for ch in str(name).strip().lower() if ch.isalnum()
        )
        normalized[key] = value
    result.features = normalized

    # Protocol whitelist (only when the field is supplied).
    protocol = normalized.get("protocol", normalized.get("ipproto"))
    if protocol is not None:
        if isinstance(protocol, str):
            protocol = protocol.strip().lower()
        if protocol not in KNOWN_PROTOCOLS:
            result.errors.append(f"unknown protocol value: {protocol!r}")
            result.poison = True
            return result

    # Numeric sanity on fields the feature pipeline consumes.
    checked = 0
    for key, value in normalized.items():
        lower = key.lower()
        canonical = _CANONICAL_ALIASES.get(lower, lower)
        if lower in _FLAG_FIELDS or lower.endswith("flagcount"):
            if not _is_finite_number(value):
                result.errors.append(f"non-numeric flag count for {key!r}")
                result.poison = True
                return result
            if float(value) < 0:
                result.errors.append(f"negative flag count for {key!r}")
                result.poison = True
                return result
            checked += 1
        elif canonical in _NUMERIC_BOUNDS:
            if not _is_finite_number(value):
                result.errors.append(f"non-finite or non-numeric {key!r}")
                result.poison = True
                return result
            low, high = _NUMERIC_BOUNDS[canonical]
            number = float(value)
            if number < low or number > high:
                result.errors.append(f"out-of-range {key!r}: {number}")
                result.poison = True
                return result
            checked += 1

    if feature_names:
        present = {
            "".join(ch for ch in str(name).strip().lower() if ch.isalnum())
            for name in feature_names
        }
        coverage = len(present & set(normalized)) / max(1, len(present))
        if coverage < 0.5:
            result.errors.append(
                f"feature coverage {coverage:.3f} below 0.5"
            )
            return result

    if not checked and not feature_names:
        result.errors.append("no numeric flow fields present")
        return result

    result.ok = True
    return result
