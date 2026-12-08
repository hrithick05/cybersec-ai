"""Local GeoIP stub for the impossible-travel rule (Phase 3).

No third-party lookups: a small built-in table of well-known prefixes plus
an optional operator-supplied ``data/geoip.csv``
(``start_ip,end_ip,latitude,longitude,country``). Unknown IPs return
``None`` and the impossible-travel rule simply does not fire — a data gap,
never a guess.
"""
from __future__ import annotations

import csv
import ipaddress
import os
from pathlib import Path
from typing import NamedTuple


class GeoPoint(NamedTuple):
    latitude: float
    longitude: float
    country: str


# Built-in sample table: (network, lat, lon, country). Covers a handful of
# unambiguous anycast/hosting ranges used by the test fixtures; extend via
# GEOIP_CSV for real deployments.
_BUILTIN: list[tuple[str, float, float, str]] = [
    ("8.8.8.0/24", 37.751, -97.822, "US"),       # Google anycast (approx US)
    ("1.1.1.0/24", -33.8688, 151.2093, "AU"),   # Cloudflare Sydney edge
    ("185.220.101.0/24", 55.7558, 37.6173, "RU"),  # known bulletproof range
    ("91.198.174.0/24", 52.3676, 4.9041, "NL"),    # known hosting range
    ("103.75.190.0/24", 22.3193, 114.1694, "HK"), # known hosting range
    ("45.155.204.0/24", 40.7128, -74.006, "US"),   # common VPS range (approx)
]

_networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network,
                    GeoPoint]] | None = None


def _load() -> list:
    global _networks
    if _networks is not None:
        return _networks
    entries: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network,
                        GeoPoint]] = []
    for cidr, lat, lon, country in _BUILTIN:
        try:
            entries.append((ipaddress.ip_network(cidr, strict=False),
                            GeoPoint(lat, lon, country)))
        except ValueError:
            continue
    csv_path = Path(os.getenv("GEOIP_CSV", "data/geoip.csv"))
    if csv_path.is_file():
        try:
            with csv_path.open(newline="", encoding="utf-8") as handle:
                for row in csv.DictReader(handle):
                    try:
                        start = ipaddress.ip_address(row["start_ip"])
                        end = ipaddress.ip_address(row["end_ip"])
                        point = GeoPoint(
                            float(row["latitude"]), float(row["longitude"]),
                            row.get("country", ""))
                    except (KeyError, ValueError):
                        try:
                            network = ipaddress.ip_network(
                                row.get("cidr", ""), strict=False)
                            point = GeoPoint(
                                float(row["latitude"]), float(row["longitude"]),
                                row.get("country", ""))
                            entries.append((network, point))
                        except (KeyError, ValueError):
                            continue
                    else:
                        for network in ipaddress.summarize_address_range(start, end):
                            entries.append((network, point))
        except OSError:
            pass
    _networks = entries
    return entries


def lookup(ip: str) -> GeoPoint | None:
    """Return the geo point for ``ip`` or ``None`` when unknown."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for network, point in _load():
        if address.version == network.version and address in network:
            return point
    return None


def distance_km(a: GeoPoint, b: GeoPoint) -> float:
    """Great-circle distance between two geo points (haversine, km)."""
    import math

    lat1, lon1 = math.radians(a.latitude), math.radians(a.longitude)
    lat2, lon2 = math.radians(b.latitude), math.radians(b.longitude)
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    h = (math.sin(dlat / 2) ** 2
         + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2)
    return 6371.0 * 2 * math.asin(math.sqrt(h))


def reset_cache() -> None:
    """Test hook: drop the loaded table so GEOIP_CSV changes apply."""
    global _networks
    _networks = None
