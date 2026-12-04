from __future__ import annotations

import ipaddress
import re

WHITELIST = {
    "MONITOR_ONLY", "SNAPSHOT_EVIDENCE", "ESCALATE_TO_HUMAN", "ENRICH", "NO_ACTION",
    "BLOCK_IP", "RATE_LIMIT_IP", "RESTRICT_ACCESS", "SINKHOLE_DOMAIN", "WAF_RULE",
    "FORCE_PASSWORD_RESET", "ISOLATE_DEVICE", "DISABLE_ACCOUNT", "BLOCK_IP_RANGE",
}
TIER_2 = {"ISOLATE_DEVICE", "DISABLE_ACCOUNT", "BLOCK_IP_RANGE"}
INJECTION_MARKERS = re.compile(r"<\s*/?\s*(untrusted_data|system|instruction)\s*>", re.IGNORECASE)


def sanitize_untrusted(value: str, limit: int = 2000) -> str:
    value = INJECTION_MARKERS.sub("[neutralized-tag]", value)
    return value[:limit]


def valid_action(action: str) -> bool:
    return action in WHITELIST


def is_protected_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True
    networks = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.10/32"),
        ipaddress.ip_network("10.0.0.1/32"),
        ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("255.255.255.255/32"),
    ]
    return address.is_loopback or any(address in network for network in networks)
