from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Any

import yaml

WHITELIST = {
    "MONITOR_ONLY", "SNAPSHOT_EVIDENCE", "ESCALATE_TO_HUMAN", "ENRICH", "NO_ACTION",
    "BLOCK_IP", "RATE_LIMIT_IP", "RESTRICT_ACCESS", "SINKHOLE_DOMAIN", "WAF_RULE",
    "FORCE_PASSWORD_RESET", "ISOLATE_DEVICE", "DISABLE_ACCOUNT", "BLOCK_IP_RANGE",
}
RESPONSE_ACTION_WHITELIST = frozenset({"BLOCK_IP"})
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


def protected_assets_path_for(
    tenant: str | None,
    base: str | Path | None = None,
) -> Path:
    """Resolve the protected-asset config for a tenant.

    A tenant-specific override file (``protected_assets.<tenant>.yaml`` next
    to the base config) wins when present; otherwise the shared base config
    applies. Tenants without an override inherit the platform defaults.
    """
    if base is not None:
        base_path = Path(base)
    elif os.getenv("PROTECTED_ASSETS_PATH"):
        base_path = Path(os.environ["PROTECTED_ASSETS_PATH"])
    else:
        base_path = Path(__file__).with_name("protected_assets.yaml")
    if tenant:
        candidate = base_path.with_name(
            f"{base_path.stem}.{tenant}{base_path.suffix}"
        )
        if candidate.is_file():
            return candidate
    return base_path


def is_protected_target(
    target: str,
    config_path: str | Path | None = None,
    tenant: str | None = None,
) -> bool:
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return True

    if not address.is_global or is_protected_ip(target):
        return True

    path = (
        Path(config_path)
        if config_path is not None
        else protected_assets_path_for(tenant)
    )
    try:
        config: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as ex:
        raise RuntimeError(f"Could not read protected asset config: {path}") from ex
    if not isinstance(config, dict):
        raise TypeError("protected asset config must be a YAML object")
    if "critical_ips" not in config or "critical_cidrs" not in config:
        raise ValueError("protected asset config must define critical_ips and critical_cidrs")

    protected_ips = config.get("critical_ips", [])
    protected_cidrs = config.get("critical_cidrs", [])
    if not isinstance(protected_ips, list) or not isinstance(protected_cidrs, list):
        raise TypeError("critical_ips and critical_cidrs must be YAML lists")

    for protected_ip in protected_ips:
        try:
            if address == ipaddress.ip_address(str(protected_ip)):
                return True
        except ValueError as ex:
            raise ValueError(f"Invalid critical IP in {path}: {protected_ip}") from ex

    for cidr in protected_cidrs:
        try:
            network = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError as ex:
            raise ValueError(f"Invalid protected CIDR in {path}: {cidr}") from ex
        if address.version == network.version and address in network:
            return True
    return False
