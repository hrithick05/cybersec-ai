from __future__ import annotations

import ipaddress
import json
import os
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any


class ResponseAdapter(ABC):
    @abstractmethod
    def propose(self, action: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError


def validated_ip(target: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(target).strip()))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Response target is not a valid IP address: {target}") from exc

    @abstractmethod
    def dry_run(self, action: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def rollback(self, action: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def verify(self, action: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError


class SimulatedAdapter(ResponseAdapter):
    def __init__(self, simulated_executor: Callable[[int], dict[str, Any]]) -> None:
        self._executor = simulated_executor

    def propose(self, action: dict[str, Any]) -> dict[str, Any]:
        return self.dry_run(action)

    def dry_run(self, action: dict[str, Any]) -> dict[str, Any]:
        target = validated_ip(action["target"])
        return {
            "mode": "SIMULATED",
            "before": {"blocked": False},
            "after": {"blocked": True, "target": target, "real": False},
            "rollback": {"operation": "REMOVE_SIMULATED_BLOCK", "target": target},
        }

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        action_id = int(action["action_id"])
        result = self._executor(action_id)
        return {**self.dry_run(action), **result, "real": False, "status": "EXECUTED"}

    def rollback(self, action: dict[str, Any]) -> dict[str, Any]:
        target = validated_ip(action["target"])
        return {
            "mode": "SIMULATED",
            "status": "ROLLED_BACK",
            "before": {"blocked": True, "target": target},
            "after": {"blocked": False},
        }

    def verify(self, action: dict[str, Any]) -> dict[str, Any]:
        return {"mode": "SIMULATED", "verified": True, "real": False}


class DryRunCommandAdapter(ResponseAdapter):
    def propose(self, action: dict[str, Any]) -> dict[str, Any]:
        return self.dry_run(action)

    def dry_run(self, action: dict[str, Any]) -> dict[str, Any]:
        target = validated_ip(action["target"])
        ttl = max(1, int(action.get("ttl_seconds", 3600)))
        iptables = (
            f"iptables -I INPUT -s {target}/32 -m comment --comment "
            f"'aegismesh:{action['action_id']}:ttl={ttl}' -j DROP"
        )
        nftables = (
            f"nft add rule inet filter input ip saddr {target}/32 "
            f"counter drop comment \\\"aegismesh:{action['action_id']}\\\""
        )
        return {
            "mode": "DRY_RUN",
            "before": {"blocked": None, "reason": "no command executed"},
            "after": {"blocked": None, "reason": "dry-run only"},
            "commands": {"iptables": iptables, "nftables": nftables},
            "rollback": {
                "iptables": f"iptables -D INPUT -s {target}/32 -j DROP",
                "nftables": f"nft delete rule inet filter input ip saddr {target}/32 counter drop",
            },
            "ttl_seconds": ttl,
        }

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        result = self.dry_run(action)
        result["status"] = "DRY_RUN_RECORDED"
        result["executed"] = False
        return result

    def rollback(self, action: dict[str, Any]) -> dict[str, Any]:
        return {"mode": "DRY_RUN", "status": "NO_SIDE_EFFECT", "executed": False}

    def verify(self, action: dict[str, Any]) -> dict[str, Any]:
        return {"mode": "DRY_RUN", "verified": True, "executed": False}


class RealAdapter(ResponseAdapter):
    """Feature-gated skeleton. It never executes a command in this implementation."""

    def _guard(self, action: dict[str, Any]) -> None:
        if os.getenv("AEGISMESH_REAL_RESPONSE_ENABLED", "false").lower() not in {"1", "true", "yes"}:
            raise PermissionError("Real response adapter is disabled")

        tenant_settings = json.loads(os.getenv("AEGISMESH_REAL_RESPONSE_TENANTS", "{}"))
        tenant_id = str(action.get("tenant_id", "default"))
        settings = tenant_settings.get(tenant_id)
        if not isinstance(settings, dict) or not settings.get("enabled"):
            raise PermissionError("Real response adapter is not enabled for this tenant")

        allowed = settings.get("allowed_cidrs", [])
        target = ipaddress.ip_address(str(action["target"]))
        if not allowed or not any(target in ipaddress.ip_network(cidr, strict=False) for cidr in allowed):
            raise PermissionError("Target is outside the tenant allowlist")

    def propose(self, action: dict[str, Any]) -> dict[str, Any]:
        self._guard(action)
        return {"mode": "REAL", "status": "NOT_EXECUTED", "skeleton": True}

    def dry_run(self, action: dict[str, Any]) -> dict[str, Any]:
        self._guard(action)
        return DryRunCommandAdapter().dry_run(action)

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        self._guard(action)
        raise NotImplementedError("Real response execution is intentionally unimplemented")

    def rollback(self, action: dict[str, Any]) -> dict[str, Any]:
        self._guard(action)
        raise NotImplementedError("Real response rollback requires an explicit provider adapter")

    def verify(self, action: dict[str, Any]) -> dict[str, Any]:
        self._guard(action)
        return {"mode": "REAL", "verified": False, "skeleton": True}


def build_response_adapter(
    *,
    mode: str,
    simulated_executor: Callable[[int], dict[str, Any]],
) -> ResponseAdapter:
    normalized = str(mode).upper()
    if normalized == "SIMULATED":
        return SimulatedAdapter(simulated_executor)
    if normalized == "DRY_RUN":
        return DryRunCommandAdapter()
    if normalized == "REAL":
        return RealAdapter()
    raise ValueError(f"Unsupported response adapter mode: {mode}")
