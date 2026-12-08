"""Risk Assessment Agent (Phase 2).

Combines three independent signals into a severity + business-impact
assessment:

1. **Alert severity floor** (``_rule_severity``) — the deterministic minimum
   the system will never go below ("stronger severity wins" is preserved:
   ``final = max(rule_floor, llm_severity)``).
2. **LLM assessment** — ``SeverityAssessment`` including the new
   ``evidence_sufficient`` flag that can request one bounded
   re-investigation.
3. **Per-tenant asset criticality** — the tenant's ``assets`` inventory
   (fetched from the backend, matched by IP/CIDR against incident and alert
   source IPs) feeds a deterministic business-impact score.

Business impact (0-100, documented formula):
``min(100, severity_rank*15 + criticality_rank*20 + global_ip*10 + min(alerts,10))``
where ranks are INFO=0..CRITICAL=4 and ``global_ip`` is 1 when the source is
a globally routable address.
"""
from __future__ import annotations

import ipaddress
import os
from collections.abc import Callable
from html import escape
from typing import Any

from agents.investigation_models import InvestigationState, SeverityAssessment
from agents.llm import generate_json

_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
MAX_REINVESTIGATIONS = int(os.getenv("RISK_MAX_REINVESTIGATIONS", "1"))

# Threat intel is skipped for clearly low-signal incidents: rule floor at or
# below LOW *and* analysis confidence below this threshold.
_TI_MIN_CONFIDENCE = float(os.getenv("TI_MIN_CONFIDENCE", "0.6"))
_TI_MIN_RULE_RANK = int(os.getenv("TI_MIN_RULE_RANK", "2"))  # MEDIUM


def rule_severity(alerts: list[dict[str, Any]], confidence: float) -> str:
    baseline = "INFO"
    for alert in alerts:
        severity = str(alert.get("severity", "")).upper()
        if severity in _SEVERITY_RANK and _SEVERITY_RANK[severity] > _SEVERITY_RANK[baseline]:
            baseline = severity
    confidence_floor = (
        "CRITICAL" if confidence >= 0.98 else
        "HIGH" if confidence >= 0.85 else
        "MEDIUM" if confidence >= 0.65 else
        "LOW" if confidence > 0 else
        "INFO"
    )
    return max(
        (baseline, confidence_floor),
        key=lambda severity: _SEVERITY_RANK[severity],
    )


def _asset_matches(asset_network: str, ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    try:
        if "/" in asset_network:
            network = ipaddress.ip_network(asset_network, strict=False)
            return address.version == network.version and address in network
        return address == ipaddress.ip_address(asset_network)
    except ValueError:
        return False


def _incident_ips(state: InvestigationState) -> list[str]:
    incident = state.get("incident", {})
    ips: list[str] = []
    src = incident.get("srcIp")
    if isinstance(src, str) and src:
        ips.append(src)
    for alert in state.get("alerts", []):
        value = alert.get("srcIp")
        if isinstance(value, str) and value and value not in ips:
            ips.append(value)
    return ips[:20]


def _is_global_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def business_impact(
    severity: str,
    criticality: str | None,
    ips: list[str],
    alert_count: int,
) -> int:
    sev = _SEVERITY_RANK.get(severity, 0)
    crit = _SEVERITY_RANK.get(criticality or "INFO", 0)
    exposure = 10 if any(_is_global_ip(ip) for ip in ips) else 0
    return min(100, sev * 15 + crit * 20 + exposure + min(alert_count, 10))


class RiskAgent:
    """Scores severity and business impact for the investigation."""

    def __init__(
        self,
        *,
        generate: Callable[..., Any] = generate_json,
        read_prompt: Callable[[str], str],
        safe_json: Callable[[Any], str],
        assets_provider: Callable[[], list[dict[str, Any]]] | None = None,
    ) -> None:
        self._generate = generate
        self._read_prompt = read_prompt
        self._safe_json = safe_json
        self._assets_provider = assets_provider

    def _load_assets(self) -> list[dict[str, Any]]:
        if self._assets_provider is None:
            return []
        try:
            assets = self._assets_provider()
        except Exception:
            return []
        return assets if isinstance(assets, list) else []

    def _match_assets(
        self, assets: list[dict[str, Any]], ips: list[str]
    ) -> tuple[str | None, list[str]]:
        best_rank = -1
        best: str | None = None
        matched_names: list[str] = []
        for asset in assets:
            network = str(asset.get("network") or asset.get("cidr") or "")
            if not network:
                continue
            criticality = str(asset.get("criticality") or "").upper()
            if not any(_asset_matches(network, ip) for ip in ips):
                continue
            name = str(asset.get("name") or network)
            if name not in matched_names:
                matched_names.append(name)
            rank = _SEVERITY_RANK.get(criticality, -1)
            if rank > best_rank:
                best_rank = rank
                best = criticality if rank >= 0 else None
        return best, matched_names[:10]

    def run(self, state: InvestigationState) -> dict[str, Any]:
        analysis = state.get("analysis", {})
        confidence = float(analysis.get("confidence", 0.0) or 0.0)
        alerts = state.get("alerts", [])
        floor = rule_severity(alerts, confidence)

        ips = _incident_ips(state)
        criticality, matched_assets = self._match_assets(self._load_assets(), ips)

        context = {
            "alerts": alerts,
            "related_logs": state.get("related_logs", []),
            "ip_history": state.get("ip_history", {}),
            "evidence": state.get("evidence", []),
            "matched_assets": matched_assets,
            "asset_criticality": criticality,
            "reinvestigate_hint": state.get("reinvestigate_hint"),
        }
        prompt = self._read_prompt("score_severity_v1.txt").format(
            rule_severity=floor,
            analysis_json=escape(self._safe_json(analysis), quote=False),
            context_json=escape(self._safe_json(context), quote=False),
        )
        result = self._generate(
            prompt, SeverityAssessment,
            system_prompt=self._read_prompt("system_v1.txt"),
        )
        final_severity = max(
            (floor, result.severity),
            key=lambda severity: _SEVERITY_RANK[severity],
        )
        impact = business_impact(
            final_severity, criticality, ips, len(alerts)
        )
        sufficient = bool(result.evidence_sufficient)
        reinvestigations = int(state.get("reinvestigations") or 0)
        update: dict[str, Any] = {
            "severity": final_severity,
            "rule_severity": floor,
            "severity_justification": result.justification,
            "risk": {
                "severity": final_severity,
                "rule_severity": floor,
                "justification": result.justification,
                "business_impact": impact,
                "asset_criticality": criticality,
                "matched_assets": matched_assets,
                "evidence_sufficient": sufficient,
            },
            "needs_reinvestigation": not sufficient,
            "reinvestigate_hint": (
                None if sufficient else
                "The risk assessment found the evidence insufficient; "
                "re-examine the collected context for gaps."
            ),
            "ti_warranted": (
                _SEVERITY_RANK.get(floor, 0) >= _TI_MIN_RULE_RANK
                or confidence >= _TI_MIN_CONFIDENCE
            ),
        }
        if not sufficient:
            update["reinvestigations"] = reinvestigations + 1
        return update
