"""Threat Intelligence Agent (Phase 2).

Offline-first threat intelligence for an investigation:

- IOC / reputation matching against local CSV feeds
  (``TI_IOC_FEED_DIR``, default ``data/ioc_feeds``). Each tenant may ship
  ``{tenant}.csv``; ``global.csv`` is shared. Rows: ``value,type,confidence,
  source`` where ``value`` is an IP or CIDR.
- Optional external reputation lookup, disabled by default
  (``TI_EXTERNAL_LOOKUP=1`` enables it) with a short timeout
  (``TI_LOOKUP_TIMEOUT_SECONDS``, default 2.0) and an in-process cache.
  External failures degrade to a note in the summary — never raise.
- MITRE ATT&CK candidate retrieval + constrained selection, absorbed from
  the old ``map_mitre`` node. RAG search is tenant-scoped by the ambient
  tenant context (Phase 1).

Own tools: ``ioc_feed``, ``mitre_search`` (knowledge_search), and the gated
``external_lookup``. Own decision: which technique (if any) the evidence
supports and which IOCs match. Independent failure domain: the runtime
marks this section as a data gap without failing the investigation.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agents.investigation_models import InvestigationState, MitreSelection
from agents.llm import generate_json
from agents.agent_runtime import AgentSpec

SPEC = AgentSpec(
    name="threat_intel",
    tools=("ioc_feed", "mitre_search", "external_lookup"),
)

_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _feed_dir() -> Path:
    return Path(os.getenv("TI_IOC_FEED_DIR", "data/ioc_feeds"))


def _load_ioc_feed(path: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                value = (row.get("value") or "").strip()
                if not value:
                    continue
                entries.append({
                    "value": value,
                    "type": (row.get("type") or "ioc").strip(),
                    "confidence": (row.get("confidence") or "").strip(),
                    "source": (row.get("source") or path.name).strip(),
                })
    except OSError:
        return []
    return entries


def _entry_matches(entry_value: str, ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    try:
        if "/" in entry_value:
            network = ipaddress.ip_network(entry_value, strict=False)
            return address.version == network.version and address in network
        return address == ipaddress.ip_address(entry_value)
    except ValueError:
        return False


class ThreatIntelAgent:
    """Collects IOC matches and a MITRE mapping for the investigation."""

    def __init__(
        self,
        knowledge_search: Callable[..., list[dict[str, Any]]],
        *,
        generate: Callable[..., Any] = generate_json,
        read_prompt: Callable[[str], str],
        safe_json: Callable[[Any], str],
        feed_dir: str | Path | None = None,
        external_lookup: Callable[[str], dict[str, Any] | None] | None = None,
        enable_external: bool | None = None,
    ) -> None:
        self._knowledge_search = knowledge_search
        self._generate = generate
        self._read_prompt = read_prompt
        self._safe_json = safe_json
        self._feed_dir = Path(feed_dir) if feed_dir is not None else _feed_dir()
        self._external_lookup = external_lookup
        self._enable_external = (
            enable_external
            if enable_external is not None
            else os.getenv("TI_EXTERNAL_LOOKUP", "0").strip() == "1"
        )
        self._external_cache: dict[tuple[str, str], dict[str, Any] | None] = {}

    # -- tools ---------------------------------------------------------

    def ioc_feed(self, tenant: str, ips: list[str]) -> list[dict[str, Any]]:
        """Match source IPs against the tenant + global IOC feeds."""
        matches: list[dict[str, Any]] = []
        candidates = []
        for name in ("global.csv", f"{tenant}.csv"):
            path = self._feed_dir / name
            if path.is_file():
                candidates.extend(_load_ioc_feed(path))
        for ip in ips:
            for entry in candidates:
                if _entry_matches(entry["value"], ip):
                    matches.append({"ip": ip, **entry})
        return matches

    def mitre_search(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        return self._knowledge_search(query, top_k=top_k)

    def external_lookup(self, ip: str) -> dict[str, Any] | None:
        """Optional reputation lookup; disabled unless explicitly enabled."""
        if not self._enable_external:
            return None
        key = ("external", ip)
        if key in self._external_cache:
            return self._external_cache[key]
        result: dict[str, Any] | None = None
        try:
            if self._external_lookup is not None:
                result = self._external_lookup(ip)
            else:
                result = self._default_external_lookup(ip)
        except Exception:
            result = {"error": "external lookup failed"}
        self._external_cache[key] = result
        return result

    def _default_external_lookup(self, ip: str) -> dict[str, Any] | None:
        import httpx

        url = os.getenv("TI_LOOKUP_URL", "").strip()
        if not url:
            return None
        timeout = float(os.getenv("TI_LOOKUP_TIMEOUT_SECONDS", "2"))
        response = httpx.get(url, params={"ip": ip}, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        return data if isinstance(data, dict) else {"raw": data}

    # -- agent -----------------------------------------------------------

    def _incident_ips(self, state: InvestigationState) -> list[str]:
        incident = state.get("incident", {})
        ips = []
        src = incident.get("srcIp")
        if isinstance(src, str) and src:
            ips.append(src)
        for alert in state.get("alerts", []):
            value = alert.get("srcIp")
            if isinstance(value, str) and value and value not in ips:
                ips.append(value)
        return ips[:10]

    def _mitre_candidates(
        self, state: InvestigationState
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        from html import escape

        analysis = state.get("analysis", {})
        attack_types = sorted({
            str(alert.get("attackType", ""))
            for alert in state.get("alerts", [])
            if alert.get("attackType")
        })
        query = " ".join(
            [str(analysis.get("explanation", "")), *attack_types]
        ).strip()
        try:
            retrieved = self.mitre_search(query, top_k=5)
        except Exception:
            # RAG outage degrades only the MITRE section, not IOC results.
            return [], [{"section": "mitre", "error": "knowledge search unavailable"}]
        candidates_by_id: dict[str, dict[str, Any]] = {}
        for result in retrieved or []:
            metadata = result.get("metadata") or {}
            technique_id = metadata.get("technique_id")
            if not isinstance(technique_id, str) or not _TECHNIQUE_ID.fullmatch(technique_id):
                continue
            candidates_by_id.setdefault(technique_id, {
                "technique_id": technique_id,
                "name": metadata.get("title"),
                "tactic": metadata.get("tactic"),
                "text": result.get("text", ""),
            })
        candidates = list(candidates_by_id.values())
        if not candidates:
            return [], []
        prompt = self._read_prompt("map_mitre_v1.txt").format(
            analysis_json=escape(self._safe_json(analysis), quote=False),
            candidates_json=self._safe_json(candidates),
        )
        try:
            result = self._generate(
                prompt, MitreSelection,
                system_prompt=self._read_prompt("system_v1.txt"),
            )
        except Exception:
            return candidates, [{"section": "mitre", "error": "technique selection failed"}]
        allowed = {c["technique_id"]: c for c in candidates}
        selected = allowed.get(result.technique_id) if result.technique_id else None
        return candidates, [{
            "technique_id": selected["technique_id"] if selected else None,
            "tactic": selected.get("tactic") if selected else None,
            "rationale": result.rationale,
            "selected": selected is not None,
        }]

    def run(self, state: InvestigationState) -> dict[str, Any]:
        tenant = str(state.get("tenant_id") or "default")
        ips = self._incident_ips(state)

        ioc_matches = self.ioc_feed(tenant, ips) if ips else []
        external_notes: list[str] = []
        if self._enable_external and ips:
            for ip in ips[:3]:
                lookup = self.external_lookup(ip)
                if lookup:
                    external_notes.append(f"{ip}: {json.dumps(lookup, default=str)[:300]}")

        candidates, mitre = self._mitre_candidates(state)
        mitre_technique = mitre[0].get("technique_id") if mitre else None
        tactic = mitre[0].get("tactic") if mitre else None
        rationale = mitre[0].get("rationale") if mitre else "No technique candidates were retrieved."

        summary_parts = []
        if ioc_matches:
            summary_parts.append(
                f"{len(ioc_matches)} IOC feed match(es) for incident source IPs."
            )
        if mitre_technique:
            summary_parts.append(f"MITRE technique {mitre_technique} ({tactic or 'unknown tactic'}).")
        elif mitre:
            summary_parts.append("No MITRE technique could be confirmed from retrieved candidates.")
        if external_notes:
            summary_parts.append("External reputation lookup was consulted (flag-enabled).")
        summary = " ".join(summary_parts) or "No threat-intelligence indicators were found."

        return {
            "mitre_technique": mitre_technique,
            "tactic": tactic,
            "mitre_rationale": rationale,
            "candidates": candidates,
            "ioc_matches": ioc_matches,
            "threat_intel": {
                "summary": summary,
                "ioc_matches": len(ioc_matches),
                "external_lookup": "enabled" if self._enable_external else "disabled",
                "notes": external_notes[:5],
            },
        }
