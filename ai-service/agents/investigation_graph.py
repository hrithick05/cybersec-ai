"""Supervisor graph for the Phase 2 multi-agent investigation.

Topology::

    fetch_context ──► investigation_agent ──► risk_agent ──┐
         (tools/      (LLM analysis)        (severity +    │ needs_reinvestigation
          context)                          impact + TI    │ and budget remains
                                              gate)        ▼
                                              threat_intel ──► persist_analysis
                                              (or skip)        │
                                                                   ▼
                                              response_agent ──► publish_proposal
                                              (or refuse)          │
                                                                   ▼
                                                          await_approval ──► execute/close
                                                                   │
                                                                   ▼
                                                          generate_report ──► END

Specialist agents (investigation, threat_intel, risk, response, reporting)
run through ``agent_runtime.run_agent`` which enforces per-agent timeout,
bounded retry, trace capture, and data-gap degradation. Infrastructure
nodes (fetch_context, persist_analysis, publish_proposal, await_approval,
execute_action, close_rejected) are unchanged mechanics, not agents.
"""
from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any

from langgraph.graph import END, StateGraph
from langgraph.types import interrupt

from agents.agent_runtime import AgentSpec, run_agent
from agents.backend import BackendClient
from agents.investigation_agent import make_analysis_node
from agents.investigation_models import InvestigationState
from agents.reporting_agent import SPEC as REPORTING_SPEC
from agents.reporting_agent import run_reporting_agent
from agents.response_agent import ResponseAgent
from agents.risk_agent import MAX_REINVESTIGATIONS, RiskAgent
from agents.threat_intel import ThreatIntelAgent
from agents.llm import generate_json
from agents.response import publish_action_proposal
from agents.response_adapters import build_response_adapter
from agents.tools import create_investigation_tools

_PROMPT_DIR = Path(__file__).with_name("prompts")
logger = logging.getLogger(__name__)


@lru_cache(maxsize=8)
def _read_prompt(filename: str) -> str:
    return (_PROMPT_DIR / filename).read_text(encoding="utf-8")


def _safe_json(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=True, separators=(",", ":"), default=str)
    return raw.replace("<", "\\u003c").replace(">", "\\u003e")


def _is_report_not_resolved(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    return getattr(response, "status_code", None) == 409


def create_investigation_graph(
    backend: BackendClient,
    *,
    generate: Callable[..., Any] = generate_json,
    knowledge_search: Callable[..., list[dict[str, Any]]] = None,  # type: ignore[assignment]
    proposal_publisher: Callable[[dict[str, Any]], None] = publish_action_proposal,
    checkpointer: Any | None = None,
    protected_assets_path: str | Path | None = None,
    ioc_feed_dir: str | Path | None = None,
    external_lookup: Callable[[str], dict[str, Any] | None] | None = None,
    enable_external_lookup: bool | None = None,
    assets_provider: Callable[[], list[dict[str, Any]]] | None = None,
):
    from rag.search import search_knowledge as _default_search

    knowledge_search = knowledge_search or _default_search
    tools = create_investigation_tools(backend, knowledge_search)

    investigation_agent = make_analysis_node(
        generate=generate, read_prompt=_read_prompt, safe_json=_safe_json,
    )
    threat_intel_agent = ThreatIntelAgent(
        knowledge_search,
        generate=generate,
        read_prompt=_read_prompt,
        safe_json=_safe_json,
        feed_dir=ioc_feed_dir,
        external_lookup=external_lookup,
        enable_external=enable_external_lookup,
    )
    if assets_provider is None:
        def assets_provider() -> list[dict[str, Any]]:
            getter = getattr(backend, "get_assets", None)
            return getter() if callable(getter) else []
    risk_agent = RiskAgent(
        generate=generate,
        read_prompt=_read_prompt,
        safe_json=_safe_json,
        assets_provider=assets_provider,
    )
    response_agent = ResponseAgent(
        generate=generate,
        read_prompt=_read_prompt,
        safe_json=_safe_json,
        protected_assets_path=protected_assets_path,
    )

    # -- infrastructure nodes (not agents) -------------------------------

    def fetch_context(state: InvestigationState) -> dict[str, Any]:
        incident_hint = state.get("incident", {})
        incident_id = incident_hint.get("id")
        if not isinstance(incident_id, int) or incident_id <= 0:
            raise ValueError("Investigation requires a positive incident id")
        incident = backend.get_incident(incident_id)
        alerts = backend.get_incident_alerts(incident_id)
        src_ip = incident.get("srcIp") or incident_hint.get("srcIp")
        if src_ip:
            related_logs = tools["get_logs_by_ip"].invoke({"src_ip": src_ip})
            ip_history = tools["check_ip_history"].invoke({"src_ip": src_ip})
        else:
            related_logs = []
            ip_history = {}
        return {
            "incident": incident,
            "alerts": alerts,
            "related_logs": related_logs,
            "ip_history": ip_history,
        }

    def persist_analysis(state: InvestigationState) -> dict[str, Any]:
        analysis = state.get("analysis")
        incident = state.get("incident") or {}
        if not analysis or not incident.get("id"):
            return {"incident": incident}
        saved = backend.save_analysis(
            int(incident["id"]),
            {
                "analysis": analysis["explanation"],
                "mitreTechnique": state.get("mitre_technique"),
                "tactic": state.get("tactic"),
                "severity": state.get("severity") or incident.get("severity") or "MEDIUM",
                "analysisConfidence": analysis["confidence"],
                "severityJustification": state.get("severity_justification") or "",
                "evidence": state.get("evidence", []),
                "agentTrace": state.get("agent_trace", []),
            },
        )
        return {"incident": saved}

    def publish_proposal(state: InvestigationState) -> dict[str, Any]:
        incident = state["incident"]
        proposal = state["proposal"]
        proposal_id = state["proposal_id"]
        incident_id = incident.get("id")
        trace = state.get("agent_trace") or []
        if isinstance(incident_id, int) and trace:
            try:
                backend.save_agent_trace(incident_id, trace)
            except Exception:
                logger.exception(
                    "Could not persist agent trace before approval for incident %s",
                    incident_id,
                )
        proposal_event = {
            "proposalId": proposal_id,
            "incidentId": incident.get("id"),
            "actionType": proposal["action_type"],
            "target": proposal["target"],
            "reasoning": proposal["reasoning"],
            "risk": proposal["risk"],
            "alternatives": proposal["alternatives"],
            "incidentTitle": incident.get("title"),
            "incidentSummary": incident.get("summary"),
            "severity": state.get("severity"),
            "evidence": state.get("evidence", []),
            "mitreTechnique": state.get("mitre_technique"),
            "tactic": state.get("tactic"),
            "tenantId": state.get("tenant_id"),
        }
        backend.update_status(int(incident["id"]), "PENDING_APPROVAL")
        try:
            proposal_publisher(proposal_event)
        except Exception:
            backend.update_status(int(incident["id"]), "INVESTIGATING")
            raise
        return {
            "proposal_id": proposal_id,
            "proposal": proposal,
            "status": "PENDING_APPROVAL",
        }

    def await_approval(_state: InvestigationState) -> dict[str, Any]:
        response = interrupt({
            "proposal_id": _state["proposal_id"],
            "action": _state["proposal"],
        })
        if not isinstance(response, dict):
            raise TypeError("Approval resume payload must be an object")
        if response.get("proposalId") != _state["proposal_id"]:
            raise ValueError("Approval proposal id does not match the waiting graph")
        decision = response.get("decision")
        if decision not in {"APPROVED", "REJECTED"}:
            raise ValueError("Approval decision must be APPROVED or REJECTED")
        action_id = response.get("actionId")
        if not isinstance(action_id, int) or isinstance(action_id, bool) or action_id <= 0:
            raise ValueError("Approval resume requires a positive actionId")
        decision_timestamp = response.get("decidedAt")
        if decision_timestamp is not None and not isinstance(decision_timestamp, str):
            raise TypeError("Approval decision timestamp must be a string")
        return {
            "decision": decision,
            "decision_comment": str(response.get("comment", "")),
            "action_id": action_id,
            "decision_timestamp": decision_timestamp,
        }

    def execute_action(state: InvestigationState) -> dict[str, Any]:
        if state.get("decision") != "APPROVED":
            raise ValueError("Only an approved action can execute")
        proposal = state.get("proposal") or {}
        action_type = proposal.get("action_type")
        if action_type not in {"BLOCK_IP", "DISABLE_ACCOUNT", "ISOLATE_HOST"}:
            raise ValueError("No response executor exists for this action type")
        if action_type != "BLOCK_IP":
            raise ValueError("This action type is proposed but not enabled for execution")

        mode = os.getenv("AEGISMESH_RESPONSE_ADAPTER_MODE", "SIMULATED")
        adapter = build_response_adapter(
            mode=mode,
            simulated_executor=backend.execute_simulated_block,
        )
        action = {
            "action_id": int(state["action_id"]),
            "tenant_id": state.get("tenant_id", "default"),
            "target": proposal.get("target"),
            "ttl_seconds": int(proposal.get("parameters", {}).get("ttl_seconds", 3600)),
        }
        result = adapter.execute(action)
        if mode.upper() == "DRY_RUN":
            backend.execute_dry_run(int(state["action_id"]), result)
            execution = {"mode": "DRY_RUN", **result}
        else:
            execution = {"mode": mode.upper(), **result}
        updated_incident = backend.update_status(
            int(state["incident"]["id"]), "ACTIONED"
        )
        incident = {**state["incident"], **updated_incident}
        return {
            "execution": execution,
            "incident": incident,
            "status": "ACTIONED",
        }

    def close_rejected(state: InvestigationState) -> dict[str, Any]:
        if state.get("decision") != "REJECTED":
            raise ValueError("Rejected path requires a REJECTED decision")
        updated_incident = backend.update_status(
            int(state["incident"]["id"]), "INVESTIGATING"
        )
        incident = {**state["incident"], **updated_incident}
        return {
            "execution": {"mode": "NOT_EXECUTED", "status": "REJECTED"},
            "incident": incident,
            "status": "INVESTIGATING",
        }

    def generate_report(state: InvestigationState) -> dict[str, Any]:
        update = run_agent(REPORTING_SPEC, state, run_reporting_agent)
        # Persist the complete per-agent trace once the investigation is done.
        trace = update.get("agent_trace") or state.get("agent_trace")
        incident_id = (state.get("incident") or {}).get("id")
        report = update.get("report")
        if report is not None and isinstance(incident_id, int):
            # Backend persistence stays outside the agent boundary. The
            # backend only accepts reports for ACTIONED/INVESTIGATING
            # incidents; investigations that end without a resolved action
            # leave the incident OPEN, so the 409 is expected and must not
            # bubble up into consumer retries or the DLQ.
            try:
                saved = backend.save_report(incident_id, report)
                update["report_id"] = saved["id"]
                update["report_persisted"] = True
            except Exception as ex:
                if _is_report_not_resolved(ex):
                    logger.info(
                        "Report for incident %s not persisted: %s",
                        incident_id,
                        ex,
                    )
                    update["report_id"] = None
                    update["report_persisted"] = False
                else:
                    raise
        if trace and isinstance(incident_id, int):
            try:
                backend.save_agent_trace(incident_id, trace)
            except Exception:
                # Trace persistence is best-effort; never fail the report.
                pass
        return update

    # -- specialist agent nodes ------------------------------------------

    def investigation_node(state: InvestigationState) -> dict[str, Any]:
        update = run_agent(
            AgentSpec(name="investigation"), state, investigation_agent,
        )
        # Clear the re-investigation signals so a failed risk agent on the
        # next pass cannot loop forever on stale state.
        update["needs_reinvestigation"] = False
        update["reinvestigate_hint"] = None
        return update

    def risk_node(state: InvestigationState) -> dict[str, Any]:
        return run_agent(
            AgentSpec(name="risk"), state, risk_agent.run,
        )

    def threat_intel_node(state: InvestigationState) -> dict[str, Any]:
        return run_agent(
            AgentSpec(name="threat_intel"), state, threat_intel_agent.run,
        )

    def response_node(state: InvestigationState) -> dict[str, Any]:
        return run_agent(
            AgentSpec(name="response"), state, response_agent.run,
        )

    # -- routing ---------------------------------------------------------

    def route_after_risk(state: InvestigationState) -> str:
        reinvestigations = int(state.get("reinvestigations") or 0)
        if (
            state.get("needs_reinvestigation")
            and reinvestigations <= MAX_REINVESTIGATIONS
        ):
            return "investigation_agent"
        return "threat_intel" if state.get("ti_warranted", True) else "persist_analysis"

    def route_after_response(state: InvestigationState) -> str:
        return "publish_proposal" if state.get("proposal") else "generate_report"

    def route_decision(state: InvestigationState) -> str:
        if state.get("decision") == "APPROVED":
            return "execute_action"
        if state.get("decision") == "REJECTED":
            return "close_rejected"
        raise ValueError("Investigation graph has no valid approval decision")

    workflow = StateGraph(InvestigationState)
    workflow.add_node("fetch_context", fetch_context)
    workflow.add_node("investigation_agent", investigation_node)
    workflow.add_node("risk_agent", risk_node)
    workflow.add_node("threat_intel", threat_intel_node)
    workflow.add_node("persist_analysis", persist_analysis)
    workflow.add_node("response_agent", response_node)
    workflow.add_node("publish_proposal", publish_proposal)
    workflow.add_node("await_approval", await_approval)
    workflow.add_node("execute_action", execute_action)
    workflow.add_node("close_rejected", close_rejected)
    workflow.add_node("generate_report", generate_report)

    workflow.set_entry_point("fetch_context")
    workflow.add_edge("fetch_context", "investigation_agent")
    workflow.add_edge("investigation_agent", "risk_agent")
    workflow.add_conditional_edges(
        "risk_agent", route_after_risk,
        {
            "investigation_agent": "investigation_agent",
            "threat_intel": "threat_intel",
            "persist_analysis": "persist_analysis",
        },
    )
    workflow.add_edge("threat_intel", "persist_analysis")
    workflow.add_edge("persist_analysis", "response_agent")
    workflow.add_conditional_edges(
        "response_agent", route_after_response,
        {"publish_proposal": "publish_proposal", "generate_report": "generate_report"},
    )
    workflow.add_edge("publish_proposal", "await_approval")
    workflow.add_conditional_edges("await_approval", route_decision)
    workflow.add_edge("execute_action", "generate_report")
    workflow.add_edge("close_rejected", "generate_report")
    workflow.add_edge("generate_report", END)
    return workflow.compile(checkpointer=checkpointer)
