from __future__ import annotations

import json
import re
from collections.abc import Callable
from functools import lru_cache
from html import escape
from pathlib import Path
from typing import Any
from uuid import uuid4

from langgraph.graph import END, StateGraph
from langgraph.types import interrupt
from pydantic import BaseModel
from rag.search import search_knowledge

from agents.backend import BackendClient
from agents.investigation_models import (
    AnalysisOutput,
    InvestigationState,
    MitreSelection,
    ResponseProposal,
    SeverityAssessment,
)
from agents.llm import generate_json
from agents.reporting import build_incident_report
from agents.response import publish_action_proposal
from agents.safety import RESPONSE_ACTION_WHITELIST, is_protected_target
from agents.tools import create_investigation_tools

_PROMPT_DIR = Path(__file__).with_name("prompts")
_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@lru_cache(maxsize=8)
def _read_prompt(filename: str) -> str:
    return (_PROMPT_DIR / filename).read_text(encoding="utf-8")


def _safe_json(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=True, separators=(",", ":"), default=str)
    return raw.replace("<", "\\u003c").replace(">", "\\u003e")


def _validated_output(
    generate: Callable[..., BaseModel],
    prompt: str,
    schema: type[BaseModel],
) -> BaseModel:
    return generate(
        prompt,
        schema,
        system_prompt=_read_prompt("system_v1.txt"),
    )


def _rule_severity(alerts: list[dict[str, Any]], confidence: float) -> str:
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


def create_investigation_graph(
    backend: BackendClient,
    *,
    generate: Callable[..., BaseModel] = generate_json,
    knowledge_search: Callable[..., list[dict[str, Any]]] = search_knowledge,
    proposal_publisher: Callable[[dict[str, Any]], None] = publish_action_proposal,
    checkpointer: Any | None = None,
    protected_assets_path: str | Path | None = None,
):
    tools = create_investigation_tools(backend, knowledge_search)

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

    def analyze(state: InvestigationState) -> dict[str, Any]:
        context = {
            "incident": state.get("incident", {}),
            "alerts": state.get("alerts", []),
            "related_logs": state.get("related_logs", []),
            "ip_history": state.get("ip_history", {}),
        }
        prompt = _read_prompt("analyze_v1.txt").format(
            context_json=escape(_safe_json(context), quote=False),
        )
        result = _validated_output(generate, prompt, AnalysisOutput)
        analysis = result.model_dump()
        return {"analysis": analysis, "evidence": analysis["evidence"]}

    def map_mitre(state: InvestigationState) -> dict[str, Any]:
        analysis = state.get("analysis", {})
        attack_types = sorted({
            str(alert.get("attackType", ""))
            for alert in state.get("alerts", [])
            if alert.get("attackType")
        })
        query = " ".join(
            [str(analysis.get("explanation", "")), *attack_types]
        ).strip()
        retrieved = tools["search_knowledge"].invoke({"query": query, "top_k": 5})
        candidates_by_id: dict[str, dict[str, Any]] = {}
        for result in retrieved:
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
            return {
                "mitre_technique": None,
                "tactic": None,
                "mitre_rationale": "No technique candidates were retrieved.",
                "candidates": [],
            }

        candidates_json = _safe_json(candidates)
        prompt = _read_prompt("map_mitre_v1.txt").format(
            analysis_json=escape(_safe_json(analysis), quote=False),
            candidates_json=candidates_json,
        )
        result = _validated_output(generate, prompt, MitreSelection)
        allowed = {candidate["technique_id"]: candidate for candidate in candidates}
        if result.technique_id is None:
            return {
                "mitre_technique": None,
                "tactic": None,
                "mitre_rationale": result.rationale,
                "candidates": candidates,
            }
        selected = allowed.get(result.technique_id)
        if selected is None:
            return {
                "mitre_technique": None,
                "tactic": None,
                "mitre_rationale": "The selected technique was not among retrieved candidates.",
                "candidates": candidates,
            }
        return {
            "mitre_technique": selected["technique_id"],
            "tactic": selected.get("tactic"),
            "mitre_rationale": result.rationale,
            "candidates": candidates,
        }

    def score_severity(state: InvestigationState) -> dict[str, Any]:
        analysis = state.get("analysis", {})
        confidence = float(analysis.get("confidence", 0.0))
        rule_floor = _rule_severity(state.get("alerts", []), confidence)
        context = {
            "alerts": state.get("alerts", []),
            "related_logs": state.get("related_logs", []),
            "ip_history": state.get("ip_history", {}),
            "evidence": state.get("evidence", []),
        }
        prompt = _read_prompt("score_severity_v1.txt").format(
            rule_severity=rule_floor,
            analysis_json=escape(_safe_json(analysis), quote=False),
            context_json=escape(_safe_json(context), quote=False),
        )
        result = _validated_output(generate, prompt, SeverityAssessment)
        final_severity = max(
            (rule_floor, result.severity),
            key=lambda severity: _SEVERITY_RANK[severity],
        )
        return {
            "severity": final_severity,
            "rule_severity": rule_floor,
            "severity_justification": result.justification,
        }

    def persist_analysis(state: InvestigationState) -> dict[str, Any]:
        analysis = state["analysis"]
        saved = backend.save_analysis(
            int(state["incident"]["id"]),
            {
                "analysis": analysis["explanation"],
                "mitreTechnique": state.get("mitre_technique"),
                "tactic": state.get("tactic"),
                "severity": state["severity"],
                "analysisConfidence": analysis["confidence"],
                "severityJustification": state["severity_justification"],
                "evidence": state.get("evidence", []),
            },
        )
        return {"incident": saved}

    def propose_response(state: InvestigationState) -> dict[str, Any]:
        incident = state.get("incident", {})
        alerts = state.get("alerts", [])
        analysis = state.get("analysis", {})
        prompt = _read_prompt("propose_response_v1.txt").format(
            analysis_json=escape(_safe_json({
                "analysis": analysis,
                "severity": state.get("severity"),
            }), quote=False),
            context_json=escape(_safe_json({
                "incident": incident,
                "alerts": alerts,
            }), quote=False),
        )
        response = _validated_output(generate, prompt, ResponseProposal)
        if response.action_type not in RESPONSE_ACTION_WHITELIST:
            raise ValueError(f"Response action is not permitted: {response.action_type}")

        valid_targets = {
            str(value)
            for value in [incident.get("srcIp"), *(a.get("srcIp") for a in alerts)]
            if value
        }
        if response.target not in valid_targets:
            raise ValueError("Response target must match an incident or alert source IP")
        if is_protected_target(
            response.target,
            protected_assets_path,
            tenant=state.get("tenant_id"),
        ):
            raise ValueError(f"Refusing response against protected target {response.target}")

        return {
            "proposal_id": str(uuid4()),
            "proposal": response.model_dump(),
        }

    def publish_proposal(state: InvestigationState) -> dict[str, Any]:
        incident = state["incident"]
        proposal = state["proposal"]
        proposal_id = state["proposal_id"]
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
            raise ValueError("Only an approved action can be simulated")
        if state.get("proposal", {}).get("action_type") != "BLOCK_IP":
            raise ValueError("No simulated executor exists for this action type")
        result = backend.execute_simulated_block(int(state["action_id"]))
        updated_incident = backend.update_status(
            int(state["incident"]["id"]), "ACTIONED"
        )
        incident = {**state["incident"], **updated_incident}
        return {
            "execution": {"mode": "SIMULATED", **result},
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
        report = build_incident_report(state)
        report_payload = report.model_dump(mode="json", by_alias=True)
        saved = backend.save_report(
            int(state["incident"]["id"]),
            report_payload,
        )
        return {
            "report": report_payload,
            "report_id": saved["id"],
        }

    def route_decision(state: InvestigationState) -> str:
        if state.get("decision") == "APPROVED":
            return "execute_action"
        if state.get("decision") == "REJECTED":
            return "close_rejected"
        raise ValueError("Investigation graph has no valid approval decision")

    workflow = StateGraph(InvestigationState)
    workflow.add_node("fetch_context", fetch_context)
    workflow.add_node("analyze", analyze)
    workflow.add_node("map_mitre", map_mitre)
    workflow.add_node("score_severity", score_severity)
    workflow.add_node("persist_analysis", persist_analysis)
    workflow.add_node("propose_response", propose_response)
    workflow.add_node("publish_proposal", publish_proposal)
    workflow.add_node("await_approval", await_approval)
    workflow.add_node("execute_action", execute_action)
    workflow.add_node("close_rejected", close_rejected)
    workflow.add_node("generate_report", generate_report)
    workflow.set_entry_point("fetch_context")
    workflow.add_edge("fetch_context", "analyze")
    workflow.add_edge("analyze", "map_mitre")
    workflow.add_edge("map_mitre", "score_severity")
    workflow.add_edge("score_severity", "persist_analysis")
    workflow.add_edge("persist_analysis", "propose_response")
    workflow.add_edge("propose_response", "publish_proposal")
    workflow.add_edge("publish_proposal", "await_approval")
    workflow.add_conditional_edges("await_approval", route_decision)
    workflow.add_edge("execute_action", "generate_report")
    workflow.add_edge("close_rejected", "generate_report")
    workflow.add_edge("generate_report", END)
    return workflow.compile(checkpointer=checkpointer)
