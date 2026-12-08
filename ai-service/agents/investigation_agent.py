"""Investigation Agent (Phase 2).

Core analysis stage: consumes the fetched incident context (incident,
alerts, related logs, IP history — gathered by the shared ``fetch_context``
tool/source, not by this agent) and produces the structured
``AnalysisOutput`` (explanation, evidence, confidence).

Own tools (declared, injected at graph construction): ``get_logs_by_ip``,
``check_ip_history``, ``related_incident_search`` (the backend IP-history
endpoint). Own decision: the analysis itself. Independent failure domain:
the runtime degrades this section to a data gap; LLM infra failures still
propagate for the pending-analysis retry path.
"""
from __future__ import annotations

from collections.abc import Callable
from html import escape
from typing import Any

from agents.agent_runtime import AgentSpec
from agents.investigation_models import AnalysisOutput, InvestigationState
from agents.llm import generate_json

SPEC = AgentSpec(
    name="investigation",
    tools=("get_logs_by_ip", "check_ip_history", "related_incident_search"),
)


def make_analysis_node(
    *,
    generate: Callable[..., Any] = generate_json,
    read_prompt: Callable[[str], str],
    safe_json: Callable[[Any], str],
) -> Callable[[InvestigationState], dict[str, Any]]:
    def analyze(state: InvestigationState) -> dict[str, Any]:
        context = {
            "incident": state.get("incident", {}),
            "alerts": state.get("alerts", []),
            "related_logs": state.get("related_logs", []),
            "ip_history": state.get("ip_history", {}),
        }
        hint = state.get("reinvestigate_hint")
        if hint:
            context["reinvestigation_hint"] = hint
        prompt = read_prompt("analyze_v1.txt").format(
            context_json=escape(safe_json(context), quote=False),
        )
        result = generate(
            prompt, AnalysisOutput,
            system_prompt=read_prompt("system_v1.txt"),
        )
        analysis = result.model_dump()
        return {"analysis": analysis, "evidence": analysis["evidence"]}

    return analyze
