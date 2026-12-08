"""Reporting Agent (Phase 2).

Wraps the deterministic, state-grounded ``build_incident_report`` with the
shared agent runtime so report generation gets the same timeout/trace
treatment. The report content itself stays deterministic — no LLM — and now
includes the threat-intelligence and risk-assessment sections plus every
data gap recorded along the way.
"""
from __future__ import annotations

from typing import Any

from agents.agent_runtime import AgentSpec
from agents.investigation_models import InvestigationState
from agents.reporting import build_incident_report

SPEC = AgentSpec(name="reporting", retries=0, timeout_seconds=60)


def run_reporting_agent(state: InvestigationState) -> dict[str, Any]:
    """Build the deterministic incident report payload.

    Only the build step is agent-wrapped; persisting via ``backend.save_report``
    stays an infrastructure concern in the graph so backend outages keep the
    existing retry semantics instead of degrading to a data gap.
    """
    report = build_incident_report(state)
    return {"report": report.model_dump(mode="json", by_alias=True)}
