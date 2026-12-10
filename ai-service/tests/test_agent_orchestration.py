"""Phase 2 supervisor-graph orchestration tests.

Covers the acceptance surface that the per-stage tests do not: conditional
routing (threat-intel skip, bounded re-investigation), per-agent failure
degradation vs. infra propagation, the persisted agent trace, and the
extended report payload.
"""
from __future__ import annotations

import json
import time
from typing import Any

from agents.agent_runtime import AgentSpec, run_agent
from agents.investigation import InvestigationRunner
from agents.investigation_graph import create_investigation_graph
from agents.investigation_models import (
    AnalysisOutput,
    MitreSelection,
    ResponseProposal,
    SeverityAssessment,
)
from agents.reporting import ReportOutput
from agents.llm import LLMProviderUnavailable
from test_investigation_agent import FakeBackend, _checkpointer, _knowledge


def test_agent_runtime_uses_high_resolution_duration_measurement():
    def timed_agent(_state: dict[str, Any]) -> dict[str, Any]:
        time.sleep(0.01)
        return {}

    update = run_agent(
        AgentSpec(name="timed", timeout_seconds=1, retries=0),
        {},
        timed_agent,
    )

    assert update["agent_trace"][0]["duration_ms"] >= 5


def _report() -> ReportOutput:
    return ReportOutput(
        executiveSummary="Summary.",
        timeline=[],
        affectedAssets=["8.8.8.8"],
        attackDescription="Description.",
        mitreMapping={"techniqueId": "T1110", "tactic": "Credential Access", "rationale": "r"},
        actionsTaken=[],
        recommendations=[],
        lessonsLearned=[],
        dataGaps=[],
    )


def _dispatch_generate(
    *,
    confidence: float = 0.9,
    severity: str = "HIGH",
    evidence_sufficient: bool = True,
    fail_on: type | None = None,
    fail_with: Exception | None = None,
) -> Any:
    """A ``generate`` replacement that returns valid model instances.

    Dispatches on the requested Pydantic model so tests control every agent
    without depending on provider prompt ordering.
    """
    calls: dict[str, int] = {"AnalysisOutput": 0, "SeverityAssessment": 0,
                             "MitreSelection": 0, "ResponseProposal": 0,
                             "ReportOutput": 0}

    def generate(prompt: str, model: type, **kwargs: Any) -> Any:
        calls[model.__name__] = calls.get(model.__name__, 0) + 1
        if fail_on is model:
            raise fail_with or RuntimeError(f"{model.__name__} exploded")
        if model is AnalysisOutput:
            return AnalysisOutput(
                explanation="Repeated failed logins indicate brute force.",
                evidence=["e1"],
                confidence=confidence,
            )
        if model is SeverityAssessment:
            return SeverityAssessment(
                severity=severity,
                justification="justified",
                evidence_sufficient=evidence_sufficient,
            )
        if model is MitreSelection:
            return MitreSelection(technique_id="T1110", rationale="match")
        if model is ResponseProposal:
            return ResponseProposal(
                action_type="BLOCK_IP",
                target="8.8.8.8",
                reasoning="reason",
                risk="risk",
                alternatives=["Monitor"],
            )
        if model is ReportOutput:
            return _report()
        raise AssertionError(f"unexpected model {model}")

    generate.calls = calls  # type: ignore[attr-defined]
    return generate


def _runner_for(
    backend: FakeBackend,
    generate: Any,
    **graph_kwargs: Any,
) -> InvestigationRunner:
    graph = create_investigation_graph(
        backend,
        generate=generate,
        knowledge_search=_knowledge,
        proposal_publisher=backend.proposals.append,
        checkpointer=_checkpointer(),
        **graph_kwargs,
    )
    return InvestigationRunner(backend, graph=graph)


class LowSignalBackend(FakeBackend):
    """Incident whose alerts floor below the threat-intel threshold."""

    def get_incident(self, incident_id: int) -> dict[str, Any]:
        incident = super().get_incident(incident_id)
        incident["severity"] = "LOW"
        return incident

    def get_incident_alerts(self, incident_id: int) -> list[dict[str, Any]]:
        return [{
            "alertId": "alert-low",
            "srcIp": "8.8.8.8",
            "attackType": "Port Scan",
            "severity": "LOW",
            "confidence": 0.4,
            "dstIp": "10.0.0.10",
            "timestamp": "2026-12-06T11:03:00Z",
        }]


def test_threat_intel_is_skipped_for_low_signal_incidents():
    backend = LowSignalBackend()
    generate = _dispatch_generate(confidence=0.4, severity="LOW")
    runner = _runner_for(backend, generate)

    state = runner.run(42)

    assert state["ti_warranted"] is False
    assert state.get("mitre_technique") is None
    agents = [e["agent"] for e in state["agent_trace"]]
    assert "threat_intel" not in agents
    assert agents == ["investigation", "risk", "response"]
    assert state["approval_required"] is True
    # The MITRE stage lives inside the threat-intel agent, so a skipped TI
    # pass also skips mapping — the report records the data gap instead.
    assert generate.calls["MitreSelection"] == 0


def test_threat_intel_runs_and_maps_mitre_for_normal_incidents():
    backend = FakeBackend()
    generate = _dispatch_generate()
    runner = _runner_for(backend, generate)

    state = runner.run(42)

    agents = [e["agent"] for e in state["agent_trace"]]
    assert agents == ["investigation", "risk", "threat_intel", "response"]
    assert state["mitre_technique"] == "T1110"
    assert state["threat_intel"]["summary"]
    assert state["risk"]["business_impact"] > 0


def test_risk_agent_insufficient_evidence_triggers_bounded_reinvestigation():
    backend = FakeBackend()
    generate = _dispatch_generate(evidence_sufficient=False)
    runner = _runner_for(backend, generate)

    state = runner.run(42)

    # MAX_REINVESTIGATIONS=1 allows exactly one extra investigation pass;
    # the second insufficient verdict must not loop forever.
    assert state["reinvestigations"] == 2
    assert generate.calls["AnalysisOutput"] == 2
    assert generate.calls["SeverityAssessment"] == 2
    agents = [e["agent"] for e in state["agent_trace"]]
    assert agents == [
        "investigation", "risk",
        "investigation", "risk",
        "threat_intel", "response",
    ]
    assert state["approval_required"] is True


def test_agent_failure_degrades_to_data_gap_and_investigation_continues():
    backend = FakeBackend()
    generate = _dispatch_generate(
        fail_on=SeverityAssessment, fail_with=RuntimeError("risk model broke")
    )
    runner = _runner_for(backend, generate)

    state = runner.run(42)

    risk_entries = [e for e in state["agent_trace"] if e["agent"] == "risk"]
    assert len(risk_entries) == 1
    assert risk_entries[0]["status"] == "failed"
    assert risk_entries[0]["attempts"] == 2  # one bounded retry
    assert "risk model broke" in risk_entries[0]["error"]
    assert any("risk agent failed" in gap for gap in state["data_gaps"])
    # The graph kept going: TI, response, and the approval interrupt all ran.
    agents = [e["agent"] for e in state["agent_trace"]]
    assert agents == ["investigation", "risk", "threat_intel", "response"]
    assert state["approval_required"] is True


def test_infra_failure_in_agent_still_marks_incident_pending():
    backend = FakeBackend()
    generate = _dispatch_generate(
        fail_on=SeverityAssessment,
        fail_with=LLMProviderUnavailable("provider down"),
    )
    runner = _runner_for(backend, generate)

    state = runner.run(42)

    # Infra exceptions are not degraded to data gaps — the existing
    # OPEN + analysisPending + retry contract is preserved.
    assert state["analysis_pending"] is True
    assert state["retryable"] is True
    assert backend.analysis_pending is True
    risk_entries = [entry for entry in state["agent_trace"] if entry["agent"] == "risk"]
    assert len(risk_entries) == 1
    assert risk_entries[0]["status"] == "failed"


def test_agent_trace_is_saved_with_analysis_and_persisted_after_report():
    backend = FakeBackend()
    persisted_traces: list[list[dict[str, Any]]] = []
    backend.save_agent_trace = lambda incident_id, trace: persisted_traces.append(trace)  # type: ignore[attr-defined]
    generate = _dispatch_generate()
    runner = _runner_for(backend, generate)

    pending = runner.run(42)
    assert [entry["agent"] for entry in pending["agent_trace"]] == [
        "investigation", "risk", "threat_intel", "response"
    ]

    # Trace rides along on the analysis payload so the backend stores it
    # even before the report exists.
    # persist_analysis runs before the response agent, so the analysis-time
    # snapshot covers investigation/risk/threat_intel only.
    saved_trace = backend.analysis_payload["agentTrace"]
    assert [e["agent"] for e in saved_trace] == [
        "investigation", "risk", "threat_intel"
    ]
    assert all(e["status"] == "success" for e in saved_trace)
    assert all(e["duration_ms"] >= 0 for e in saved_trace)
    assert len(persisted_traces) == 1
    assert persisted_traces[0] == pending["agent_trace"]

    completed = runner.resume(
        42, pending["proposal_id"], 91, "APPROVED", "ok"
    )

    assert len(persisted_traces) == 2
    final_agents = [e["agent"] for e in persisted_traces[1]]
    assert final_agents[-1] == "reporting"
    assert final_agents[-1] == [e["agent"] for e in completed["agent_trace"]][-1]
    assert completed["report_id"] == 1
    # Extended report sections remain schema-compatible.
    assert "threatIntelligence" in completed["report"]
    assert "riskAssessment" in completed["report"]


def test_report_contains_threat_intel_and_risk_sections():
    backend = FakeBackend()
    generate = _dispatch_generate()
    runner = _runner_for(backend, generate)

    pending = runner.run(42)
    completed = runner.resume(
        42, pending["proposal_id"], 92, "REJECTED", "not warranted"
    )

    report = completed["report"]
    assert "T1110" in report["threatIntelligence"]
    assert "Business impact score" in report["riskAssessment"]
    assert "justified" in report["riskAssessment"]
    # Old fields are untouched.
    assert report["mitreMapping"]["techniqueId"] == "T1110"
    assert isinstance(report["dataGaps"], list)
