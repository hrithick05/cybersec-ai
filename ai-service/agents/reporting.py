from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agents.investigation_models import InvestigationState


class ReportTimelineEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    timestamp: datetime
    event: str = Field(min_length=1, max_length=500)

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_include_timezone(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("timeline timestamps must include a timezone")
        return value


class ReportRecommendation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        populate_by_name=True,
    )

    priority: Literal["HIGH", "MEDIUM", "LOW"]
    recommendation: str = Field(min_length=1, max_length=500)
    rationale: str = Field(min_length=1, max_length=500)


class ReportMitreMapping(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        populate_by_name=True,
    )

    technique_id: str | None = Field(alias="techniqueId")
    tactic: str | None
    rationale: str | None


class ReportOutput(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        populate_by_name=True,
    )

    executive_summary: str = Field(
        min_length=1, max_length=2_000, alias="executiveSummary"
    )
    timeline: list[ReportTimelineEvent] = Field(max_length=1_000)
    affected_assets: list[str] = Field(max_length=500, alias="affectedAssets")
    attack_description: str = Field(
        min_length=1, max_length=2_000, alias="attackDescription"
    )
    mitre_mapping: ReportMitreMapping = Field(alias="mitreMapping")
    actions_taken: list[str] = Field(max_length=100, alias="actionsTaken")
    recommendations: list[ReportRecommendation] = Field(max_length=100)
    lessons_learned: list[str] = Field(max_length=100, alias="lessonsLearned")
    data_gaps: list[str] = Field(max_length=100, alias="dataGaps")
    threat_intelligence: str | None = Field(
        default=None, max_length=4_000, alias="threatIntelligence"
    )
    risk_assessment: str | None = Field(
        default=None, max_length=4_000, alias="riskAssessment"
    )


def _read_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError:
            return None
    else:
        return None
    if parsed.utcoffset() is None:
        return None
    return parsed


def _first_timestamp(record: dict[str, Any], *keys: str) -> datetime | None:
    for key in keys:
        parsed = _read_timestamp(record.get(key))
        if parsed is not None:
            return parsed
    return None


def build_incident_report(state: InvestigationState) -> ReportOutput:
    incident = state.get("incident", {})
    alerts = state.get("alerts", [])
    analysis = state.get("analysis", {})
    execution = state.get("execution", {})
    proposal = state.get("proposal") or {}
    ip_history = state.get("ip_history", {})
    gaps: list[str] = list(state.get("data_gaps") or [])

    incident_label = incident.get("incidentId") or incident.get("id")
    if not incident_label:
        gaps.append("Incident identifier is missing.")
        incident_label = "Unknown incident"
    if not incident.get("title"):
        gaps.append("Incident title is missing.")
    severity = incident.get("severity") or state.get("severity")
    if not severity:
        gaps.append("Incident severity is missing.")
    if not incident.get("srcIp") and not alerts:
        gaps.append("No source IP or alerts are present to identify affected assets.")
    if not alerts:
        gaps.append("No correlated alerts are present in the graph state.")
    if not state.get("related_logs"):
        gaps.append("No related logs are present in the graph state.")
    if not ip_history:
        gaps.append("No IP history is present in the graph state.")

    explanation = analysis.get("explanation")
    if not explanation:
        gaps.append("Investigation analysis is missing.")
        attack_description = "No attack description is available in the incident state."
    else:
        attack_description = str(explanation)
    evidence = state.get("evidence") or analysis.get("evidence") or []
    if not evidence:
        gaps.append("Investigation evidence is missing.")

    technique_id = state.get("mitre_technique") or incident.get("mitreTechnique")
    tactic = state.get("tactic") or incident.get("tactic")
    rationale = state.get("mitre_rationale")
    if not technique_id:
        gaps.append("No MITRE ATT&CK technique is mapped in the graph state.")
    elif not tactic:
        gaps.append("The mapped MITRE ATT&CK tactic is missing.")

    threat_intel = state.get("threat_intel") or {}
    ioc_matches = state.get("ioc_matches") or []
    if threat_intel.get("summary") or ioc_matches:
        ti_lines = [str(threat_intel.get("summary") or "")]
        for match in ioc_matches[:10]:
            ti_lines.append(
                f"IOC match: {match.get('value')} ({match.get('type')}, "
                f"confidence {match.get('confidence')}, source {match.get('source')}) "
                f"for {match.get('ip')}"
            )
        threat_intelligence = "\n".join(line for line in ti_lines if line)
    else:
        threat_intelligence = None
        if state.get("ti_warranted"):
            gaps.append("Threat intelligence section produced no results.")

    risk = state.get("risk") or {}
    if risk:
        impact = risk.get("business_impact")
        crit = risk.get("asset_criticality")
        risk_assessment = (
            f"Final severity {risk.get('severity')} (rule floor "
            f"{risk.get('rule_severity')}). Business impact score: {impact}/100. "
            f"Matched critical assets: {', '.join(risk.get('matched_assets') or []) or 'none'}"
            f"{f'; highest asset criticality {crit}' if crit else ''}. "
            f"Justification: {risk.get('justification')}"
        )
    else:
        risk_assessment = None
        gaps.append("Risk assessment section is missing.")

    if state.get("proposal_refusal"):
        gaps.append(
            f"Response agent declined to propose an action: {state['proposal_refusal']}"
        )

    assets: list[str] = []
    excess_assets = 0
    for value in [
        incident.get("srcIp"),
        *(alert.get("srcIp") for alert in alerts),
        *(alert.get("dstIp") for alert in alerts),
        proposal.get("target"),
        execution.get("target"),
    ]:
        if isinstance(value, str) and value.strip() and value not in assets:
            if len(assets) < 500:
                assets.append(value)
            else:
                excess_assets += 1
    if excess_assets:
        gaps.append(
            f"{excess_assets} additional affected asset identifier(s) were omitted."
        )
    if not assets and not any("affected assets" in gap for gap in gaps):
        gaps.append("No affected asset identifiers are present in the graph state.")

    timeline: list[ReportTimelineEvent] = []

    def add_event(value: Any, event: str, gap: str | None = None) -> None:
        timestamp = _read_timestamp(value)
        if timestamp is None:
            if gap and gap not in gaps:
                gaps.append(gap)
            return
        timeline.append(ReportTimelineEvent(timestamp=timestamp, event=event))

    created_at = _first_timestamp(incident, "createdAt", "created_at")
    add_event(created_at, f"Incident {incident_label} created", "Incident creation timestamp is missing.")
    first_seen = _first_timestamp(incident, "firstSeen", "first_seen")
    add_event(first_seen, "First alert observed", "Incident first-seen timestamp is missing.")

    untimestamped_alerts = 0
    for index, alert in enumerate(alerts, 1):
        alert_label = alert.get("alertId") or alert.get("id") or f"alert {index}"
        alert_type = alert.get("attackType") or "Alert"
        src_ip = alert.get("srcIp")
        event = f"{alert_type} alert {alert_label}"
        if src_ip:
            event += f" from {src_ip}"
        alert_timestamp = _first_timestamp(
            alert, "timestamp", "alertTimestamp", "createdAt", "created_at"
        )
        if alert_timestamp is None:
            untimestamped_alerts += 1
        else:
            add_event(alert_timestamp, event)
    if untimestamped_alerts:
        gaps.append(
            f"{untimestamped_alerts} correlated alert(s) have no timestamp."
        )

    for index, log in enumerate(state.get("related_logs", []), 1):
        log_label = log.get("id") or log.get("eventId") or f"log {index}"
        add_event(
            _first_timestamp(log, "timestamp", "createdAt", "created_at", "@timestamp"),
            f"Related log {log_label}",
        )

    decision_timestamp = state.get("decision_timestamp")
    if state.get("decision"):
        decision = state["decision"]
        action_type = proposal.get("action_type", "response action")
        add_event(
            decision_timestamp,
            f"Response action decision: {decision} ({action_type})",
            "Response decision timestamp is missing.",
        )
    execution_timestamp = _first_timestamp(execution, "createdAt", "created_at", "timestamp")
    if execution_timestamp is not None:
        add_event(execution_timestamp, "Simulated action recorded")
    elif execution.get("mode") == "SIMULATED":
        gaps.append("Simulated action timestamp is missing.")
    last_seen = _first_timestamp(incident, "lastSeen", "last_seen")
    add_event(
        last_seen,
        "Most recent incident activity observed",
        "Incident last-seen timestamp is missing.",
    )

    timeline.sort(key=lambda item: item.timestamp)
    if len(timeline) > 1_000:
        critical_events = [
            item for item in timeline
            if item.event.startswith("Response action decision:")
            or item.event == "Simulated action recorded"
        ]
        other_events = [
            item for item in timeline
            if not item.event.startswith("Response action decision:")
            and item.event != "Simulated action recorded"
        ]
        keep_count = max(0, 1_000 - len(critical_events))
        timeline = sorted(
            [*other_events[:keep_count], *critical_events],
            key=lambda item: item.timestamp,
        )
        gaps.append(
            "Timeline was limited to 1000 events; additional timestamped events were omitted."
        )
    status = incident.get("status") or state.get("status")
    summary_parts = [f"Incident {incident_label}"]
    if severity:
        summary_parts.append(f"severity {severity}")
    if status:
        summary_parts.append(f"reached status {status}")
    executive_summary = " - ".join(summary_parts) + "."
    if explanation:
        executive_summary += f" {explanation}"

    actions_taken: list[str] = []
    if execution.get("mode") == "SIMULATED":
        action_type = proposal.get("action_type", "Action")
        target = execution.get("target") or proposal.get("target")
        action = f"{action_type} was recorded in SIMULATED mode"
        if target:
            action += f" for {target}"
        actions_taken.append(action + ".")
    elif execution.get("mode") == "NOT_EXECUTED" and state.get("decision") == "REJECTED":
        action_type = proposal.get("action_type", "Proposed action")
        target = proposal.get("target")
        action = f"{action_type}"
        if target:
            action += f" for {target}"
        actions_taken.append(f"{action} was rejected; no action was executed.")
    else:
        gaps.append("No resolved action outcome is present in the graph state.")

    recommendations: list[ReportRecommendation] = []
    if execution.get("mode") == "SIMULATED":
        recommendations.append(ReportRecommendation(
            priority="HIGH",
            recommendation="Verify the simulated action record before any production enforcement.",
            rationale="The graph state records the action mode as SIMULATED.",
        ))
    elif state.get("decision") == "REJECTED":
        recommendations.append(ReportRecommendation(
            priority="HIGH",
            recommendation="Review alternative containment options with an analyst.",
            rationale="The graph state records the proposed action as REJECTED.",
        ))
    if alerts:
        recommendations.append(ReportRecommendation(
            priority="MEDIUM",
            recommendation="Continue reviewing correlated alerts for this incident.",
            rationale=f"The graph state contains {len(alerts)} correlated alert(s).",
        ))
    if gaps:
        recommendations.append(ReportRecommendation(
            priority="LOW",
            recommendation="Collect the information listed under data gaps before drawing further conclusions.",
            rationale=f"The graph state contains {len(gaps)} documented data gap(s).",
        ))

    lessons_learned = (
        ["Improve telemetry collection for the missing fields listed in this report."]
        if gaps
        else ["Retain the incident evidence and timestamped events used in this report."]
    )
    return ReportOutput(
        executive_summary=executive_summary,
        timeline=timeline,
        affected_assets=assets,
        attack_description=attack_description,
        mitre_mapping={
            "technique_id": technique_id,
            "tactic": tactic,
            "rationale": rationale,
        },
        actions_taken=actions_taken,
        recommendations=recommendations,
        lessons_learned=lessons_learned,
        data_gaps=list(dict.fromkeys(gaps)),
        threat_intelligence=threat_intelligence,
        risk_assessment=risk_assessment,
    )
