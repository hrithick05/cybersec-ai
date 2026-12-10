from __future__ import annotations

from typing import Any, Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AnalysisOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    explanation: str = Field(min_length=1, max_length=2_000)
    evidence: list[str] = Field(max_length=20)
    confidence: float = Field(ge=0.0, le=1.0)


class MitreSelection(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    technique_id: str | None
    rationale: str = Field(min_length=1, max_length=500)


class SeverityAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    severity: str = Field(pattern=r"^(CRITICAL|HIGH|MEDIUM|LOW|INFO)$")
    justification: str = Field(min_length=1, max_length=500)
    # False asks the supervisor for one bounded re-investigation pass.
    evidence_sufficient: bool = True


class ResponseProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action_type: Literal["BLOCK_IP", "DISABLE_ACCOUNT", "ISOLATE_HOST"]
    target: str = Field(min_length=1, max_length=45)
    reasoning: str = Field(min_length=1, max_length=1000)
    risk: str = Field(min_length=1, max_length=500)
    alternatives: list[str] = Field(min_length=1, max_length=5)
    # Extension point: per-action parameters so future action types can carry
    # structured inputs without changing the proposal envelope.
    parameters: dict[str, str] = Field(default_factory=dict)

    @field_validator("target")
    @classmethod
    def target_must_be_an_ip(cls, value: str) -> str:
        import ipaddress

        try:
            ipaddress.ip_address(value)
        except ValueError as ex:
            raise ValueError("target must be a single IP address") from ex
        return value

    @field_validator("alternatives")
    @classmethod
    def alternatives_must_be_nonblank(cls, values: list[str]) -> list[str]:
        if any(not value.strip() or len(value) > 300 for value in values):
            raise ValueError("alternatives must be nonblank and at most 300 characters")
        return values


class InvestigationState(TypedDict, total=False):
    tenant_id: str
    incident: dict[str, Any]
    alerts: list[dict[str, Any]]
    related_logs: list[dict[str, Any]]
    ip_history: dict[str, Any]
    analysis: dict[str, Any]
    mitre_technique: str | None
    tactic: str | None
    mitre_rationale: str | None
    severity: str
    severity_justification: str
    rule_severity: str
    evidence: list[str]
    candidates: list[dict[str, Any]]
    status: str
    proposal_id: str
    proposal: dict[str, Any]
    decision: str
    decision_comment: str
    action_id: int
    execution: dict[str, Any]
    decision_timestamp: str | None
    report: dict[str, Any]
    report_id: int | None
    report_persisted: bool
    # Phase 2 supervisor / specialist state.
    agent_trace: list[dict[str, Any]]
    data_gaps: list[str]
    threat_intel: dict[str, Any]
    ioc_matches: list[dict[str, Any]]
    risk: dict[str, Any]
    ti_warranted: bool
    needs_reinvestigation: bool
    reinvestigate_hint: str
    reinvestigations: int
    proposal_refusal: str
