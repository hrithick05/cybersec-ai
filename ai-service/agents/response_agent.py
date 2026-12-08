"""Response Agent (Phase 2).

Decides whether — and how — to respond to an incident. Own decision: the
LLM proposes a whitelisted action; the agent enforces the guardrails in
code (action whitelist, incident/alert source-IP targets only, protected
assets incl. per-tenant overrides, public-IP requirement via
``is_protected_target``).

Guardrail refusals no longer dead-letter the investigation: they produce
``proposal=None`` plus a ``proposal_refusal`` reason that the supervisor
routes around (report still generated, refusal recorded as a data gap).
"""
from __future__ import annotations

from collections.abc import Callable
from html import escape
from pathlib import Path
from typing import Any
from uuid import uuid4

from agents.investigation_models import InvestigationState, ResponseProposal
from agents.llm import generate_json
from agents.safety import RESPONSE_ACTION_WHITELIST, is_protected_target


class ResponseAgent:
    def __init__(
        self,
        *,
        generate: Callable[..., Any] = generate_json,
        read_prompt: Callable[[str], str],
        safe_json: Callable[[Any], str],
        protected_assets_path: str | Path | None = None,
    ) -> None:
        self._generate = generate
        self._read_prompt = read_prompt
        self._safe_json = safe_json
        self._protected_assets_path = protected_assets_path

    def _refusal(self, reason: str) -> dict[str, Any]:
        # The refusal is recorded as proposal_refusal; the reporting stage
        # turns it into a data gap so state reducers stay simple.
        return {
            "proposal_id": None,
            "proposal": None,
            "proposal_refusal": reason,
        }

    def run(self, state: InvestigationState) -> dict[str, Any]:
        incident = state.get("incident", {})
        alerts = state.get("alerts", [])
        analysis = state.get("analysis", {})
        prompt = self._read_prompt("propose_response_v1.txt").format(
            analysis_json=escape(self._safe_json({
                "analysis": analysis,
                "severity": state.get("severity"),
            }), quote=False),
            context_json=escape(self._safe_json({
                "incident": incident,
                "alerts": alerts,
            }), quote=False),
        )
        response = self._generate(
            prompt, ResponseProposal,
            system_prompt=self._read_prompt("system_v1.txt"),
        )

        if response.action_type not in RESPONSE_ACTION_WHITELIST:
            return self._refusal(
                f"action {response.action_type} is not in the response whitelist"
            )

        valid_targets = {
            str(value)
            for value in [incident.get("srcIp"), *(a.get("srcIp") for a in alerts)]
            if value
        }
        if response.target not in valid_targets:
            return self._refusal(
                "target does not match an incident or alert source IP"
            )
        try:
            protected = is_protected_target(
                response.target,
                self._protected_assets_path,
                tenant=state.get("tenant_id"),
            )
        except Exception as ex:
            return self._refusal(f"protected-asset check failed: {ex}")
        if protected:
            return self._refusal(
                f"target {response.target} is a protected or non-public address"
            )

        proposal = response.model_dump()
        return {
            "proposal_id": str(uuid4()),
            "proposal": proposal,
            "proposal_refusal": None,
        }
