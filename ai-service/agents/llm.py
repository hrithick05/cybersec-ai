from __future__ import annotations

import json
import math
import os
import time
from collections.abc import Sequence
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, ValidationError


class JsonProvider(Protocol):
    def generate(
        self,
        prompt: str,
        schema: type[BaseModel],
        *,
        system_prompt: str,
        timeout: float,
    ) -> str: ...


class LLMProviderUnavailable(RuntimeError):
    pass


class LLMResponseInvalid(RuntimeError):
    pass


class MockProvider:
    """Deterministic local provider; tests may supply raw or invalid responses."""

    def __init__(self, responses: Sequence[str] = ()) -> None:
        self.responses = list(responses)
        self.prompts: list[str] = []
        self.system_prompts: list[str] = []

    def generate(
        self,
        prompt: str,
        schema: type[BaseModel],
        *,
        system_prompt: str,
        timeout: float,
    ) -> str:
        del timeout
        self.prompts.append(prompt)
        self.system_prompts.append(system_prompt)
        if self.responses:
            return self.responses.pop(0)
        if schema.__name__ == "AnalysisOutput":
            value: dict[str, Any] = {
                "explanation": "The alerts show suspicious activity requiring analyst review.",
                "evidence": ["The incident contains correlated security alerts."],
                "confidence": 0.75,
            }
        elif schema.__name__ == "MitreSelection":
            candidates = _candidate_ids(prompt)
            value = {
                "technique_id": candidates[0] if candidates else None,
                "rationale": "Selected from the retrieved ATT&CK candidates.",
            }
        elif schema.__name__ == "SeverityAssessment":
            value = {
                "severity": "MEDIUM",
                "justification": "Rule-based alert severity and observed confidence indicate medium risk.",
            }
        elif schema.__name__ == "ResponseProposal":
            value = {
                "action_type": "BLOCK_IP",
                "target": _source_ip(prompt) or "8.8.8.8",
                "reasoning": "Repeated high-confidence alerts identify this public source IP.",
                "risk": "The source may be shared infrastructure; the block is simulated and reversible.",
                "alternatives": ["Continue monitoring", "Escalate for further review"],
            }
        else:
            raise ValueError(f"No mock response is defined for {schema.__name__}")
        return json.dumps(value)


class OpenAIProvider:
    def __init__(self) -> None:
        self.api_key = os.getenv("OPENAI_API_KEY", "")
        self.base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        self.model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        if not self.api_key:
            raise RuntimeError("OPENAI_API_KEY is required when LLM_PROVIDER=openai")

    def generate(
        self,
        prompt: str,
        schema: type[BaseModel],
        *,
        system_prompt: str,
        timeout: float,
    ) -> str:
        del schema
        with httpx.Client(timeout=timeout) as client:
            response = client.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": prompt},
                    ],
                    "response_format": {"type": "json_object"},
                },
            )
            response.raise_for_status()
            body = response.json()
        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as ex:
            raise RuntimeError("LLM provider returned no JSON message content") from ex
        if not isinstance(content, str):
            raise TypeError("LLM provider returned non-text message content")
        return content


def _candidate_ids(prompt: str) -> list[str]:
    marker = "CANDIDATES_JSON:\n"
    if marker not in prompt:
        return []
    raw = prompt.split(marker, 1)[1].split("\n\n", 1)[0]
    try:
        candidates = json.loads(raw)
    except json.JSONDecodeError:
        return []
    return [
        item["technique_id"]
        for item in candidates
        if isinstance(item, dict) and isinstance(item.get("technique_id"), str)
    ]


def _source_ip(prompt: str) -> str | None:
    opening = "<untrusted_logs>\n"
    closing = "\n</untrusted_logs>"
    if opening not in prompt or closing not in prompt:
        return None
    raw = prompt.split(opening, 1)[1].split(closing, 1)[0]
    try:
        context = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(context, dict):
        return None
    incident = context.get("incident")
    if isinstance(incident, dict) and isinstance(incident.get("srcIp"), str):
        return incident["srcIp"]
    alerts = context.get("alerts")
    if isinstance(alerts, list):
        for alert in alerts:
            if isinstance(alert, dict) and isinstance(alert.get("srcIp"), str):
                return alert["srcIp"]
    return None


def get_provider(name: str | None = None) -> JsonProvider:
    selected = (name or os.getenv("LLM_PROVIDER", "mock")).strip().lower()
    if selected == "mock":
        return MockProvider()
    if selected == "openai":
        return OpenAIProvider()
    raise ValueError(f"Unsupported LLM_PROVIDER: {selected}")


def generate_json(
    prompt: str,
    schema: type[BaseModel],
    *,
    system_prompt: str = "",
    provider: JsonProvider | None = None,
    max_retries: int | None = None,
    timeout: float | None = None,
) -> BaseModel:
    active_provider = provider or get_provider()
    retries = (
        int(os.getenv("LLM_MAX_RETRIES", "2"))
        if max_retries is None
        else max_retries
    )
    request_timeout = (
        float(os.getenv("LLM_TIMEOUT_SECONDS", "30"))
        if timeout is None
        else timeout
    )
    if retries < 0:
        raise ValueError("max_retries must be non-negative")
    if not math.isfinite(request_timeout) or request_timeout <= 0:
        raise ValueError("timeout must be positive")

    schema_prompt = (
        f"{prompt}\n\nRequired JSON schema:\n"
        f"{json.dumps(schema.model_json_schema(), ensure_ascii=True)}"
    )
    request_prompt = schema_prompt
    last_error: ValidationError | None = None
    for attempt in range(retries + 1):
        try:
            raw = active_provider.generate(
                request_prompt,
                schema,
                system_prompt=system_prompt,
                timeout=request_timeout,
            )
        except (httpx.HTTPError, TimeoutError, OSError) as ex:
            if attempt == retries:
                raise LLMProviderUnavailable(
                    f"LLM provider request failed after {retries + 1} attempts"
                ) from ex
            backoff = float(os.getenv("LLM_RETRY_BACKOFF_SECONDS", "0.25"))
            if not math.isfinite(backoff) or backoff < 0:
                raise ValueError("LLM_RETRY_BACKOFF_SECONDS must be non-negative")
            time.sleep(min(backoff * (2 ** attempt), 2.0))
            continue
        try:
            return schema.model_validate_json(raw)
        except ValidationError as ex:
            last_error = ex
            if attempt == retries:
                break
            request_prompt = (
                f"{schema_prompt}\n\nYour previous response failed schema/JSON validation. "
                "Return only a corrected JSON object matching the requested schema. "
                f"Validation errors: {ex.errors(include_input=False)}"
            )
    raise LLMResponseInvalid(
        f"LLM response did not satisfy {schema.__name__} after {retries + 1} attempts"
    ) from last_error
