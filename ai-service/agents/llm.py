from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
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
    def __init__(
        self, message: str, *, retry_after_seconds: int | None = None
    ) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


class LLMResponseInvalid(RuntimeError):
    pass


logger = logging.getLogger(__name__)
_OPENROUTER_QUOTA_COOLDOWN_SECONDS = 15 * 60
_openrouter_quota_lock = threading.Lock()
_openrouter_quota_blocked_until = 0.0


def _openrouter_quota_remaining() -> int:
    with _openrouter_quota_lock:
        return max(0, math.ceil(_openrouter_quota_blocked_until - time.monotonic()))


def _block_openrouter_quota(retry_after_seconds: int | None = None) -> None:
    global _openrouter_quota_blocked_until
    cooldown = max(
        _OPENROUTER_QUOTA_COOLDOWN_SECONDS,
        retry_after_seconds or 0,
    )
    with _openrouter_quota_lock:
        _openrouter_quota_blocked_until = max(
            _openrouter_quota_blocked_until,
            time.monotonic() + cooldown,
        )


def _clear_openrouter_quota_block() -> None:
    global _openrouter_quota_blocked_until
    with _openrouter_quota_lock:
        _openrouter_quota_blocked_until = 0.0


def openrouter_runtime_status() -> dict[str, Any]:
    remaining = _openrouter_quota_remaining()
    return {
        "state": "rate_limited" if remaining else "configured",
        "retry_after_seconds": remaining,
    }


def _retry_after_seconds(response: httpx.Response) -> int | None:
    raw = response.headers.get("Retry-After")
    if not raw:
        return None
    try:
        return max(1, int(float(raw)))
    except ValueError:
        return None


def _http_error_detail(response: httpx.Response) -> str:
    status = response.status_code
    message = ""
    try:
        body = response.json()
        error = body.get("error") if isinstance(body, dict) else None
        if isinstance(error, dict) and isinstance(error.get("message"), str):
            message = error["message"]
    except ValueError:
        pass
    message = " ".join(message.split())
    message = re.sub(r"(?i)\bBearer\s+\S+", "Bearer [redacted]", message)
    message = re.sub(r"\b(?:sk|or)-[A-Za-z0-9_-]{8,}\b", "[redacted]", message)
    if message:
        return f"HTTP {status}: {message[:300]}"
    return f"HTTP {status}"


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


class OpenAICompatibleProvider:
    def __init__(
        self,
        *,
        api_key_env: str,
        base_url_env: str,
        default_base_url: str,
        model_env: str,
        default_model: str,
        provider_name: str,
    ) -> None:
        self.provider_name = provider_name
        self.api_key = os.getenv(api_key_env, "").strip()
        self.base_url = os.getenv(base_url_env, default_base_url).rstrip("/")
        self.model = os.getenv(model_env, default_model)
        if not self.api_key:
            raise RuntimeError(
                f"{api_key_env} is required when LLM_PROVIDER={provider_name}"
            )

    def generate(
        self,
        prompt: str,
        schema: type[BaseModel],
        *,
        system_prompt: str,
        timeout: float,
    ) -> str:
        del schema
        headers = {"Authorization": f"Bearer {self.api_key}"}
        if self.provider_name == "openrouter":
            headers["X-Title"] = os.getenv("OPENROUTER_APP_NAME", "AegisMesh")
            site_url = os.getenv("OPENROUTER_SITE_URL", "").strip()
            if site_url:
                headers["HTTP-Referer"] = site_url
        with httpx.Client(timeout=timeout) as client:
            response = client.post(
                f"{self.base_url}/chat/completions",
                headers=headers,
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


class OpenAIProvider(OpenAICompatibleProvider):
    def __init__(self) -> None:
        super().__init__(
            api_key_env="OPENAI_API_KEY",
            base_url_env="OPENAI_BASE_URL",
            default_base_url="https://api.openai.com/v1",
            model_env="OPENAI_MODEL",
            default_model="gpt-4o-mini",
            provider_name="openai",
        )


class OpenRouterProvider(OpenAICompatibleProvider):
    def __init__(self) -> None:
        super().__init__(
            api_key_env="OPENROUTER_API_KEY",
            base_url_env="OPENROUTER_BASE_URL",
            default_base_url="https://openrouter.ai/api/v1",
            model_env="OPENROUTER_MODEL",
            default_model="nvidia/nemotron-3-ultra-550b-a55b:free",
            provider_name="openrouter",
        )
        if self.model == "openrouter/free":
            raise RuntimeError("openrouter/free is forbidden; configure a specific main model")
        self.fallback_model = os.getenv(
            "OPENROUTER_FALLBACK_MODEL",
            "google/gemma-4-31b-it:free",
        ).strip()
        if not self.fallback_model:
            raise RuntimeError("OPENROUTER_FALLBACK_MODEL must not be blank")
        if self.fallback_model == "openrouter/free":
            raise RuntimeError("openrouter/free is forbidden; configure a specific fallback model")

    def generate(
        self,
        prompt: str,
        schema: type[BaseModel],
        *,
        system_prompt: str,
        timeout: float,
    ) -> str:
        del schema
        cooldown = _openrouter_quota_remaining()
        if cooldown:
            raise LLMProviderUnavailable(
                "OpenRouter free-model daily quota is exhausted (HTTP 429); "
                f"provider calls are paused for {cooldown} seconds",
                retry_after_seconds=cooldown,
            )
        headers = {"Authorization": f"Bearer {self.api_key}"}
        headers["X-Title"] = os.getenv("OPENROUTER_APP_NAME", "AegisMesh")
        site_url = os.getenv("OPENROUTER_SITE_URL", "").strip()
        if site_url:
            headers["HTTP-Referer"] = site_url

        models = [self.model]
        if self.fallback_model != self.model:
            models.append(self.fallback_model)
        fallback_statuses = {402, 429, 500, 502, 503, 504}
        last_error: Exception | None = None
        for index, model in enumerate(models):
            try:
                with httpx.Client(timeout=timeout) as client:
                    response = client.post(
                        f"{self.base_url}/chat/completions",
                        headers=headers,
                        json={
                            "model": model,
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
                _clear_openrouter_quota_block()
                return content
            except httpx.HTTPStatusError as ex:
                detail = _http_error_detail(ex.response)
                last_error = ex
                if (
                    ex.response.status_code == 429
                    and "free-models-per-day" in detail.lower()
                ):
                    _block_openrouter_quota(_retry_after_seconds(ex.response))
                if ex.response.status_code not in fallback_statuses:
                    raise LLMProviderUnavailable(
                        f"OpenRouter model {model} failed: {detail}"
                    ) from ex
            except httpx.TransportError as ex:
                detail = f"{type(ex).__name__}: provider endpoint unavailable"
                last_error = ex
            if index < len(models) - 1:
                logger.warning(
                    "OpenRouter model %s unavailable (%s); trying configured fallback %s",
                    model,
                    detail,
                    models[index + 1],
                )
                continue
            raise LLMProviderUnavailable(
                f"OpenRouter models unavailable; last attempt on {model}: {detail}"
            ) from last_error
        raise LLMProviderUnavailable("OpenRouter models are unavailable")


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
    if selected == "openrouter":
        return OpenRouterProvider()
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
                    f"LLM provider request failed after {retries + 1} attempts: "
                    f"{type(ex).__name__}: {ex}"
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
