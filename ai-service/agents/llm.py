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
_DEFAULT_OPENROUTER_FALLBACK_MODELS = (
    "meta/muse-ember-1.1:free",
    "recursive/flint-v1.1:free",
    "liquid/lfm-3-1.7b:free",
    "google/gemma-4-26b-a4b-it:free",
)
_FALLBACK_PROVIDER_BASE_URLS = {
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai/",
    "groq": "https://api.groq.com/openai/v1",
    "cerebras": "https://api.cerebras.ai/v1",
}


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
        extra_models = os.getenv("OPENROUTER_FALLBACK_MODELS", "").strip()
        if not extra_models:
            extra_models = ",".join(_DEFAULT_OPENROUTER_FALLBACK_MODELS)
        self.fallback_models = tuple(dict.fromkeys(
            model.strip()
            for model in (self.fallback_model, *extra_models.split(","))
            if model.strip() and model.strip() != self.model
        ))
        if len(self.fallback_models) > 5:
            raise RuntimeError(
                "OpenRouter supports at most five explicit fallback models"
            )
        if any(model == "openrouter/free" for model in self.fallback_models):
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

        models = [self.model, *self.fallback_models]
        fallback_statuses = {402, 404, 429, 500, 502, 503, 504}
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
                    raise LLMProviderUnavailable(
                        f"OpenRouter free-model daily quota is exhausted; "
                        f"model failover stopped ({detail})",
                        retry_after_seconds=_retry_after_seconds(ex.response),
                    ) from ex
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


class ProviderChain:
    def __init__(self, providers: list[JsonProvider]) -> None:
        if not providers:
            raise ValueError("At least one LLM provider must be configured")
        self.providers = providers

    def generate(
        self,
        prompt: str,
        schema: type[BaseModel],
        *,
        system_prompt: str,
        timeout: float,
    ) -> str:
        failures: list[tuple[str, Exception]] = []
        retry_after_seconds: list[int] = []
        for provider in self.providers:
            try:
                return provider.generate(
                    prompt,
                    schema,
                    system_prompt=system_prompt,
                    timeout=timeout,
                )
            except (
                LLMProviderUnavailable,
                httpx.HTTPError,
                TimeoutError,
                OSError,
            ) as ex:
                name = getattr(provider, "provider_name", type(provider).__name__)
                failures.append((name, ex))
                retry_after = getattr(ex, "retry_after_seconds", None)
                if isinstance(retry_after, int) and retry_after > 0:
                    retry_after_seconds.append(retry_after)

        if len(failures) == 1:
            raise failures[0][1]

        details = "; ".join(
            f"{name}: {_provider_error_detail(error)}"
            for name, error in failures
        )
        raise LLMProviderUnavailable(
            f"All configured LLM providers failed: {details}",
            retry_after_seconds=max(retry_after_seconds, default=None),
        )


def _provider_error_detail(error: Exception) -> str:
    if isinstance(error, httpx.HTTPStatusError):
        return _http_error_detail(error.response)
    if isinstance(error, LLMProviderUnavailable):
        return str(error)[:300]
    return f"{type(error).__name__}: provider endpoint unavailable"


def _fallback_provider_names() -> list[str]:
    raw_names = os.getenv("LLM_FALLBACK_PROVIDERS", "")
    names = [name.strip().lower() for name in raw_names.split(",") if name.strip()]
    if any(not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name) for name in names):
        raise LLMProviderUnavailable(
            "LLM_FALLBACK_PROVIDERS contains an invalid provider name"
        )
    if len(set(names)) != len(names):
        raise LLMProviderUnavailable(
            "LLM_FALLBACK_PROVIDERS must not contain duplicates"
        )
    if "openrouter" in names:
        raise LLMProviderUnavailable(
            "Do not list openrouter in LLM_FALLBACK_PROVIDERS; "
            "its free-model quota is shared"
        )
    return names


def fallback_provider_statuses() -> list[dict[str, Any]]:
    statuses = []
    for name in _fallback_provider_names():
        if name == "openai":
            api_key = os.getenv("OPENAI_API_KEY", "").strip()
            base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").strip()
            model = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()
        else:
            env_suffix = name.upper().replace("-", "_")
            api_key = os.getenv(f"LLM_FALLBACK_{env_suffix}_API_KEY", "").strip()
            base_url = os.getenv(
                f"LLM_FALLBACK_{env_suffix}_BASE_URL",
                _FALLBACK_PROVIDER_BASE_URLS.get(name, ""),
            ).strip()
            if not base_url:
                base_url = _FALLBACK_PROVIDER_BASE_URLS.get(name, "")
            model = os.getenv(f"LLM_FALLBACK_{env_suffix}_MODEL", "").strip()
        statuses.append({
            "name": name,
            "configured": bool(api_key and base_url and model),
        })
    return statuses


def _build_fallback_provider(name: str) -> JsonProvider:
    if name == "openai":
        if not os.getenv("OPENAI_API_KEY", "").strip():
            raise LLMProviderUnavailable(
                "OPENAI_API_KEY is required when openai is listed in "
                "LLM_FALLBACK_PROVIDERS"
            )
        return OpenAIProvider()

    env_suffix = name.upper().replace("-", "_")
    api_key_env = f"LLM_FALLBACK_{env_suffix}_API_KEY"
    base_url_env = f"LLM_FALLBACK_{env_suffix}_BASE_URL"
    model_env = f"LLM_FALLBACK_{env_suffix}_MODEL"
    api_key = os.getenv(api_key_env, "").strip()
    model = os.getenv(model_env, "").strip()
    base_url = os.getenv(base_url_env, "").strip()
    if not base_url:
        base_url = _FALLBACK_PROVIDER_BASE_URLS.get(name, "")
    if not api_key:
        raise LLMProviderUnavailable(
            f"{api_key_env} is required when {name} is listed in LLM_FALLBACK_PROVIDERS"
        )
    if not base_url:
        raise LLMProviderUnavailable(
            f"{base_url_env} is required for custom fallback provider {name}"
        )
    if not model:
        raise LLMProviderUnavailable(
            f"{model_env} is required when {name} is listed in LLM_FALLBACK_PROVIDERS"
        )

    provider = OpenAICompatibleProvider(
        api_key_env=api_key_env,
        base_url_env=base_url_env,
        default_base_url=base_url,
        model_env=model_env,
        default_model=model,
        provider_name=name,
    )
    return provider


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


def get_provider_chain(name: str | None = None) -> ProviderChain:
    selected = (name or os.getenv("LLM_PROVIDER", "mock")).strip().lower()
    providers = [get_provider(selected)]
    if selected != "mock":
        providers.extend(
            _build_fallback_provider(fallback_name)
            for fallback_name in _fallback_provider_names()
            if fallback_name != selected
        )
    return ProviderChain(providers)


def generate_json(
    prompt: str,
    schema: type[BaseModel],
    *,
    system_prompt: str = "",
    provider: JsonProvider | None = None,
    max_retries: int | None = None,
    timeout: float | None = None,
) -> BaseModel:
    active_provider = provider or get_provider_chain()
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

    provider_name = getattr(active_provider, "provider_name", type(active_provider).__name__)
    model_name = getattr(active_provider, "model", "unknown")
    prompt_size = len(prompt)
    prompt_tokens_est = prompt_size // 4  # rough estimate
    
    logger.info(
        "LLM call attempt: provider=%s model=%s prompt_size=%d chars (est %d tokens) "
        "timeout=%s retries=%d schema=%s",
        provider_name, model_name, prompt_size, prompt_tokens_est,
        request_timeout, retries, schema.__name__
    )

    schema_prompt = (
        f"{prompt}\n\nRequired JSON schema:\n"
        f"{json.dumps(schema.model_json_schema(), ensure_ascii=True)}"
    )
    request_prompt = schema_prompt
    last_error: ValidationError | None = None
    for attempt in range(retries + 1):
        attempt_start = time.monotonic()
        try:
            raw = active_provider.generate(
                request_prompt,
                schema,
                system_prompt=system_prompt,
                timeout=request_timeout,
            )
            latency_ms = round((time.monotonic() - attempt_start) * 1000, 1)
            is_json = False
            try:
                json.loads(raw)
                is_json = True
            except:
                pass
            logger.info(
                "LLM response: provider=%s model=%s attempt=%d latency_ms=%d "
                "status_code=200 is_valid_json=%s response_preview='%s'",
                provider_name, model_name, attempt + 1, latency_ms,
                is_json, raw[:300] if len(raw) > 300 else raw
            )
        except (httpx.HTTPStatusError) as ex:
            latency_ms = round((time.monotonic() - attempt_start) * 1000, 1)
            logger.warning(
                "LLM HTTP error: provider=%s model=%s attempt=%d latency_ms=%d "
                "status_code=%s detail='%s'",
                provider_name, model_name, attempt + 1, latency_ms,
                ex.response.status_code, _http_error_detail(ex.response)
            )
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
        except (httpx.HTTPError, TimeoutError, OSError) as ex:
            latency_ms = round((time.monotonic() - attempt_start) * 1000, 1)
            logger.warning(
                "LLM network error: provider=%s model=%s attempt=%d latency_ms=%d "
                "error_type=%s error='%s'",
                provider_name, model_name, attempt + 1, latency_ms,
                type(ex).__name__, str(ex)[:300]
            )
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
            parsed = schema.model_validate_json(raw)
            logger.info(
                "LLM validation success: provider=%s model=%s attempts=%d "
                "schema=%s",
                provider_name, model_name, attempt + 1, schema.__name__
            )
            return parsed
        except ValidationError as ex:
            last_error = ex
            logger.warning(
                "LLM validation failed: provider=%s model=%s attempt=%d schema=%s "
                "error_count=%d first_error='%s' response_preview='%s'",
                provider_name, model_name, attempt + 1, schema.__name__,
                len(ex.errors()), str(ex.errors[0]) if ex.errors else "unknown",
                raw[:300] if len(raw) > 300 else raw
            )
            if attempt == retries:
                break
            request_prompt = (
                f"{schema_prompt}\n\nYour previous response failed schema/JSON validation. "
                "Return only a corrected JSON object matching the requested schema. "
                f"Validation errors: {ex.errors(include_input=False)}"
            )
    logger.error(
        "LLM validation exhausted: provider=%s model=%s total_attempts=%d "
        "schema=%s final_error='%s'",
        provider_name, model_name, retries + 1, schema.__name__,
        str(last_error)[:300] if last_error else "unknown"
    )
    raise LLMResponseInvalid(
        f"LLM response did not satisfy {schema.__name__} after {retries + 1} attempts"
    ) from last_error
