from agents.investigation_models import AnalysisOutput
from agents.llm import OpenRouterProvider, get_provider
import httpx


class FakeResponse:
    def raise_for_status(self):
        pass

    @staticmethod
    def json():
        return {"choices": [{"message": {"content": '{"ok":true}'}}]}


class FakeClient:
    def __init__(self, timeout):
        self.timeout = timeout
        self.request = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def post(self, url, *, headers, json):
        self.request = {"url": url, "headers": headers, "json": json}
        return FakeResponse()


def test_openrouter_provider_uses_compatible_endpoint_and_configured_model(monkeypatch):
    client = FakeClient(timeout=0)
    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.setenv("OPENROUTER_MODEL", "qwen/test-model")
    monkeypatch.setenv("OPENROUTER_SITE_URL", "http://localhost:5173")
    monkeypatch.setattr("agents.llm.httpx.Client", lambda timeout: client)

    provider = get_provider()
    result = provider.generate(
        "prompt",
        AnalysisOutput,
        system_prompt="system",
        timeout=2,
    )

    assert isinstance(provider, OpenRouterProvider)
    assert result == '{"ok":true}'
    assert client.request["url"] == (
        "https://openrouter.ai/api/v1/chat/completions"
    )
    assert client.request["headers"] == {
        "Authorization": "Bearer test-only-key",
        "X-Title": "AegisMesh",
        "HTTP-Referer": "http://localhost:5173",
    }
    assert client.request["json"]["model"] == "qwen/test-model"


def test_openrouter_requires_its_own_api_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    try:
        get_provider()
    except RuntimeError as error:
        assert "OPENROUTER_API_KEY is required" in str(error)
    else:
        raise AssertionError("OpenRouter provider accepted an empty API key")


def test_openrouter_defaults_to_a_free_model(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.delenv("OPENROUTER_MODEL", raising=False)

    provider = OpenRouterProvider()

    assert provider.model == "nvidia/nemotron-3-ultra-550b-a55b:free"
    assert provider.fallback_model == "google/gemma-4-31b-it:free"


def test_openrouter_fallback_is_explicit_and_never_openrouter_free(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.delenv("OPENROUTER_MODEL", raising=False)
    monkeypatch.setenv(
        "OPENROUTER_FALLBACK_MODEL",
        "google/gemma-4-31b-it:free",
    )

    provider = OpenRouterProvider()

    assert provider.model != "openrouter/free"
    assert provider.fallback_model != "openrouter/free"
    assert provider.model == "nvidia/nemotron-3-ultra-550b-a55b:free"
    assert provider.fallback_model == "google/gemma-4-31b-it:free"


def test_openrouter_rejects_random_free_fallback(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.setenv("OPENROUTER_FALLBACK_MODEL", "openrouter/free")

    try:
        OpenRouterProvider()
    except RuntimeError as error:
        assert "openrouter/free is forbidden" in str(error)
    else:
        raise AssertionError("Random openrouter/free fallback was accepted")


def test_openrouter_rejects_random_free_main_model(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.setenv("OPENROUTER_MODEL", "openrouter/free")

    try:
        OpenRouterProvider()
    except RuntimeError as error:
        assert "openrouter/free is forbidden" in str(error)
    else:
        raise AssertionError("Random openrouter/free main model was accepted")


def test_openrouter_retries_explicit_fallback_after_rate_limit(monkeypatch):
    requests = []

    class FallbackClient:
        def __init__(self, timeout):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def post(self, url, *, headers, json):
            requests.append(json["model"])
            if json["model"] == "nvidia/nemotron-3-ultra-550b-a55b:free":
                request = httpx.Request("POST", url)
                response = httpx.Response(429, request=request)
                raise httpx.HTTPStatusError(
                    "rate limited",
                    request=request,
                    response=response,
                )
            return FakeResponse()

    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.delenv("OPENROUTER_MODEL", raising=False)
    monkeypatch.setenv(
        "OPENROUTER_FALLBACK_MODEL",
        "google/gemma-4-31b-it:free",
    )
    monkeypatch.setattr("agents.llm.httpx.Client", lambda timeout: FallbackClient(timeout))

    provider = get_provider()
    result = provider.generate(
        "prompt",
        AnalysisOutput,
        system_prompt="system",
        timeout=2,
    )

    assert result == '{"ok":true}'
    assert requests == [
        "nvidia/nemotron-3-ultra-550b-a55b:free",
        "google/gemma-4-31b-it:free",
    ]
