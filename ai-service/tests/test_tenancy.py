"""Phase 1 acceptance tests for tenant isolation in the AI service."""
from __future__ import annotations

import json
from typing import Any

import pytest
from agents.backend import BackendClient
from agents.consumer import IncidentInvestigationConsumer, InvalidIncidentEvent
from agents.investigation import InvestigationRunner
from agents.tenancy import current_tenant, tenant_context
from rag import search


class RecordingRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[int, str | None]] = []

    def run(self, incident_id: int, tenant_id: str | None = None) -> dict[str, Any]:
        self.calls.append((incident_id, tenant_id))
        return {"incident": {"id": incident_id}, "tenant": tenant_id}


class FakeGraph:
    def __init__(self) -> None:
        self.invocations: list[tuple[dict[str, Any], dict[str, Any]]] = []

    def invoke(self, payload: Any, config: dict[str, Any] | None = None) -> dict[str, Any]:
        self.invocations.append((payload, config or {}))
        return {"status": "DONE", **(payload if isinstance(payload, dict) else {})}

    def get_state(self, config: dict[str, Any]) -> Any:
        return type("Snap", (), {"values": {}, "next": ()})()


class FakeBackend:
    def __init__(self) -> None:
        self.tenants: list[str | None] = []

    def set_incident_context(self, incident_id: int) -> None:
        del incident_id

    def set_tenant_context(self, tenant_id: str | None) -> None:
        self.tenants.append(tenant_id)

    def get_incident(self, incident_id: int) -> dict[str, Any]:
        return {"id": incident_id, "status": "OPEN"}

    def update_status(self, incident_id: int, status: str) -> dict[str, Any]:
        return {"id": incident_id, "status": status}

    def close(self) -> None:
        pass


def _consumer(runner: RecordingRunner) -> IncidentInvestigationConsumer:
    return IncidentInvestigationConsumer(
        runner=runner, bootstrap=None, topic="incidents.created", group_id="test"
    )


def test_consumer_passes_tenant_id_to_runner():
    runner = RecordingRunner()
    consumer = _consumer(runner)

    consumer.handle_value(json.dumps({"id": 7, "tenant_id": "acme"}))
    consumer.handle_value(json.dumps({"id": 8, "tenantId": "beta-corp"}))
    consumer.handle_value(json.dumps({"id": 9}))

    assert runner.calls == [(7, "acme"), (8, "beta-corp"), (9, "default")]


def test_consumer_rejects_invalid_tenant():
    consumer = _consumer(RecordingRunner())

    with pytest.raises(InvalidIncidentEvent):
        consumer.handle_value(json.dumps({"id": 1, "tenant_id": "Bad Tenant!"}))


def test_runner_scopes_checkpoint_thread_and_backend_to_tenant():
    backend = FakeBackend()
    graph = FakeGraph()
    runner = InvestigationRunner(backend, graph=graph)

    runner.run(42, tenant_id="acme")

    assert backend.tenants == ["acme"]
    payload, config = graph.invocations[0]
    assert payload["tenant_id"] == "acme"
    assert config["configurable"]["thread_id"] == "acme:42"


def test_runner_defaults_to_default_tenant():
    backend = FakeBackend()
    graph = FakeGraph()
    runner = InvestigationRunner(backend, graph=graph)

    runner.run(1)

    assert backend.tenants == ["default"]
    _, config = graph.invocations[0]
    assert config["configurable"]["thread_id"] == "default:1"


def test_backend_client_sends_tenant_header():
    client = BackendClient(
        base_url="http://backend.test",
        service_token="x" * 40,
    )
    client.set_tenant_context("acme")
    client.set_incident_context(5)

    headers = client._request_headers()

    assert headers["X-Tenant-Id"] == "acme"
    assert headers["X-Incident-ID"] == "5"

    client.set_tenant_context(None)
    assert "X-Tenant-Id" not in client._request_headers()
    client.close()


def test_tenant_contextvar_isolation():
    assert current_tenant() == "default"
    with tenant_context("acme"):
        assert current_tenant() == "acme"
        with tenant_context("beta"):
            assert current_tenant() == "beta"
        assert current_tenant() == "acme"
    assert current_tenant() == "default"


def test_search_knowledge_applies_tenant_filter(monkeypatch):
    qdrant = pytest.importorskip("qdrant_client")

    class FakeClient:
        def search(self, **kwargs):
            self.kwargs = kwargs
            return []

    client = FakeClient()
    monkeypatch.setattr(search, "_load_model", lambda _: _DummyEncoder())
    monkeypatch.setattr(search, "_load_client", lambda *_: client)

    search.search_knowledge("brute force ssh", tenant="acme")

    conditions = client.kwargs["query_filter"].must
    tenant_conditions = [c for c in conditions if c.key == "tenant_id"]
    assert len(tenant_conditions) == 1
    assert set(tenant_conditions[0].match.any) == {"acme", "global"}


def test_search_knowledge_global_tenant_sees_only_shared(monkeypatch):
    pytest.importorskip("qdrant_client")

    class FakeClient:
        def search(self, **kwargs):
            self.kwargs = kwargs
            return []

    client = FakeClient()
    monkeypatch.setattr(search, "_load_model", lambda _: _DummyEncoder())
    monkeypatch.setattr(search, "_load_client", lambda *_: client)

    search.search_knowledge("brute force ssh", tenant="global")

    conditions = client.kwargs["query_filter"].must
    tenant_conditions = [c for c in conditions if c.key == "tenant_id"]
    assert set(tenant_conditions[0].match.any) == {"global"}


class _DummyEncoder:
    tokenizer = None
    max_seq_length = 512

    def encode(self, texts, **kwargs):
        import numpy as np

        return np.zeros(3)
