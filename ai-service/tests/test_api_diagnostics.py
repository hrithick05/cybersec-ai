import json

from api import main


def test_agent_status_reports_mock_mode_and_disabled_consumer(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    monkeypatch.setenv("INVESTIGATION_KAFKA_ENABLED", "false")

    result = main.agent_status()

    assert result["provider"] == "mock"
    assert result["model"] == "MockProvider"
    assert result["provider_ready"] is True
    assert result["investigation_consumer_enabled"] is False
    assert result["investigation_consumer_running"] is False


def test_agent_status_reports_missing_openai_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_MODEL", "test-model")

    result = main.agent_status()

    assert result["provider"] == "openai"
    assert result["model"] == "test-model"
    assert result["provider_ready"] is False


def test_agent_status_reports_openrouter_configuration(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.setenv("OPENROUTER_MODEL", "qwen/test-model")

    result = main.agent_status()

    assert result["provider"] == "openrouter"
    assert result["model"] == "qwen/test-model"
    assert result["provider_ready"] is True
    assert result["provider_state"] == "configured"


def test_agent_status_reports_openrouter_quota_cooldown(monkeypatch):
    import time

    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.setattr(
        "agents.llm._openrouter_quota_blocked_until",
        time.monotonic() + 60,
    )

    result = main.agent_status()

    assert result["provider_state"] == "rate_limited"
    assert result["provider_retry_after_seconds"] > 0


def test_agent_status_reports_configured_fallback_during_openrouter_cooldown(
    monkeypatch,
):
    import time

    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.setenv("LLM_FALLBACK_PROVIDERS", "groq")
    monkeypatch.setenv("LLM_FALLBACK_GROQ_API_KEY", "test-groq-key")
    monkeypatch.setenv("LLM_FALLBACK_GROQ_MODEL", "test-model")
    monkeypatch.delenv("LLM_FALLBACK_GROQ_BASE_URL", raising=False)
    monkeypatch.setattr(
        "agents.llm._openrouter_quota_blocked_until",
        time.monotonic() + 60,
    )

    result = main.agent_status()

    assert result["provider_ready"] is True
    assert result["provider_state"] == "fallback_configured"
    assert result["fallback_providers"] == [{"name": "groq", "configured": True}]


def test_invalid_resume_logs_field_errors_without_logging_payload_values(
    monkeypatch,
    caplog,
):
    from fastapi.testclient import TestClient

    service_token = "test-investigation-token-0123456789"
    monkeypatch.setenv("INVESTIGATION_SERVICE_TOKEN", service_token)
    monkeypatch.delenv("INVESTIGATION_KAFKA_ENABLED", raising=False)

    response = TestClient(main.app).post(
        "/resume",
        json={
            "incident_id": 444,
            "proposal_id": "proposal-444",
            "action_id": 193,
            "decision": "sensitive-decision-value",
            "comment": "sensitive-comment-value",
        },
        headers={"X-Service-Token": service_token},
    )

    assert response.status_code == 422
    assert "Rejected invalid resume payload" in caplog.text
    assert "decision" in caplog.text
    assert "decided_at" not in caplog.text
    assert "sensitive-decision-value" not in caplog.text
    assert "sensitive-comment-value" not in caplog.text


def test_models_only_returns_metrics_for_the_active_artifact(tmp_path, monkeypatch):
    model_dir = tmp_path / "models"
    model_dir.mkdir()
    (model_dir / "detector.manifest.json").write_text(json.dumps({
        "model_version": "active-v1",
        "feature_list": ["a", "b"],
        "trained_at_utc": "2026-12-01T00:00:00Z",
    }), encoding="utf-8")
    (model_dir / "metrics.json").write_text(json.dumps({
        "evaluation_status": "complete",
        "deployment_model": {"model_version": "older-v0"},
        "protocol_a": {"mean_and_worst_day": {"precision": 0.9}},
    }), encoding="utf-8")
    monkeypatch.setattr(main, "_MODEL_DIR", model_dir)
    monkeypatch.setattr(main, "_drift_monitor", None)
    monkeypatch.setattr(main.service, "health", lambda: {
        "detector": {
            "model_version": "active-v1",
            "status": "ok",
            "artifact_verified": True,
            "degraded": False,
            "degraded_reason": None,
        },
    })

    result = main.models()

    assert result["model_version"] == "active-v1"
    assert result["artifact_verified"] is True
    assert result["degraded"] is False
    assert result["feature_count"] == 2
    assert result["metrics_match_active_model"] is False
    assert result["precision"] is None


def test_coverage_uses_enabled_rules_and_local_mitre_metadata(tmp_path, monkeypatch):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "ssh.yaml").write_text(
        "rule:\n"
        "  id: AEG-SSH\n"
        "  name: SSH brute force\n"
        "  threat_class: brute_force\n"
        "  attack_ids: [T1110]\n"
        "  enabled: true\n",
        encoding="utf-8",
    )
    (rules_dir / "disabled.yaml").write_text(
        "rule:\n  id: AEG-OFF\n  attack_ids: [T1046]\n  enabled: false\n",
        encoding="utf-8",
    )
    mitre_path = tmp_path / "enterprise-attack.json"
    mitre_path.write_text(json.dumps({
        "techniques": [{
            "id": "T1110",
            "name": "Brute Force",
            "tactic": "Credential Access",
        }],
    }), encoding="utf-8")
    monkeypatch.setattr(main, "_RULES_DIR", rules_dir)
    monkeypatch.setattr(main, "_MITRE_PATH", mitre_path)

    result = main.coverage()

    assert result["rule_count"] == 2
    assert result["enabled_rule_count"] == 1
    assert result["technique_count"] == 1
    assert result["techniques"] == [{
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
    }]
