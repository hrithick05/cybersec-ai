"""Model registry: register, promote, rollback, auto-rollback triggers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from detector import artifacts, registry
from test_serving import _tiny_bundle


@pytest.fixture()
def registry_env(tmp_path, monkeypatch):
    versions = tmp_path / "versions"
    index = tmp_path / "registry" / "index.json"
    monkeypatch.setattr(registry, "VERSIONS_DIR", versions)
    monkeypatch.setattr(registry, "INDEX_PATH", index)
    monkeypatch.setattr(registry, "ACTIVE_BUNDLE", tmp_path / "detector.joblib")
    monkeypatch.setattr(registry, "ACTIVE_RULES", tmp_path / "flow_rules.joblib")
    return tmp_path


def _version_dir(root: Path, name: str, version: str) -> Path:
    src = root / name
    src.mkdir()
    bundle = _tiny_bundle()
    bundle["model_version"] = version
    manifest = artifacts.build_manifest(
        model_version=version,
        bundle=bundle,
        config={"seed": 1},
        data_cache_key="cache",
        metrics_path=None,
        root=root,
    )
    artifacts.write_artifact(bundle, src / "detector.joblib", manifest)
    return src


def test_register_promote_rollback(registry_env):
    v1 = _version_dir(registry_env, "v1src", "ver-one")
    v2 = _version_dir(registry_env, "v2src", "ver-two")

    registry.register_version(v1)
    assert registry.status()["active"] == "ver-one"
    assert (registry_env / "detector.joblib").is_file()

    registry.register_version(v2)
    status = registry.status()
    assert status["active"] == "ver-two"
    assert status["previous"] == "ver-one"

    record = registry.rollback(reason="test")
    assert record["version"] == "ver-one"
    assert registry.status()["active"] == "ver-one"
    index = json.loads(registry.INDEX_PATH.read_text(encoding="utf-8"))
    assert index["history"][-1]["reason"] == "test"


def test_rollback_without_previous_is_noop(registry_env):
    assert registry.rollback(reason="nothing") is None


def test_auto_rollback_triggers(registry_env):
    v1 = _version_dir(registry_env, "v1src", "ver-one")
    v2 = _version_dir(registry_env, "v2src", "ver-two")
    registry.register_version(v1)
    registry.register_version(v2)

    assert registry.maybe_auto_rollback(drift_level="warning") is None
    assert registry.maybe_auto_rollback(health_ok=True) is None
    assert registry.maybe_auto_rollback(drift_level="critical") is not None
    assert registry.status()["active"] == "ver-one"

    # Re-register v2 then trigger via health failure.
    v2b = _version_dir(registry_env, "v2bsrc", "ver-two-b")
    registry.register_version(v2b)
    registry.maybe_auto_rollback(health_ok=False, enabled=True)
    assert registry.status()["active"] == "ver-one"
    assert registry.maybe_auto_rollback(
        drift_level="critical", enabled=False
    ) is None


def test_register_rejects_duplicate_and_tampered(registry_env):
    v1 = _version_dir(registry_env, "v1src", "ver-one")
    registry.register_version(v1)
    with pytest.raises(FileExistsError):
        registry.register_version(v1)

    bad = _version_dir(registry_env, "badsrc", "ver-bad")
    blob = bytearray((bad / "detector.joblib").read_bytes())
    blob[-1] ^= 0xFF
    (bad / "detector.joblib").write_bytes(bytes(blob))
    with pytest.raises((FileNotFoundError, ValueError)):
        registry.register_version(bad)
