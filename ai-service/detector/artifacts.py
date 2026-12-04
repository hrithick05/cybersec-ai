"""Model artifact manifest and integrity verification.

Every served model is saved as ``<model>.joblib`` plus ``<model>.manifest.json``.
The manifest records provenance (version, git commit, data cache key, config
hash, feature list and order, metrics hash, training date, library versions)
and a SHA-256 of the artifact file itself. ``verify_artifact`` refuses to
load a bundle whose hash does not match, and callers must not unpickle model
files from untrusted paths.
"""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MANIFEST_SCHEMA_VERSION = 1


def _git_commit(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if result.returncode != 0:
        return "unknown"
    return result.stdout.strip() or "unknown"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_json(payload: Any) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def library_versions() -> dict[str, str]:
    versions: dict[str, str] = {"python": platform.python_version()}
    for name in ("numpy", "pandas", "scikit-learn", "lightgbm", "joblib"):
        try:
            module = __import__(name)
            versions[name] = str(getattr(module, "__version__", "unknown"))
        except Exception:
            versions[name] = "unavailable"
    return versions


def build_manifest(
    *,
    model_version: str,
    bundle: dict[str, Any],
    config: dict[str, Any],
    data_cache_key: str | None,
    metrics_path: Path | None,
    root: Path,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    feature_names = list(
        getattr(bundle.get("preprocessor"), "feature_names_", None)
        or bundle.get("feature_names", [])
    )
    manifest = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "model_version": model_version,
        "git_commit": _git_commit(root),
        "data_cache_key": data_cache_key,
        "config_hash": _sha256_json(config),
        "feature_list": feature_names,
        "feature_order": "preprocessor.feature_names_ (post-selection order)",
        "input_feature_names": list(bundle.get("feature_names", [])),
        "binary_threshold": bundle.get("binary_threshold"),
        "unknown_family_confidence": bundle.get("unknown_family_confidence"),
        "unknown_routing_policy": (bundle.get("unknown_routing") or {}).get(
            "policy_id"
        ),
        "metrics_sha256": (
            _sha256_file(metrics_path) if metrics_path and metrics_path.is_file()
            else None
        ),
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "library_versions": library_versions(),
    }
    if extra:
        manifest.update(extra)
    return manifest


def write_artifact(
    bundle: dict[str, Any],
    model_path: Path,
    manifest: dict[str, Any],
) -> dict[str, Any]:
    """Write bundle + manifest atomically and return the manifest with hash."""
    import joblib

    model_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = model_path.with_suffix(model_path.suffix + ".tmp")
    joblib.dump(bundle, temporary, compress=3)
    temporary.replace(model_path)
    manifest = dict(manifest)
    manifest["artifact_sha256"] = _sha256_file(model_path)
    manifest_path = model_path.with_suffix(".manifest.json")
    manifest_temporary = manifest_path.with_suffix(".tmp")
    manifest_temporary.write_text(
        json.dumps(manifest, indent=2, allow_nan=False), encoding="utf-8"
    )
    manifest_temporary.replace(manifest_path)
    return manifest


def verify_artifact(model_path: Path) -> dict[str, Any]:
    """Load and verify a model artifact. Raises on any integrity problem."""
    model_path = Path(model_path)
    manifest_path = model_path.with_suffix(".manifest.json")
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"Model manifest missing for {model_path}; refusing to load"
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected = manifest.get("artifact_sha256")
    if not expected:
        raise ValueError("Model manifest has no artifact_sha256")
    actual = _sha256_file(model_path)
    if actual != expected:
        raise ValueError(
            f"Model artifact hash mismatch for {model_path}: "
            f"manifest={expected} file={actual}; refusing to load"
        )
    return manifest


def load_verified_bundle(model_path: Path):
    """Verify then unpickle a bundle. Only call with trusted local paths."""
    import joblib

    verify_artifact(model_path)
    return joblib.load(model_path)
