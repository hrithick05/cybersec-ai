"""Model registry layout, promotion, and rollback (Phase 4).

Layout::

    models/versions/<version>/
        detector.joblib + detector.manifest.json
        flow_rules.joblib + flow_rules.manifest.json
        metrics.json           (snapshot at registration)
    models/registry/index.json
        {"active": "<version>", "previous": "<version>|null",
         "history": [{version, registered_at, git_commit, artifact_sha256,
                      rolled_back_from, reason}]}

The serving path keeps loading ``models/detector.joblib``; promotion copies
the versioned artifact into place atomically. Rollback restores the previous
version and records an audit entry. Automatic rollback is triggered by
``maybe_auto_rollback`` when drift is critical or the health check fails.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from detector import artifacts

logger = logging.getLogger("detector.registry")

ROOT = Path(__file__).resolve().parents[2]
MODELS_DIR = ROOT / "models"
VERSIONS_DIR = MODELS_DIR / "versions"
INDEX_PATH = MODELS_DIR / "registry" / "index.json"
ACTIVE_BUNDLE = MODELS_DIR / "detector.joblib"
ACTIVE_RULES = MODELS_DIR / "flow_rules.joblib"


def _git_commit() -> str | None:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT, capture_output=True, text=True, timeout=10,
            check=False,
        ).stdout.strip() or None
    except Exception:  # noqa: BLE001
        return None


def _load_index() -> dict[str, Any]:
    if INDEX_PATH.is_file():
        return json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    return {"active": None, "previous": None, "history": []}


def _save_index(index: dict[str, Any]) -> None:
    INDEX_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = INDEX_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(index, indent=2), encoding="utf-8")
    temporary.replace(INDEX_PATH)


def register_version(
    version_dir: Path,
    *,
    metrics_path: Path | None = None,
    activate: bool = True,
) -> dict[str, Any]:
    """Register a trained version directory and optionally promote it."""
    version_dir = Path(version_dir)
    bundle_path = version_dir / "detector.joblib"
    manifest = artifacts.verify_artifact(bundle_path)
    version = manifest.get("model_version") or version_dir.name
    target = VERSIONS_DIR / str(version)
    if target.exists():
        raise FileExistsError(f"Version already registered: {version}")
    target.mkdir(parents=True)
    for name in ("detector.joblib", "detector.manifest.json",
                 "flow_rules.joblib", "flow_rules.manifest.json"):
        source = version_dir / name
        if source.is_file():
            shutil.copy2(source, target / name)
    if metrics_path is not None and Path(metrics_path).is_file():
        shutil.copy2(metrics_path, target / "metrics.json")

    index = _load_index()
    entry = {
        "version": str(version),
        "registered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_commit": _git_commit(),
        "artifact_sha256": manifest.get("artifact_sha256"),
        "metrics_hash": None,
    }
    index["history"].append(entry)
    if activate:
        previous = index.get("active")
        index["previous"] = previous
        index["active"] = str(version)
        _promote(target)
    _save_index(index)
    return entry


def _promote(version_dir: Path) -> None:
    """Copy a registered version into the live models/ paths atomically."""
    for source_name, target_name in (
        ("detector.joblib", ACTIVE_BUNDLE),
        ("detector.manifest.json", ACTIVE_BUNDLE.with_suffix(".manifest.json")),
        ("flow_rules.joblib", ACTIVE_RULES),
        ("flow_rules.manifest.json", ACTIVE_RULES.with_suffix(".manifest.json")),
    ):
        source = version_dir / source_name
        if not source.is_file():
            continue
        temporary = target_name.with_suffix(target_name.suffix + ".tmp")
        shutil.copy2(source, temporary)
        temporary.replace(target_name)


def rollback(*, reason: str) -> dict[str, Any] | None:
    """Restore the previously active version. Returns the audit record."""
    index = _load_index()
    previous = index.get("previous")
    if not previous:
        logger.error("Rollback requested but no previous version registered")
        return None
    previous_dir = VERSIONS_DIR / str(previous)
    if not previous_dir.is_dir():
        logger.error("Previous version directory missing: %s", previous_dir)
        return None
    current = index.get("active")
    _promote(previous_dir)
    index["previous"] = current
    index["active"] = str(previous)
    record = {
        "version": str(previous),
        "registered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_commit": _git_commit(),
        "rolled_back_from": current,
        "reason": reason,
    }
    index["history"].append(record)
    _save_index(index)
    logger.warning("Rolled back to %s (reason=%s)", previous, reason)
    return record


def maybe_auto_rollback(
    *,
    drift_level: str | None = None,
    health_ok: bool = True,
    enabled: bool = True,
) -> dict[str, Any] | None:
    """Automatic rollback on critical drift or failed health check."""
    if not enabled:
        return None
    trigger = None
    if drift_level == "critical":
        trigger = "critical_drift"
    elif not health_ok:
        trigger = "health_check_failed"
    if trigger is None:
        return None
    return rollback(reason=trigger)


def status() -> dict[str, Any]:
    index = _load_index()
    active_dir = (
        VERSIONS_DIR / str(index["active"]) if index.get("active") else None
    )
    return {
        "active": index.get("active"),
        "previous": index.get("previous"),
        "active_dir": str(active_dir) if active_dir else None,
        "active_verified": (
            active_dir is not None
            and (active_dir / "detector.joblib").is_file()
        ),
        "history_length": len(index.get("history", [])),
        "versions_dir": str(VERSIONS_DIR),
    }
