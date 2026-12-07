"""Opt-in per-event evaluation log for external-validation replays.

When enabled (``--eval-log`` on the detector consumer, or the same writer
used by the in-process runner), every scored event produces one JSONL line
with the frozen model's outputs. The writer is a pure side channel: it never
feeds back into scoring, so alert decisions are identical with the flag on
or off (covered by tests).
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


class EvalLogWriter:
    """Append-only JSONL writer; flushes periodically and on close."""

    def __init__(self, path: Path, *, flush_every: int = 1) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a", encoding="utf-8")
        self._pending = 0
        self._flush_every = int(flush_every)
        self._started = time.monotonic()

    def write(self, record: dict[str, Any]) -> None:
        self._fh.write(json.dumps(record, separators=(",", ":")) + "\n")
        self._pending += 1
        if self._pending >= self._flush_every:
            self._fh.flush()
            self._pending = 0

    def close(self) -> None:
        try:
            self._fh.flush()
            self._fh.close()
        except Exception:
            pass

    @property
    def elapsed_seconds(self) -> float:
        return time.monotonic() - self._started


def eval_record(
    *,
    event_id: str,
    status: str,
    result: dict[str, Any] | None,
    processing_time_ms: float | None,
) -> dict[str, Any]:
    """Build one evaluation-log line from a detector result."""
    result = result or {}
    available = bool(result.get("available"))
    is_attack = bool(result.get("is_attack")) if available else None
    is_attack_hr = (
        bool(result.get("is_attack_high_recall")) if available else None
    )
    family = result.get("attack_family") or result.get("threat_class")
    return {
        "event_id": event_id,
        "status": status,
        "available": available,
        "degraded": bool(result.get("degraded")),
        "serving_mode": result.get("serving_mode"),
        "raw_score": result.get("raw_score"),
        "attack_probability": result.get("attack_probability"),
        "decision_high_precision": is_attack,
        "decision_high_recall": is_attack_hr,
        "predicted_family": family if is_attack else None,
        "attack_family": result.get("attack_family"),
        "threat_class": result.get("threat_class"),
        "model_version": result.get("model_version"),
        "feature_coverage": result.get("feature_coverage"),
        "processing_time_ms": processing_time_ms,
    }
