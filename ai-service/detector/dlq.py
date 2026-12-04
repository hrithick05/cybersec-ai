"""Dead-letter queue for poison/malformed events.

The detector never blocks its consumer on a bad message: poison events are
serialized to a DLQ sink and processing continues. The sink is an interface
so a real broker (e.g. a ``*.dlq`` Kafka topic) can be plugged in; the
default local implementation appends JSON lines to a file.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Protocol


class DeadLetterSink(Protocol):
    def publish(self, payload: dict[str, Any]) -> None: ...


class JsonlDeadLetterQueue:
    """Append-only JSONL DLQ. One file per process; thread-safe."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._count = 0

    def publish(self, payload: dict[str, Any]) -> None:
        record = {
            "dead_lettered_at_epoch": time.time(),
            **payload,
        }
        line = json.dumps(record, default=str, allow_nan=False) + "\n"
        with self._lock:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(line)
            self._count += 1

    @property
    def count(self) -> int:
        return self._count


class NullDeadLetterQueue:
    """Drops poison events while counting them (tests / dry runs)."""

    def __init__(self) -> None:
        self._count = 0
        self._lock = threading.Lock()

    def publish(self, payload: dict[str, Any]) -> None:
        with self._lock:
            self._count += 1

    @property
    def count(self) -> int:
        return self._count
