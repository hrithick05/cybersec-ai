from __future__ import annotations

import json
import logging
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime

_incident_id: ContextVar[str | None] = ContextVar("incident_id", default=None)


@contextmanager
def incident_log_context(incident_id: int | str | None) -> Iterator[None]:
    token = _incident_id.set(None if incident_id is None else str(incident_id))
    try:
        yield
    finally:
        _incident_id.reset(token)


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, object] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "service": "aegismesh-ai-service",
        }
        incident_id = getattr(record, "incident_id", None) or _incident_id.get()
        if incident_id is not None:
            entry["incident_id"] = str(incident_id)
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=True)


def configure_json_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.INFO)
