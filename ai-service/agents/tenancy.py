"""Tenant context for the AI investigation service.

The tenant slug travels on ``incidents.created`` Kafka events and on the
``X-Tenant-Id`` header of service-token HTTP calls. It is stored in a
ContextVar so graph nodes, tools, and the RAG layer all resolve the same
tenant without threading it through every function signature.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

DEFAULT_TENANT = "default"
# Payload marker for shared, non-tenant knowledge (MITRE ATT&CK corpus).
GLOBAL_TENANT = "global"

_TENANT_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")

_current: ContextVar[str | None] = ContextVar("aegismesh_tenant", default=None)


def normalize_tenant(value: object) -> str | None:
    """Return a canonical tenant slug, or None when no tenant was supplied."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("tenant_id must be a string")
    slug = value.strip().lower()
    if not _TENANT_SLUG.fullmatch(slug):
        raise ValueError(f"Invalid tenant slug: {value!r}")
    return slug


def current_tenant() -> str:
    """Ambient tenant for the running unit of work (default when unset)."""
    return _current.get() or DEFAULT_TENANT


@contextmanager
def tenant_context(tenant_id: str | None) -> Iterator[str]:
    """Scope the ambient tenant for the duration of the block."""
    slug = normalize_tenant(tenant_id) or DEFAULT_TENANT
    token = _current.set(slug)
    try:
        yield slug
    finally:
        _current.reset(token)
