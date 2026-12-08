from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from functools import lru_cache
from typing import Any

from rag.ingest import DEFAULT_COLLECTION, DEFAULT_MODEL, embedding_prefix


@lru_cache(maxsize=2)
def _load_model(model_name: str) -> Any:
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError as ex:
        raise RuntimeError(
            "Install ai-service requirements to search the knowledge base "
            "(sentence-transformers is required)"
        ) from ex
    return SentenceTransformer(model_name)


@lru_cache(maxsize=1)
def _load_client(url: str, api_key: str | None) -> Any:
    try:
        from qdrant_client import QdrantClient
    except ImportError as ex:
        raise RuntimeError(
            "Install ai-service requirements to search the knowledge base "
            "(qdrant-client is required)"
        ) from ex
    return QdrantClient(url=url, api_key=api_key)


def _tenant_scope_condition(tenant: str) -> Any:
    """Qdrant condition matching the tenant's own docs plus shared content."""
    from agents.tenancy import GLOBAL_TENANT

    from qdrant_client.models import FieldCondition, MatchAny

    allowed = [tenant] if tenant == GLOBAL_TENANT else [tenant, GLOBAL_TENANT]
    return FieldCondition(
        key="tenant_id",
        match=MatchAny(any=allowed),
    )


def _qdrant_filter(value: Any, tenant: str | None = None) -> Any:
    conditions: list[Any] = []
    if isinstance(value, Mapping):
        try:
            from qdrant_client.models import (
                FieldCondition,
                MatchAny,
                MatchValue,
            )
        except ImportError as ex:
            raise RuntimeError("qdrant-client is required to build search filters") from ex

        for key, expected in value.items():
            if expected is None:
                continue
            if isinstance(expected, Sequence) and not isinstance(expected, (str, bytes)):
                conditions.append(FieldCondition(
                    key=key,
                    match=MatchAny(any=list(expected)),
                ))
            else:
                conditions.append(FieldCondition(
                    key=key,
                    match=MatchValue(value=expected),
                ))
    elif value is not None:
        if tenant is None:
            return value
        try:
            from qdrant_client.models import Filter
        except ImportError as ex:
            raise RuntimeError("qdrant-client is required to build search filters") from ex
        if not isinstance(value, Filter):
            return value
        must = list(value.must or [])
        must.append(_tenant_scope_condition(tenant))
        return Filter(
            must=must,
            should=value.should,
            must_not=value.must_not,
            min_should=value.min_should,
        )

    if tenant is not None:
        conditions.append(_tenant_scope_condition(tenant))
    if not conditions:
        return None
    from qdrant_client.models import Filter

    return Filter(must=conditions)


def _resolve_search_tenant(tenant: str | None) -> str:
    if tenant is not None:
        from agents.tenancy import normalize_tenant

        return normalize_tenant(tenant) or "default"
    try:
        from agents.tenancy import current_tenant

        return current_tenant()
    except Exception:
        return "default"


def search_knowledge(
    query: str,
    top_k: int = 4,
    filter: Any = None,
    tenant: str | None = None,
) -> list[dict[str, Any]]:
    if not query or not query.strip():
        raise ValueError("query must not be empty")
    if top_k < 1:
        raise ValueError("top_k must be at least one")

    tenant_slug = _resolve_search_tenant(tenant)
    model_name = os.getenv("RAG_EMBEDDING_MODEL", DEFAULT_MODEL)
    qdrant_url = os.getenv("RAG_QDRANT_URL", "http://localhost:6333")
    collection = os.getenv("RAG_QDRANT_COLLECTION", DEFAULT_COLLECTION)
    model = _load_model(model_name)
    client = _load_client(qdrant_url, os.getenv("RAG_QDRANT_API_KEY"))
    query_vector = model.encode(
        f"{embedding_prefix(model_name, 'query')}{query}",
        normalize_embeddings=True,
        convert_to_numpy=True,
        show_progress_bar=False,
    ).tolist()
    hits = client.search(
        collection_name=collection,
        query_vector=query_vector,
        query_filter=_qdrant_filter(filter, tenant_slug),
        limit=top_k,
        with_payload=True,
    )
    results = []
    for hit in hits:
        payload = hit.payload or {}
        metadata = payload.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {key: value for key, value in payload.items() if key != "text"}
        results.append({
            "text": payload.get("text", ""),
            "score": float(hit.score),
            "metadata": metadata,
        })
    return results
