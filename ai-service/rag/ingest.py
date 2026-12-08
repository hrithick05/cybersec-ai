from __future__ import annotations

import argparse
import json
import math
import os
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from agents.safety import valid_action
from agents.tenancy import GLOBAL_TENANT

DEFAULT_MODEL = "intfloat/e5-base-v2"
DEFAULT_COLLECTION = "security_kb"
DEFAULT_MAX_TOKENS = 507
DEFAULT_OVERLAP = 100
_TENANT_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_FRONTMATTER = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", re.DOTALL)


@dataclass(frozen=True)
class KnowledgeDocument:
    text: str
    source: str
    technique_id: str | None = None
    tactic: str | None = None
    title: str | None = None
    tenant_id: str = GLOBAL_TENANT
    extra_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class KnowledgeChunk:
    text: str
    source: str
    technique_id: str | None
    tactic: str | None
    title: str | None
    chunk_index: int
    token_count: int
    tenant_id: str = GLOBAL_TENANT
    extra_metadata: dict[str, Any] = field(default_factory=dict)


def embedding_prefix(model_name: str, role: str) -> str:
    if model_name.lower().startswith("intfloat/e5-"):
        return "query: " if role == "query" else "passage: "
    return ""


def default_knowledge_dir() -> Path:
    configured = os.getenv("RAG_KNOWLEDGE_DIR")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[2] / "data" / "knowledge"


def _mitigation_text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        name = str(value.get("name", "")).strip()
        description = str(value.get("description", "")).strip()
        return ": ".join(part for part in (name, description) if part)
    return ""


def _normalized_techniques(data: dict[str, Any]) -> list[dict[str, Any]]:
    techniques = data.get("techniques")
    if isinstance(techniques, list):
        return [item for item in techniques if isinstance(item, dict)]

    objects = data.get("objects")
    if not isinstance(objects, list):
        raise TypeError("MITRE JSON must contain a 'techniques' or STIX 'objects' array")

    by_id = {
        item.get("id"): item
        for item in objects
        if isinstance(item, dict) and item.get("type") == "course-of-action"
    }
    mitigations_by_technique: dict[str, list[str]] = defaultdict(list)
    for relation in objects:
        if (
            not isinstance(relation, dict)
            or relation.get("type") != "relationship"
            or relation.get("relationship_type") != "mitigates"
        ):
            continue
        course = by_id.get(relation.get("source_ref"), {})
        target = relation.get("target_ref")
        mitigation = _mitigation_text(course)
        if target and mitigation:
            mitigations_by_technique[target].append(mitigation)

    normalized = []
    for item in objects:
        if (
            not isinstance(item, dict)
            or item.get("type") != "attack-pattern"
            or item.get("revoked")
            or item.get("x_mitre_deprecated")
        ):
            continue
        external_id = next(
            (
                reference.get("external_id")
                for reference in item.get("external_references", [])
                if reference.get("source_name") == "mitre-attack"
                and reference.get("external_id")
            ),
            None,
        )
        if not external_id:
            continue
        phase = next(
            (
                entry.get("phase_name", "").replace("-", " ").title()
                for entry in item.get("kill_chain_phases", [])
                if entry.get("kill_chain_name") == "mitre-attack"
            ),
            None,
        )
        normalized.append({
            "id": external_id,
            "name": item.get("name", external_id),
            "tactic": phase,
            "description": item.get("description", ""),
            "detection": item.get("x_mitre_detection", ""),
            "mitigations": mitigations_by_technique.get(item.get("id"), []),
        })
    return normalized


def _technique_document(
    technique: dict[str, Any], source: str
) -> KnowledgeDocument | None:
    technique_id = str(technique.get("id", "")).strip()
    name = str(technique.get("name", "")).strip()
    if not technique_id or not name:
        return None

    mitigations = technique.get("mitigations", [])
    if isinstance(mitigations, str):
        mitigations = [mitigations]
    elif not isinstance(mitigations, list):
        mitigations = []
    mitigation_text = "; ".join(
        text for text in (_mitigation_text(item) for item in mitigations) if text
    )
    tactic = technique.get("tactic")
    description = str(technique.get("description", "")).strip()
    detection = str(technique.get("detection", "")).strip()
    text = "\n".join(filter(None, (
        f"MITRE ATT&CK Enterprise technique: {technique_id} — {name}",
        f"Tactic: {tactic}" if tactic else "",
        f"Description: {description}" if description else "",
        f"Detection: {detection}" if detection else "",
        f"Mitigations: {mitigation_text}" if mitigation_text else "",
    )))
    return KnowledgeDocument(
        text=text,
        source=source,
        technique_id=technique_id,
        tactic=str(tactic) if tactic else None,
        title=name,
    )


def _load_mitre_file(path: Path, source: str) -> list[KnowledgeDocument]:
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise TypeError(f"{path} must contain a JSON object")
    return [
        document
        for item in _normalized_techniques(data)
        if (document := _technique_document(item, source)) is not None
    ]


def _tenant_from_source(source: str) -> str | None:
    parts = source.split("/")
    if "tenants" in parts:
        index = parts.index("tenants")
        if index + 1 < len(parts):
            return parts[index + 1]
    return None


def _resolve_document_tenant(metadata: dict[str, Any], source: str) -> str:
    raw = metadata.get("tenant_id") or _tenant_from_source(source) or GLOBAL_TENANT
    tenant = str(raw).strip().lower()
    if not _TENANT_SLUG.fullmatch(tenant):
        raise ValueError(f"Invalid tenant_id {raw!r} for knowledge source {source}")
    return tenant


def _load_markdown_file(path: Path, source: str) -> KnowledgeDocument:
    raw = path.read_text(encoding="utf-8")
    match = _FRONTMATTER.match(raw)
    metadata: dict[str, Any] = {}
    text = raw
    if match:
        loaded = yaml.safe_load(match.group(1)) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"Front matter in {path} must be a YAML object")
        metadata = loaded
        text = raw[match.end():].strip()

    actions = metadata.get("recommended_whitelisted_actions", [])
    if actions and (
        not isinstance(actions, list)
        or any(not isinstance(action, str) or not valid_action(action) for action in actions)
    ):
        raise ValueError(f"{path} recommends an action outside the safety whitelist")

    heading = re.search(r"(?m)^#\s+(.+?)\s*$", text)
    title = metadata.get("title") or (heading.group(1) if heading else path.stem)
    return KnowledgeDocument(
        text=text,
        source=source,
        technique_id=metadata.get("technique_id"),
        tactic=metadata.get("tactic"),
        title=str(title),
        tenant_id=_resolve_document_tenant(metadata, source),
        extra_metadata={
            "recommended_whitelisted_actions": actions,
        } if actions else {},
    )


def load_knowledge_sources(
    knowledge_dir: Path | str | None = None,
) -> list[KnowledgeDocument]:
    root = Path(knowledge_dir) if knowledge_dir is not None else default_knowledge_dir()
    if not root.is_dir():
        raise FileNotFoundError(f"Knowledge directory not found: {root}")

    documents: list[KnowledgeDocument] = []
    for path in sorted(root.rglob("*.json")):
        source = path.relative_to(root).as_posix()
        documents.extend(_load_mitre_file(path, source))
    for path in sorted(root.rglob("*.md")):
        source = path.relative_to(root).as_posix()
        documents.append(_load_markdown_file(path, source))
    if not documents:
        raise ValueError(f"No MITRE JSON or Markdown knowledge sources found in {root}")
    return documents


def chunk_document(
    document: KnowledgeDocument,
    tokenizer: Any,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    overlap: int = DEFAULT_OVERLAP,
) -> list[KnowledgeChunk]:
    if not 500 <= max_tokens <= 800:
        raise ValueError("max_tokens must be between 500 and 800")
    if overlap < 0 or overlap >= max_tokens:
        raise ValueError("overlap must be >= 0 and less than max_tokens")

    token_ids = tokenizer.encode(document.text, add_special_tokens=False)
    if not token_ids:
        return []
    if len(token_ids) <= max_tokens:
        spans = [(0, len(token_ids))]
    else:
        chunk_count = max(
            2,
            math.ceil((len(token_ids) - overlap) / (max_tokens - overlap)),
        )
        chunk_size = math.ceil(
            (len(token_ids) + (chunk_count - 1) * overlap) / chunk_count
        )
        chunk_size = max(500, chunk_size)
        if chunk_size > max_tokens:
            raise ValueError("Unable to split document within the configured chunk bounds")
        starts = [
            round(index * (len(token_ids) - chunk_size) / (chunk_count - 1))
            for index in range(chunk_count)
        ]
        spans = [(start, min(start + chunk_size, len(token_ids))) for start in starts]

    chunks = []
    for index, (start, end) in enumerate(spans):
        content = tokenizer.decode(token_ids[start:end], skip_special_tokens=True).strip()
        if not content:
            continue
        chunks.append(KnowledgeChunk(
            text=content,
            source=document.source,
            technique_id=document.technique_id,
            tactic=document.tactic,
            title=document.title,
            chunk_index=index,
            token_count=end - start,
            tenant_id=document.tenant_id,
            extra_metadata=document.extra_metadata,
        ))
    return chunks


def _load_encoder(model_name: str) -> Any:
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError as ex:
        raise RuntimeError(
            "Install ai-service requirements to use RAG ingestion "
            "(sentence-transformers is required)"
        ) from ex
    return SentenceTransformer(model_name)


def _load_qdrant_client(url: str, api_key: str | None) -> Any:
    try:
        from qdrant_client import QdrantClient
    except ImportError as ex:
        raise RuntimeError(
            "Install ai-service requirements to use RAG ingestion (qdrant-client is required)"
        ) from ex
    return QdrantClient(url=url, api_key=api_key)


def _existing_point_ids(client: Any, collection: str) -> set[str]:
    ids: set[str] = set()
    offset = None
    while True:
        points, offset = client.scroll(
            collection_name=collection,
            scroll_filter=None,
            limit=256,
            offset=offset,
            with_payload=["source"],
            with_vectors=False,
        )
        ids.update(str(point.id) for point in points)
        if offset is None:
            return ids


def _ensure_collection(client: Any, collection: str, vector_size: int) -> None:
    from qdrant_client.models import Distance, VectorParams

    if not client.collection_exists(collection):
        client.create_collection(
            collection_name=collection,
            vectors_config=VectorParams(size=vector_size, distance=Distance.COSINE),
        )
        return

    current = client.get_collection(collection).config.params.vectors
    if isinstance(current, dict):
        if len(current) != 1:
            raise ValueError(f"Collection {collection} must have one unnamed vector")
        current = next(iter(current.values()))
    if current.size != vector_size or current.distance != Distance.COSINE:
        raise ValueError(
            f"Collection {collection} must use {vector_size}-dimensional cosine vectors"
        )


def ingest_knowledge(
    knowledge_dir: Path | str | None = None,
    *,
    qdrant_url: str | None = None,
    collection: str | None = None,
    model_name: str | None = None,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    overlap: int = DEFAULT_OVERLAP,
    client: Any | None = None,
    model: Any | None = None,
) -> dict[str, Any]:
    documents = load_knowledge_sources(knowledge_dir)
    model_name = model_name or os.getenv("RAG_EMBEDDING_MODEL", DEFAULT_MODEL)
    qdrant_url = qdrant_url or os.getenv("RAG_QDRANT_URL", "http://localhost:6333")
    collection = collection or os.getenv("RAG_QDRANT_COLLECTION", DEFAULT_COLLECTION)
    api_key = os.getenv("RAG_QDRANT_API_KEY")
    model = model or _load_encoder(model_name)
    client = client or _load_qdrant_client(qdrant_url, api_key)
    tokenizer = model.tokenizer
    model_limit = getattr(model, "max_seq_length", None)
    if model_limit is not None:
        reserved_tokens = len(tokenizer.encode(
            embedding_prefix(model_name, "document"),
            add_special_tokens=False,
        )) + 3
        max_content_tokens = int(model_limit) - reserved_tokens
        if max_tokens > max_content_tokens:
            raise ValueError(
                f"max_tokens={max_tokens} exceeds the embedding model's safe "
                f"content limit of {max_content_tokens}"
            )

    chunks = [
        chunk
        for document in documents
        for chunk in chunk_document(document, tokenizer, max_tokens, overlap)
    ]
    dimension = model.get_sentence_embedding_dimension()
    if not isinstance(dimension, int) or dimension <= 0:
        raise ValueError("Embedding model must report a positive vector dimension")
    _ensure_collection(client, collection, dimension)

    grouped: dict[str, list[KnowledgeChunk]] = defaultdict(list)
    for chunk in chunks:
        grouped[chunk.source].append(chunk)

    desired_ids: set[str] = set()
    total_upserted = 0
    from qdrant_client.models import PointStruct

    for source, source_chunks in grouped.items():
        vectors = model.encode(
            [
                f"{embedding_prefix(model_name, 'document')}{chunk.text}"
                for chunk in source_chunks
            ],
            batch_size=32,
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=False,
        )
        points = []
        for chunk, vector in zip(source_chunks, vectors, strict=True):
            stable_key = (
                f"{source}:{chunk.technique_id or chunk.title or source}:"
                f"{chunk.chunk_index}"
            )
            point_id = str(uuid.uuid5(uuid.NAMESPACE_URL, stable_key))
            desired_ids.add(point_id)
            payload = {
                "text": chunk.text,
                "source": chunk.source,
                "technique_id": chunk.technique_id,
                "tactic": chunk.tactic,
                "title": chunk.title,
                "chunk_index": chunk.chunk_index,
                "token_count": chunk.token_count,
                "tenant_id": chunk.tenant_id,
                **chunk.extra_metadata,
            }
            points.append(PointStruct(
                id=point_id,
                vector=vector.tolist(),
                payload=payload,
            ))
        client.upsert(collection_name=collection, points=points, wait=True)
        total_upserted += len(points)

    existing_ids = _existing_point_ids(client, collection)
    stale_ids = existing_ids - desired_ids
    if stale_ids:
        from qdrant_client.models import PointIdsList

        client.delete(
            collection_name=collection,
            points_selector=PointIdsList(points=sorted(stale_ids)),
            wait=True,
        )
    return {
        "collection": collection,
        "sources": len({document.source for document in documents}),
        "documents": len(documents),
        "chunks": total_upserted,
        "removed_stale_points": len(stale_ids),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Index local security knowledge in Qdrant")
    parser.add_argument("--knowledge-dir", type=Path, default=default_knowledge_dir())
    parser.add_argument("--qdrant-url", default=os.getenv("RAG_QDRANT_URL"))
    parser.add_argument(
        "--collection",
        default=os.getenv("RAG_QDRANT_COLLECTION", DEFAULT_COLLECTION),
    )
    parser.add_argument("--model", default=os.getenv("RAG_EMBEDDING_MODEL", DEFAULT_MODEL))
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    parser.add_argument("--overlap", type=int, default=DEFAULT_OVERLAP)
    args = parser.parse_args(argv)
    result = ingest_knowledge(
        args.knowledge_dir,
        qdrant_url=args.qdrant_url,
        collection=args.collection,
        model_name=args.model,
        max_tokens=args.max_tokens,
        overlap=args.overlap,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
