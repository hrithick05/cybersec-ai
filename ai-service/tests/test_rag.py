import json
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest
from agents.safety import valid_action
from rag import evaluate, search
from rag.ingest import (
    KnowledgeDocument,
    chunk_document,
    default_knowledge_dir,
    ingest_knowledge,
    load_knowledge_sources,
)


class WordTokenizer:
    def encode(self, text, add_special_tokens=False):
        return text.split()

    def decode(self, tokens, skip_special_tokens=True):
        return " ".join(tokens)


class FakeEncoder:
    tokenizer = WordTokenizer()
    max_seq_length = 512

    def get_sentence_embedding_dimension(self):
        return 3

    def encode(self, texts, **kwargs):
        if isinstance(texts, str):
            return np.array([1.0, 0.0, 0.0])
        return np.tile(np.array([[1.0, 0.0, 0.0]]), (len(texts), 1))


def test_default_knowledge_has_attack_techniques_and_six_safe_playbooks():
    documents = load_knowledge_sources(default_knowledge_dir())
    technique_ids = {doc.technique_id for doc in documents if doc.technique_id}
    playbooks = [
        doc for doc in documents
        if "recommended_whitelisted_actions" in doc.extra_metadata
    ]

    assert "T1110" in technique_ids
    assert len(playbooks) == 6
    assert all(
        valid_action(action)
        for doc in playbooks
        for action in doc.extra_metadata["recommended_whitelisted_actions"]
    )


def test_knowledge_directory_can_be_configured(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("RAG_KNOWLEDGE_DIR", str(tmp_path))

    assert default_knowledge_dir() == tmp_path


def test_chunking_overlaps_and_preserves_required_metadata():
    document = KnowledgeDocument(
        text=" ".join(f"token{i}" for i in range(1_200)),
        source="mitre/enterprise-attack.json",
        technique_id="T1110",
        tactic="Credential Access",
        title="Brute Force",
    )

    chunks = chunk_document(document, WordTokenizer(), max_tokens=700, overlap=100)

    assert len(chunks) == 2
    assert all(500 <= chunk.token_count <= 700 for chunk in chunks)
    first_tokens = chunks[0].text.split()
    second_tokens = chunks[1].text.split()
    assert first_tokens[-100:] == second_tokens[:100]
    assert all(chunk.technique_id == "T1110" for chunk in chunks)
    assert all(chunk.tactic == "Credential Access" for chunk in chunks)
    assert all(chunk.title == "Brute Force" for chunk in chunks)


def test_short_document_is_kept_as_one_complete_chunk():
    document = KnowledgeDocument(
        text="short security note",
        source="notes.md",
        title="Short note",
    )

    chunks = chunk_document(document, WordTokenizer())

    assert len(chunks) == 1
    assert chunks[0].text == document.text
    assert chunks[0].token_count == 3


def test_official_stix_bundle_extracts_tactic_and_mitigation():
    from rag.ingest import _normalized_techniques

    techniques = _normalized_techniques({
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "Brute Force",
                "description": "Repeated authentication attempts.",
                "x_mitre_detection": "Correlate login failures.",
                "external_references": [{
                    "source_name": "mitre-attack",
                    "external_id": "T1110",
                }],
                "kill_chain_phases": [{
                    "kill_chain_name": "mitre-attack",
                    "phase_name": "credential-access",
                }],
            },
            {
                "type": "course-of-action",
                "id": "course-of-action--1",
                "name": "Multi-factor authentication",
                "description": "Require MFA for remote logins.",
            },
            {
                "type": "relationship",
                "relationship_type": "mitigates",
                "source_ref": "course-of-action--1",
                "target_ref": "attack-pattern--1",
            },
        ]
    })

    assert techniques[0]["id"] == "T1110"
    assert techniques[0]["tactic"] == "Credential Access"
    assert techniques[0]["detection"] == "Correlate login failures."
    assert "Multi-factor authentication" in techniques[0]["mitigations"][0]


def test_ingestion_is_idempotent_with_qdrant(tmp_path: Path):
    qdrant = pytest.importorskip("qdrant_client")
    (tmp_path / "mitre.json").write_text(json.dumps({
        "techniques": [{
            "id": "T1110",
            "name": "Brute Force",
            "tactic": "Credential Access",
            "description": "Failed SSH login attempts.",
            "detection": "Correlate authentication failures.",
            "mitigations": ["Require multi-factor authentication."],
        }]
    }), encoding="utf-8")
    (tmp_path / "note.md").write_text(
        "# SSH Login Monitoring\n\nReview authentication logs.",
        encoding="utf-8",
    )
    client = qdrant.QdrantClient(":memory:")
    encoder = FakeEncoder()

    first = ingest_knowledge(tmp_path, client=client, model=encoder)
    second = ingest_knowledge(tmp_path, client=client, model=encoder)

    assert first["chunks"] == second["chunks"] == 2
    assert second["removed_stale_points"] == 0
    assert client.count(collection_name="security_kb").count == 2


def test_search_returns_text_score_metadata_and_applies_filter(monkeypatch):
    class FakeClient:
        def search(self, **kwargs):
            self.kwargs = kwargs
            return [SimpleNamespace(
                payload={"text": "Failed SSH logins.", "technique_id": "T1110"},
                score=0.91,
            )]

    client = FakeClient()
    monkeypatch.setattr(search, "_load_model", lambda _: FakeEncoder())
    monkeypatch.setattr(search, "_load_client", lambda *_: client)

    results = search.search_knowledge(
        "many failed SSH logins from one IP",
        top_k=3,
        filter={"technique_id": "T1110"},
    )

    assert results == [{
        "text": "Failed SSH logins.",
        "score": 0.91,
        "metadata": {"technique_id": "T1110"},
    }]
    assert client.kwargs["limit"] == 3
    assert client.kwargs["query_filter"].must[0].key == "technique_id"


def test_evaluator_reports_top_three_hit_rate(monkeypatch, capsys):
    expected_by_query = {
        query: technique_id for query, technique_id in evaluate.EVAL_QUERIES
    }
    monkeypatch.setattr(
        evaluate,
        "search_knowledge",
        lambda query, top_k: [{
            "metadata": {"technique_id": expected_by_query[query]}
        }],
    )

    hits, total = evaluate.evaluate()

    assert (hits, total) == (15, 15)
    assert "Top-3 hit rate: 15/15 = 100.0%" in capsys.readouterr().out

