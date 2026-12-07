# Security knowledge RAG

The AI service indexes local ATT&CK and Markdown security references into the
Qdrant collection `security_kb` using cosine distance and
`intfloat/e5-base-v2` by default. The local ATT&CK JSON is a
curated starter subset in the requested normalized schema; ingestion also
accepts a full MITRE Enterprise ATT&CK STIX bundle. Markdown playbook action
names are checked against `agents.safety.WHITELIST` before indexing.

## Run

Start Qdrant and install the AI service requirements:

```powershell
docker compose --profile core up -d qdrant
python -m pip install -r ai-service/requirements.txt
```

Ingest and query from `ai-service`:

```powershell
Set-Location ai-service
python -m rag.ingest
python -m rag.cli "many failed SSH logins from one IP" --top-k 4
python -m rag.evaluate
```

Ingestion uses stable point IDs, upserts changed chunks, and removes stale
points. Re-running it against unchanged sources does not duplicate records.
Technique metadata (`source`, `technique_id`, `tactic`, and `title`) is retained
in every point payload. Documents longer than a chunk are split into 500–800
token chunks with overlap; shorter atomic technique and playbook notes remain
whole rather than being padded with unrelated content.

## Configuration

| Environment variable | Default | Purpose |
|---|---|---|
| `RAG_QDRANT_URL` | `http://localhost:6333` | Qdrant endpoint |
| `RAG_QDRANT_API_KEY` | *(unset)* | Optional Qdrant API key |
| `RAG_QDRANT_COLLECTION` | `security_kb` | Collection searched by the API |
| `RAG_KNOWLEDGE_DIR` | repository `data/knowledge/` | Local source directory; mounted read-only in Compose |
| `RAG_EMBEDDING_MODEL` | `intfloat/e5-base-v2` | Sentence-transformers model |

`rag.evaluate` contains 15 natural-language queries paired with expected
ATT&CK technique IDs and prints the top-3 hit rate. The default 507-token
chunk limit leaves room for the E5 prompt prefix and special tokens within its
512-token input limit. Other models must support the configured chunk length;
ingestion rejects lengths that would be silently truncated.
