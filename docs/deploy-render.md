# Deploying AegisMesh on Render

`render.yaml` at the repo root is a Render Blueprint that provisions the full
stack. This guide covers the external services you must create first and the
values to paste into the blueprint.

## Architecture on Render

| Render resource | Type | Notes |
|---|---|---|
| `aegismesh-frontend` | Web service (Docker, nginx) | Static SPA + reverse proxy to backend |
| `aegismesh-backend` | Web service (Docker, Spring Boot) | REST API, WebSocket, Kafka consumer |
| `aegismesh-ai-service` | Web service (Docker, FastAPI) | LLM agents + **embedded detector** |
| `aegismesh-qdrant` | Web service (Qdrant image) | RAG vector store, API-key protected |
| `aegismesh-redis` | Key Value (free) | Sessions/rate-limit state, in-memory only |

Kafka and MySQL are **not** available on Render, so they are external managed
services (see below). The free tier has no workers or private services, so the
`network.events → alerts.detected` detector runs as a second process inside
the `aegismesh-ai-service` container (`RUN_EMBEDDED_DETECTOR=true`).

## 1. Create a managed Kafka cluster

Any SASL_SSL/PLAIN Kafka works. Easiest free option: **Confluent Cloud**
(free Basic cluster) or **Redpanda Cloud** (free tier).

You need:

- **Bootstrap servers** — e.g. `pkc-abc123.us-east-1.aws.confluent.cloud:9092`
- **API key + secret** — used for SASL/PLAIN auth

Topics are auto-created on first produce/consume (`auto.create` is enabled on
Confluent Cloud by default; the backend also provisions its `.dlq` topics via
an admin client).

## 2. Create a managed MySQL database

Render has no MySQL. Options: **Aiven** (free MySQL plan), or any MySQL 8.x
host you already have.

You need a JDBC URL, user, and password. For Aiven the URL looks like:

```
jdbc:mysql://mysql-xxxx.aivencloud.com:12345/defaultdb?sslMode=REQUIRED&allowPublicKeyRetrieval=true&serverTimezone=UTC
```

Flyway migrations run automatically on backend startup and create the schema.

## 3. Deploy the blueprint

1. Push this repo to GitHub (the working tree must be committed — Render builds
   from GitHub, not your local disk).
2. Render Dashboard → **New → Blueprint** → connect the repository.
3. Render reads `render.yaml` and shows the services. For every field marked
   **"Set manually"** (`sync: false`), paste the value:

   | Variable | Service | Value |
   |---|---|---|
   | `MYSQL_URL` | backend | JDBC URL from step 2 |
   | `MYSQL_USER` / `MYSQL_PASSWORD` | backend | DB credentials |
   | `KAFKA_BOOTSTRAP_SERVERS` | backend | bootstrap servers |
   | `KAFKA_SASL_JAAS_CONFIG` | backend | `org.apache.kafka.common.security.plain.PlainLoginModule required username="<API key>" password="<API secret>";` |
   | `ADMIN_PASSWORD` / `ANALYST_PASSWORD` | backend | login passwords you choose |
   | `KAFKA_BOOTSTRAP` / `KAFKA_BOOTSTRAP_SERVERS` | ai-service | same bootstrap servers |
   | `KAFKA_SASL_USERNAME` / `KAFKA_SASL_PASSWORD` | ai-service | same Kafka API key/secret |
   | `OPENROUTER_API_KEY` | ai-service | your OpenRouter key (or set `LLM_PROVIDER=mock`) |

   `JWT_SECRET` and `INVESTIGATION_SERVICE_TOKEN` are auto-generated
   (`generateValue`) — no input needed.

4. Apply. First builds take a while (Maven deps, ~2 GB Python image with CPU
   torch, `npm ci`).

## 4. Verify

- Frontend: `https://aegismesh-frontend.onrender.com`
- Backend health: `https://aegismesh-backend.onrender.com/actuator/health`
- AI service health: `https://aegismesh-ai-service.onrender.com/health`
- Log in with `admin` / the `ADMIN_PASSWORD` you set.

## 5. Send traffic

Nothing produces `network.events` by default. From your local machine (with the
repo checked out and `.env` pointing at the **cloud** Kafka):

```powershell
$env:KAFKA_BOOTSTRAP="pkc-xxx...:9092"
$env:KAFKA_SECURITY_PROTOCOL="SASL_SSL"
$env:KAFKA_SASL_USERNAME="<API key>"
$env:KAFKA_SASL_PASSWORD="<API secret>"
python -m streaming.producer --events-jsonl path\to\events.jsonl
```

(Requires `PYTHONPATH=ai-service` and `ai-service` deps installed locally, or
run inside the local Docker Compose stack with `KAFKA_BOOTSTRAP` overridden.)

## 6. RAG knowledge base (optional)

The Qdrant collection starts empty. Ingest from your local machine against the
public Qdrant URL (it is API-key protected; the key is the
`QDRANT__SERVICE__API_KEY` env var on the `aegismesh-qdrant` service):

```powershell
$env:RAG_QDRANT_URL="https://aegismesh-qdrant.onrender.com"
$env:RAG_QDRANT_API_KEY="<value from qdrant service env>"
cd ai-service
python -m rag.ingest
```

## Known limitations (free tier)

- **Spin-down**: free web services sleep after ~15 min idle. First request
  takes 30–60 s (the ai-service image is large). Kafka consumers pause while
  asleep; events queued in Kafka are processed on wake-up.
- **Ephemeral storage**: Qdrant data, Redis data, and the LangGraph checkpoint
  SQLite DB are lost on redeploy/restart. Re-ingest the knowledge base and
  expect investigation checkpoints to reset.
- **Memory**: 512 MB per service. If the ai-service OOMs (torch + models),
  upgrade it to the `starter` plan (~$7/mo) in the Render dashboard.
- **No Prometheus/Grafana**: the `full` Compose profile's monitoring stack is
  not included; the backend still exposes `/actuator/prometheus` if you point
  an external scraper at it.
