# Incident investigation agent

The AI service runs a LangGraph workflow for incidents from Kafka
`incidents.created` and manual `POST /investigate` requests. The graph fetches
incident alerts, related alerts by source IP, and Redis-backed IP history from
the Spring backend; analyzes the evidence; maps ATT&CK using Qdrant; and scores
severity with a rule-based floor plus an LLM recommendation.

## Run and configure

The Compose `demo` profile starts the backend, AI service, Kafka, MySQL, Redis,
and Qdrant:

```powershell
docker compose --profile demo up --build -d
docker compose --profile demo exec ai-service python -m rag.ingest
```

Ingest the knowledge collection before processing incidents. To run the
backend or AI service outside Compose, set `BACKEND_API_URL`,
`INVESTIGATION_SERVICE_TOKEN`, `KAFKA_BOOTSTRAP_SERVERS`, and
`INVESTIGATION_KAFKA_ENABLED=true` for the AI service. Configure the same
service token on the backend. Compose's default token is for local development
only; replace it in `.env` before exposing services.

`LLM_PROVIDER` supports `mock` and `openai`. The mock provider is deterministic
and requires no network credentials. For OpenAI-compatible chat completions,
set `OPENAI_API_KEY`, `OPENAI_BASE_URL`, and `OPENAI_MODEL`. `LLM_TIMEOUT_SECONDS`
sets the request timeout (default 30 seconds), and `LLM_MAX_RETRIES` sets the
number of retries after invalid JSON or schema output (default 2). Choosing
`LLM_PROVIDER=openai` sends incident and log content to the configured endpoint;
use it only where that data transfer is approved. The default mock provider is
local.

Prompts are versioned in `ai-service/agents/prompts/`. The system prompt treats
all text inside `<untrusted_logs>` delimiters as evidence only. Log content is
escaped before interpolation, all model responses are Pydantic-validated, and
the selected ATT&CK technique must match a technique ID returned by Qdrant.
Investigation tools are read-only: `get_logs_by_ip`, `check_ip_history`, and
`search_knowledge`.

Manual runs require the service token:

```powershell
curl.exe -X POST http://localhost:8000/investigate `
  -H "Content-Type: application/json" `
  -H "X-Service-Token: development-only-change-this-token" `
  -d '{ "incident_id": 42 }'
```

The AI service marks the incident `INVESTIGATING` before analysis. The
backend's `PUT /api/incidents/{id}/analysis` stores the explanation, evidence,
ATT&CK technique, confidence, and severity, then returns an investigating
incident to `OPEN`. Service-token access is limited to the required incident,
alert, IP-history, status, and analysis routes.

## Example final state

```json
{
  "incident": {
    "id": 42,
    "incidentId": "INC-0042",
    "srcIp": "8.8.8.8",
    "status": "OPEN"
  },
  "alerts": [
    {
      "attackType": "Brute Force",
      "severity": "HIGH",
      "confidence": 0.9
    }
  ],
  "related_logs": [],
  "ip_history": {
    "rollingCount": 17,
    "lastSeen": "2026-12-06T12:00:00Z"
  },
  "analysis": {
    "explanation": "Repeated failed SSH logins indicate a password-guessing attempt.",
    "evidence": [
      "17 recent alerts from 8.8.8.8",
      "Repeated SSH authentication failures"
    ],
    "confidence": 0.91
  },
  "mitre_technique": "T1110",
  "tactic": "Credential Access",
  "severity": "HIGH",
  "rule_severity": "HIGH",
  "severity_justification": "High-confidence repeated login failures warrant prompt review.",
  "evidence": [
    "17 recent alerts from 8.8.8.8",
    "Repeated SSH authentication failures"
  ]
}
```
