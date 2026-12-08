# Architecture Decisions — Investigation Graph Agent Boundaries (Phase 2 input)

Source: `ai-service/agents/investigation_graph.py` (11 nodes, single LangGraph).
Rule applied: a stage becomes a separate agent only if it has its own tools,
its own decision-making, or independent failure handling.

## Current nodes → proposed Phase 2 mapping

| Current node | LLM? | Own tools? | Own decision? | Independent failure? | Phase 2 destination |
|---|---|---|---|---|---|
| `fetch_context` | no | yes (incident/alerts/logs/ip-history via BackendClient) | no — pure gather | partial (backend calls) | **Stays a tool/context source**, invoked by the Investigation Agent. Not an agent: no decisions, no LLM. |
| `analyze` | yes (AnalysisOutput) | no (consumes fetched context) | yes — produces explanation/evidence/confidence | yes | **Investigation Agent** core. Keeps tools = incident/alert/log fetch, IP history, related-incident search (per Phase 2 spec). |
| `map_mitre` | yes (MitreSelection, constrained to retrieved candidates) | yes (Qdrant `search_knowledge`) | yes — candidate filtering + selection | yes — **currently the biggest failure point** (B2: hard-fails whole graph when Qdrant down) | Split: retrieval+candidate-build → **Threat Intelligence Agent** tool (`mitre_search`); the constrained LLM pick can stay inside Investigation Agent or move to TI agent — recommend TI agent owns it because it owns knowledge/RAG access and can degrade independently ("no candidates" is already a handled path). |
| `score_severity` | yes (SeverityAssessment) | no | yes — severity + justification, combined with `_rule_severity` floor | yes | **Risk Assessment Agent** (Phase 2 spec): adds per-tenant asset criticality (`assets` table) + business-impact score. Must preserve "stronger severity wins" floor — the floor logic moves with it. |
| `persist_analysis` | no | yes (backend PUT) | no | yes | Infrastructure node — stays shared, not an agent. |
| `propose_response` | yes (ResponseProposal) | no (validates against whitelist/protected targets in code) | yes — but heavily guard-railed | yes — safety refusals are ValueErrors that currently DLQ the whole investigation (B1 showed this) | **Response Agent**: own decision (which whitelisted action, if any), own guardrails. Phase 2 should convert hard `ValueError`s into "no proposal / data-gap" outcomes where appropriate. |
| `publish_proposal` | no | yes (Kafka `actions.proposed` + status PATCH) | no | yes | Response Agent's publish step or shared infra. |
| `await_approval` | no | interrupt() | human decision | n/a | Human-in-the-loop gate — stays exactly as is; it is the approval boundary for Response Agent output. |
| `execute_action` / `close_rejected` | no | yes (backend simulated block / status) | no | yes | Response Agent execution path (simulated only). |
| `generate_report` | no (deterministic `build_incident_report`) | yes (state → report → backend save) | no — deterministic, state-grounded | yes | **Reporting Agent**: keep deterministic core; Phase 2 adds threat-intel + risk sections. Its input contract = finalized InvestigationState; it must tolerate missing sections as data gaps. |

## New agent justified by Phase 2 spec (not currently a node)

- **Threat Intelligence Agent** — genuinely new capability: IOC/reputation
  feed (local file/DB, CSV import), optional external lookup behind a flag.
  Justification: own tools (feed query, optional lookup), own offline-first
  failure domain, own data (tenancy-scoped in Phase 1). It absorbs `map_mitre`'s
  retrieval half and gives `score_severity`/report new inputs.
- **Detection (streaming service)** — explicitly NOT an LLM agent; exposed to
  Investigation Agent as a context/tool source only.

## Stages that must NOT become agents

- `fetch_context`, `persist_analysis`, `publish_proposal`, `generate_report`
  (mechanics), `await_approval`/`execute_action`/`close_rejected` (protocol +
  human gate + simulated executor). Splitting these adds orchestration
  complexity with no independent decision-making — violates rule 3.

## Failure-handling requirement carried into Phase 2

Today ANY node exception fails the whole graph → consumer retries 4× → DLQ
(observed for Qdrant-down and protected-target refusals). Phase 2 requires
per-agent degradation: agent failure → section marked as data gap, graph
continues; only infra-level failures (backend unreachable, checkpoint corrupt)
should keep the OPEN + analysisPending + retry behavior.

## Conditional routing hooks already implicit

- `map_mitre` already no-ops gracefully on zero candidates → natural skip point
  for Threat Intel Agent on low-severity incidents.
- `propose_response` whitelist/protected checks → natural skip for RESPONSE
  agent when severity/confidence below threshold (to be defined in Phase 2).
