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

## Phase 2 implementation notes (as built)

- Supervisor graph: `fetch_context → investigation → risk → (reinvestigate? |
  threat_intel | persist_analysis) → response → publish_proposal →
  await_approval → execute/close → generate_report`.
- Agents wrapped by `agents/agent_runtime.run_agent`: per-agent timeout
  (`AGENT_TIMEOUT_SECONDS`, default 120s), one bounded retry, structured trace
  entry (`agent_trace` state field, persisted via
  `PATCH /api/incidents/{id}/agent-trace` and embedded in the analysis
  payload), data-gap degradation for non-infra failures. `LLMProviderUnavailable`
  / `LLMResponseInvalid` still propagate → OPEN + analysisPending + retry.
- **Deviation**: MITRE candidate retrieval + constrained selection moved inside
  the Threat Intel Agent, so `ti_warranted=false` (rule floor < MEDIUM and
  confidence < `TI_MIN_CONFIDENCE`=0.6) skips MITRE mapping too. The report
  records this as a data gap. If MITRE mapping is wanted even for low-signal
  incidents, split retrieval from selection in Phase 3+.
- **Deviation**: response-agent guardrail refusals (whitelist, target match,
  protected asset) now produce `proposal=None` + `proposal_refusal` → report
  generated with a data gap, instead of raising → DLQ. Only true infra
  failures still dead-letter.
- Reporting: only the deterministic `build_incident_report` step is
  agent-wrapped (trace/timeout); `backend.save_report` stays infrastructure so
  persistence failures keep retry semantics. Report gains `threatIntelligence`
  and `riskAssessment` sections (schema-compatible additions).
- Risk Agent: `final = max(rule_floor, llm_severity)` preserved; adds
  `business_impact` (0-100, documented formula in `risk_agent.py`),
  per-tenant `assets` criticality matching (new `/api/assets` CRUD,
  `V3__assets_and_agent_trace.sql`), and `evidence_sufficient` → bounded
  re-investigation (`RISK_MAX_REINVESTIGATIONS`, default 1 extra pass).
- Threat Intel Agent: offline-first IOC CSV feeds (`TI_IOC_FEED_DIR`,
  `global.csv` + `{tenant}.csv`), optional external lookup behind
  `TI_EXTERNAL_LOOKUP=1` with timeout + cache, MITRE via tenant-scoped RAG.
- Response Agent: same guardrails as before; proposal schema gains optional
  `parameters` dict so future action types need no envelope change. Only
  `BLOCK_IP` remains enabled.

## Phase 6 hardening decisions

- Structured log correlation uses existing HTTP `X-Correlation-ID`,
  `X-Incident-ID`, and tenant context fields in both backend and AI JSON logs.
- Backend and AI metrics remain Prometheus-native; Grafana provisioning and
  Prometheus scrape configuration are declarative in `monitoring/`.
- Startup secret validation is enabled explicitly for the default/non-local
  mode and disabled for `local` and test configuration.
- Phase 6 benchmark evidence is generated by scripts and stored in
  `results/phase6_benchmark.json`; `docs/RESULTS.md` is updated only from
  observed command output.
