from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import threading
import time
from collections import defaultdict
from functools import partial
from pathlib import Path
from typing import Any

import tiktoken

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from agents.investigation import InvestigationRunner
from agents.investigation_graph import create_investigation_graph
from agents.llm import MockProvider, generate_json, get_provider
from langgraph.checkpoint.sqlite import SqliteSaver

from phase6_measurement_utils import load_dotenv, machine_metadata, summarize


TOKENIZER_NAME = "cl100k_base"
STAGE_BY_SCHEMA = {
    "AnalysisOutput": "investigation",
    "SeverityAssessment": "risk",
    "MitreSelection": "threat_intel",
    "ResponseProposal": "response",
}


class CountingProvider:
    def __init__(self, provider: Any) -> None:
        self.provider = provider
        self.encoder = tiktoken.get_encoding(TOKENIZER_NAME)
        self.lock = threading.Lock()
        self.usage: dict[str, dict[str, int]] = defaultdict(
            lambda: {"prompt_tokens": 0, "completion_tokens": 0, "calls": 0}
        )

    def generate(
        self,
        prompt: str,
        schema: type,
        *,
        system_prompt: str,
        timeout: float,
    ) -> str:
        response = self.provider.generate(
            prompt,
            schema,
            system_prompt=system_prompt,
            timeout=timeout,
        )
        stage = STAGE_BY_SCHEMA.get(schema.__name__, "other")
        prompt_tokens = len(
            self.encoder.encode(system_prompt + "\n" + prompt, disallowed_special=())
        )
        completion_tokens = len(
            self.encoder.encode(response, disallowed_special=())
        )
        with self.lock:
            entry = self.usage[stage]
            entry["prompt_tokens"] += prompt_tokens
            entry["completion_tokens"] += completion_tokens
            entry["calls"] += 1
        return response


class BenchmarkBackend:
    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.status: dict[int, str] = {}
        self.analyses: dict[int, dict[str, Any]] = {}
        self.traces: dict[int, list[dict[str, Any]]] = {}
        self.proposals: list[dict[str, Any]] = []

    def get_incident(self, incident_id: int) -> dict[str, Any]:
        return {
            "id": incident_id,
            "incidentId": f"PH6-{self.seed}-{incident_id:04}",
            "title": "Synthetic repeated authentication failures",
            "summary": "Deterministic mock benchmark incident.",
            "srcIp": "8.8.8.8",
            "severity": "HIGH",
            "status": self.status.get(incident_id, "OPEN"),
            "createdAt": "2026-12-09T00:00:00Z",
            "firstSeen": "2026-12-09T00:00:00Z",
            "lastSeen": "2026-12-09T00:01:00Z",
        }

    def get_incident_alerts(self, incident_id: int) -> list[dict[str, Any]]:
        return [{
            "alertId": f"PH6-ALERT-{self.seed}-{incident_id}",
            "srcIp": self.get_incident(incident_id)["srcIp"],
            "attackType": "Brute Force",
            "severity": "HIGH",
            "confidence": 0.9,
            "dstIp": "10.0.0.10",
            "timestamp": "2026-12-09T00:00:30Z",
        }]

    def get_logs_by_ip(self, src_ip: str) -> list[dict[str, Any]]:
        return [{
            "timestamp": "2026-12-09T00:00:30Z",
            "srcIp": src_ip,
            "message": "Synthetic failed authentication event",
        }]

    def check_ip_history(self, src_ip: str) -> dict[str, Any]:
        return {"srcIp": src_ip, "rollingCount": 17, "lastSeen": "2026-12-09T00:00:30Z"}

    def get_assets(self) -> list[dict[str, Any]]:
        return []

    def set_incident_context(self, incident_id: int) -> None:
        del incident_id

    def set_tenant_context(self, tenant_id: str | None) -> None:
        del tenant_id

    def update_status(self, incident_id: int, status: str) -> dict[str, Any]:
        self.status[incident_id] = status
        return self.get_incident(incident_id)

    def save_analysis(self, incident_id: int, result: dict[str, Any]) -> dict[str, Any]:
        self.analyses[incident_id] = result
        self.status[incident_id] = "OPEN"
        return {**self.get_incident(incident_id), **result}

    def save_agent_trace(
        self, incident_id: int, trace: list[dict[str, Any]]
    ) -> None:
        self.traces[incident_id] = trace

    def save_report(
        self, incident_id: int, report: dict[str, Any]
    ) -> dict[str, Any]:
        return {"id": incident_id, "incidentId": incident_id, "report": report}

    def close(self) -> None:
        pass


def knowledge_search(_query: str, top_k: int = 4) -> list[dict[str, Any]]:
    if top_k != 5:
        raise ValueError(f"Unexpected knowledge-search top_k: {top_k}")
    return [{
        "text": "Repeated authentication failures are consistent with brute force.",
        "score": 0.93,
        "metadata": {
            "technique_id": "T1110",
            "title": "Brute Force",
            "tactic": "Credential Access",
        },
    }]


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure Phase 6 investigation latency.")
    parser.add_argument("--provider", choices=("mock", "openai", "openrouter"), default="mock")
    parser.add_argument("--incidents", type=int, default=50)
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--dotenv")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.incidents < 1:
        parser.error("--incidents must be at least one")
    load_dotenv(args.dotenv)

    base_provider = MockProvider() if args.provider == "mock" else get_provider(args.provider)
    provider = CountingProvider(base_provider)
    backend = BenchmarkBackend(args.seed)
    connection = sqlite3.connect(":memory:", check_same_thread=False)
    checkpointer = SqliteSaver(connection)
    checkpointer.setup()
    graph = create_investigation_graph(
        backend,
        generate=partial(generate_json, provider=provider),
        knowledge_search=knowledge_search,
        proposal_publisher=backend.proposals.append,
        checkpointer=checkpointer,
    )
    runner = InvestigationRunner(backend, graph=graph)

    durations_ms: list[float] = []
    agent_durations: dict[str, list[float]] = defaultdict(list)
    failures: list[dict[str, Any]] = []
    for incident_id in range(1, args.incidents + 1):
        started = time.perf_counter()
        try:
            state = runner.run(incident_id)
        except Exception as exc:
            failures.append({
                "incident_id": incident_id,
                "error_type": type(exc).__name__,
            })
            continue
        duration_ms = (time.perf_counter() - started) * 1000
        durations_ms.append(duration_ms)
        if state.get("analysis_pending"):
            failures.append({
                "incident_id": incident_id,
                "error_type": "analysis_pending",
            })
        for entry in state.get("agent_trace", []):
            agent_durations[entry["agent"]].append(float(entry["duration_ms"]))

    result = {
        "schema_version": 1,
        "machine": machine_metadata(),
        "dataset": "deterministic synthetic incident and single synthetic alert; no external dataset",
        "seed": args.seed,
        "sample_size_requested": args.incidents,
        "sample_size_completed": len(durations_ms),
        "provider": args.provider,
        "configured_model": (
            os.getenv("OPENROUTER_MODEL")
            if args.provider == "openrouter"
            else os.getenv("OPENAI_MODEL") if args.provider == "openai" else "MockProvider"
        ),
        "measurement": (
            "Wall-clock time for InvestigationRunner.run through analysis persistence "
            "and the approval interrupt; each incident has one synthetic alert."
        ),
        "investigation_latency_ms": summarize(durations_ms),
        "per_agent_latency_ms": {
            name: summarize(values) for name, values in sorted(agent_durations.items())
        },
        "per_agent_tokens": {
            name: {
                **counts,
                "total_tokens": counts["prompt_tokens"] + counts["completion_tokens"],
            }
            for name, counts in sorted(provider.usage.items())
        },
        "token_count_method": (
            f"Local {TOKENIZER_NAME} encoding of full system+user prompt and JSON response; "
            "estimates, not provider-reported/billed usage."
        ),
        "failures": failures,
    }
    output = args.output or ROOT / "results" / f"phase6_agents_{args.provider}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    runner.close()
    connection.close()
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
