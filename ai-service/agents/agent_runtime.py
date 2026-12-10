"""Shared runtime for Phase 2 specialist agents.

Every specialist node in the investigation graph runs through
:func:`run_agent`, which provides the per-agent contract required by the
phase spec:

- a bounded wall-clock timeout (``AGENT_TIMEOUT_SECONDS``, default 120s),
- a bounded retry for transient failures (``retries`` on the spec, default 1
  extra attempt for non-LLM agents; LLM schema errors already retry inside
  ``generate_json``),
- a structured trace entry (agent name, duration, token usage when the
  provider reports it, success/failure) appended to ``state["agent_trace"]``,
- graceful degradation: an agent failure marks the section as a data gap and
  lets the graph continue instead of dead-lettering the investigation.

Infrastructure failures (LLM provider unavailable / invalid responses,
backend connectivity) still propagate so the runner can keep the existing
OPEN + analysisPending + retry behavior.
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from typing import Any

from agents.llm import LLMProviderUnavailable, LLMResponseInvalid
from agents.investigation_models import InvestigationState

# Exceptions that must keep the whole-investigation retry semantics rather
# than degrading to a data gap.
INFRA_EXCEPTIONS = (LLMProviderUnavailable, LLMResponseInvalid)


@dataclass(frozen=True)
class AgentSpec:
    """Static description of a specialist agent's runtime budget."""

    name: str
    timeout_seconds: float = float(os.getenv("AGENT_TIMEOUT_SECONDS", "120"))
    retries: int = 1
    # Optional allowlist documentation — enforced by construction since each
    # agent only receives the callables it was built with.
    tools: tuple[str, ...] = field(default_factory=tuple)


def _trace_entry(
    spec: AgentSpec,
    status: str,
    started: float,
    attempts: int,
    error: str | None = None,
    tokens: int | None = None,
) -> dict[str, Any]:
    return {
        "agent": spec.name,
        "status": status,
        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        "attempts": attempts,
        "tokens": tokens,
        "error": error,
    }


def _append_trace(state: InvestigationState, entry: dict[str, Any]) -> dict[str, Any]:
    trace = list(state.get("agent_trace") or [])
    trace.append(entry)
    return {"agent_trace": trace}


def _append_gap(state: InvestigationState, gap: str) -> dict[str, Any]:
    gaps = list(state.get("data_gaps") or [])
    gaps.append(gap)
    return {"data_gaps": gaps}


def run_agent(
    spec: AgentSpec,
    state: InvestigationState,
    fn: Callable[[InvestigationState], dict[str, Any]],
) -> dict[str, Any]:
    """Execute one specialist agent and merge its state update + trace.

    Returns the node's state delta (including ``agent_trace`` and possibly
    ``data_gaps``). Infra exceptions propagate unchanged.
    """
    started = time.perf_counter()
    last_error: Exception | None = None
    attempts = 0
    max_attempts = spec.retries + 1

    executor = ThreadPoolExecutor(max_workers=1)
    try:
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            future = executor.submit(fn, state)
            try:
                result = future.result(timeout=spec.timeout_seconds)
            except FutureTimeout:
                future.cancel()
                # Do not wait for the straggler; the provider has its own
                # request timeout, so the thread drains on its own.
                executor.shutdown(wait=False, cancel_futures=True)
                executor = ThreadPoolExecutor(max_workers=1)
                last_error = TimeoutError(
                    f"Agent {spec.name} exceeded {spec.timeout_seconds}s"
                )
                if attempt < max_attempts:
                    time.sleep(0.2 * attempt)
                continue
            except INFRA_EXCEPTIONS as ex:
                failure_trace = _trace_entry(
                    spec,
                    "failed",
                    started,
                    attempts,
                    error=f"{type(ex).__name__}: {ex}",
                )
                setattr(
                    ex,
                    "agent_trace",
                    [*(state.get("agent_trace") or []), failure_trace],
                )
                raise
            except Exception as ex:  # noqa: BLE001 - agent failures degrade to gaps
                last_error = ex
                if attempt < max_attempts:
                    time.sleep(0.2 * attempt)
                continue
            if not isinstance(result, dict):
                raise TypeError(f"Agent {spec.name} must return a state mapping")
            entry = _trace_entry(spec, "success", started, attempts)
            merged = dict(result)
            merged.update(_append_trace(state, entry))
            return merged
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    assert last_error is not None
    entry = _trace_entry(
        spec, "failed", started, attempts, error=f"{type(last_error).__name__}: {last_error}"
    )
    gap_update = _append_gap(
        state, f"{spec.name} agent failed: {type(last_error).__name__}: {last_error}"
    )
    merged = dict(gap_update)
    merged.update(_append_trace(state, entry))
    return merged
