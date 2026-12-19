from __future__ import annotations

import logging
import os
import sqlite3
import threading
from typing import Any

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from agents.backend import BackendClient
from agents.investigation_graph import create_investigation_graph
from agents.llm import LLMProviderUnavailable, LLMResponseInvalid
from agents.logging_config import incident_log_context
from agents.tenancy import normalize_tenant, tenant_context

logger = logging.getLogger(__name__)


class InvestigationRunner:
    def __init__(
        self,
        backend: BackendClient,
        *,
        graph: Any | None = None,
        checkpoint_db: str | None = None,
    ) -> None:
        self.backend = backend
        self._checkpoint_connection: sqlite3.Connection | None = None
        if graph is None:
            checkpoint_path = checkpoint_db or os.getenv(
                "LANGGRAPH_CHECKPOINT_DB",
                "data/state/investigations.sqlite3",
            )
            if checkpoint_path != ":memory:":
                from pathlib import Path

                Path(checkpoint_path).parent.mkdir(parents=True, exist_ok=True)
            self._checkpoint_connection = sqlite3.connect(
                checkpoint_path,
                check_same_thread=False,
            )
            checkpointer = SqliteSaver(self._checkpoint_connection)
            checkpointer.setup()
            self.graph = create_investigation_graph(
                backend,
                checkpointer=checkpointer,
            )
        else:
            self.graph = graph
        self._lock_guard = threading.Lock()
        self._thread_locks: dict[str, threading.Lock] = {}
        self._graph_lock = threading.RLock()

    def _thread_lock(self, tenant_slug: str, incident_id: int) -> threading.Lock:
        thread_id = f"{tenant_slug}:{incident_id}"
        with self._lock_guard:
            if thread_id not in self._thread_locks:
                self._thread_locks[thread_id] = threading.Lock()
            return self._thread_locks[thread_id]

    def run(self, incident_id: int, tenant_id: str | None = None) -> dict[str, Any]:
        slug = normalize_tenant(tenant_id) or "default"
        with (
            tenant_context(slug),
            self._graph_lock,
            self._thread_lock(slug, incident_id),
            incident_log_context(incident_id),
        ):
            self.backend.set_incident_context(incident_id)
            self.backend.set_tenant_context(slug)
            config = self._config(slug, incident_id)
            if self._checkpoint_connection is not None:
                snapshot = self.graph.get_state(config)
                if snapshot.values and "await_approval" in snapshot.next:
                    return self._public_state(dict(snapshot.values), interrupted=True)
            existing = self.backend.get_incident(incident_id)
            previous_status = existing.get("status")
            if previous_status not in {"OPEN", "INVESTIGATING"}:
                raise ValueError(
                    f"Incident {incident_id} cannot be investigated from status "
                    f"{previous_status!r}"
                )
            self.backend.update_status(incident_id, "INVESTIGATING")
            try:
                result = self.graph.invoke(
                    {"incident": {"id": incident_id}, "tenant_id": slug},
                    config=config,
                )
                return self._public_state(result)
            except (LLMProviderUnavailable, LLMResponseInvalid) as ex:
                partial_trace = getattr(ex, "agent_trace", [])
                if isinstance(partial_trace, list) and partial_trace:
                    try:
                        self.backend.save_agent_trace(incident_id, partial_trace)
                    except Exception:
                        logger.exception(
                            "Could not save partial agent trace for incident %s",
                            incident_id,
                        )
                try:
                    self.backend.update_status(incident_id, "OPEN")
                    error_detail = f"{type(ex).__name__}: {ex}"[:512]
                    incident = self.backend.set_analysis_pending(
                        incident_id, True, error_detail
                    )
                except Exception:
                    logger.exception(
                        "Could not mark incident %s analysis as pending",
                        incident_id,
                    )
                    raise
                logger.warning(
                    "Incident analysis is pending after bounded LLM retries: %s",
                    error_detail,
                    extra={"incident_id": incident_id, "error_type": type(ex).__name__},
                )
                return self._public_state({
                    "incident": incident,
                    "status": "OPEN",
                    "analysis_pending": True,
                    "analysis_error": error_detail,
                    "agent_trace": partial_trace,
                    "retryable": True,
                })
            except Exception as ex:
                partial_trace = getattr(ex, "agent_trace", [])
                if isinstance(partial_trace, list) and partial_trace:
                    try:
                        self.backend.save_agent_trace(incident_id, partial_trace)
                    except Exception:
                        logger.exception(
                            "Could not save partial agent trace for incident %s",
                            incident_id,
                        )
                error_detail = f"{type(ex).__name__}: {ex}"[:512]
                try:
                    self.backend.update_status(incident_id, "OPEN")
                    self.backend.set_analysis_pending(
                        incident_id, True, error_detail
                    )
                except Exception:
                    logger.exception(
                        "Could not mark incident %s analysis as pending after failure",
                        incident_id,
                    )
                    raise
                logger.exception(
                    "Investigation failed; incident remains retryable",
                    extra={
                        "incident_id": incident_id,
                        "error_type": type(ex).__name__,
                    },
                )
                raise

    def resume(
        self,
        incident_id: int,
        proposal_id: str,
        action_id: int,
        decision: str,
        comment: str,
        decided_at: str | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if decision not in {"APPROVED", "REJECTED"}:
            raise ValueError("decision must be APPROVED or REJECTED")
        slug = normalize_tenant(tenant_id) or "default"
        with (
            tenant_context(slug),
            self._graph_lock,
            self._thread_lock(slug, incident_id),
            incident_log_context(incident_id),
        ):
            self.backend.set_incident_context(incident_id)
            self.backend.set_tenant_context(slug)
            config = self._config(slug, incident_id)
            snapshot = self.graph.get_state(config)
            values = snapshot.values
            if values.get("proposal_id") != proposal_id:
                raise ValueError("Approval refers to a stale or unknown proposal")
            if not snapshot.next:
                if (
                    values.get("decision") == decision
                    and values.get("action_id") == action_id
                    and values.get("execution") is not None
                ):
                    return self._public_state(dict(values), interrupted=False)
                raise ValueError("Investigation graph is no longer waiting for approval")
            if "await_approval" not in snapshot.next:
                if (
                    "generate_report" in snapshot.next
                    and values.get("proposal_id") == proposal_id
                    and values.get("decision") == decision
                    and values.get("action_id") == action_id
                    and values.get("execution") is not None
                ):
                    result = self.graph.invoke(None, config=config)
                    return self._public_state(result)
                raise ValueError("Investigation graph is not at its approval interrupt")
            result = self.graph.invoke(
                Command(resume={
                    "proposalId": proposal_id,
                    "actionId": action_id,
                    "decision": decision,
                    "comment": comment,
                    "decidedAt": decided_at,
                }),
                config=config,
            )
            return self._public_state(result)

    @staticmethod
    def _public_state(
        result: dict[str, Any],
        *,
        interrupted: bool | None = None,
    ) -> dict[str, Any]:
        state = dict(result)
        interrupts = state.pop("__interrupt__", ())
        if interrupted is None:
            interrupted = bool(interrupts)
        state["approval_required"] = interrupted
        if interrupted and "approval_request" not in state and state.get("proposal"):
            state["approval_request"] = {
                "proposal_id": state.get("proposal_id"),
                "action": state["proposal"],
            }
        if interrupts:
            request = getattr(interrupts[0], "value", None)
            if isinstance(request, dict):
                state["approval_request"] = request
        return state

    @staticmethod
    def _config(tenant_slug: str, incident_id: int) -> dict[str, Any]:
        return {"configurable": {"thread_id": f"{tenant_slug}:{incident_id}"}}

    def close(self) -> None:
        self.backend.close()
        if self._checkpoint_connection is not None:
            self._checkpoint_connection.close()
            self._checkpoint_connection = None
