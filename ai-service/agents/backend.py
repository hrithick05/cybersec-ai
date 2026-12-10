from __future__ import annotations

import os
import json
from typing import Any
from urllib.parse import quote

import httpx


class BackendClient:
    def __init__(
        self,
        base_url: str | None = None,
        service_token: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self.base_url = (
            base_url or os.getenv("BACKEND_API_URL", "http://localhost:8080")
        ).rstrip("/")
        self.service_token = (
            service_token
            if service_token is not None
            else os.getenv("INVESTIGATION_SERVICE_TOKEN", "")
        )
        self.timeout = (
            timeout
            if timeout is not None
            else float(os.getenv("BACKEND_TIMEOUT_SECONDS", "10"))
        )
        if (
            len(self.service_token) < 32
            or not self.service_token.strip()
            or self.service_token != self.service_token.strip()
        ):
            raise RuntimeError(
                "INVESTIGATION_SERVICE_TOKEN must contain at least 32 characters"
            )
        if self.timeout <= 0:
            raise ValueError("Backend timeout must be positive")
        self.client = httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout,
            headers={"X-Service-Token": self.service_token},
        )
        self._incident_id: int | None = None
        self._tenant_id: str | None = None

    def set_incident_context(self, incident_id: int) -> None:
        self._incident_id = incident_id

    def set_tenant_context(self, tenant_id: str | None) -> None:
        self._tenant_id = tenant_id

    @property
    def tenant_id(self) -> str | None:
        return self._tenant_id

    def _request_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._incident_id is not None:
            value = str(self._incident_id)
            headers["X-Incident-ID"] = value
            headers["X-Correlation-ID"] = value
        if self._tenant_id:
            headers["X-Tenant-Id"] = self._tenant_id
        return headers

    def get_incident(self, incident_id: int) -> dict[str, Any]:
        return self._get(f"/api/incidents/{incident_id}", incident_id)

    def get_incident_alerts(self, incident_id: int) -> list[dict[str, Any]]:
        result = self._get(f"/api/incidents/{incident_id}/alerts", incident_id)
        if not isinstance(result, list):
            raise TypeError("Backend incident alerts response must be a list")
        return result

    def get_logs_by_ip(self, src_ip: str) -> list[dict[str, Any]]:
        response = self.client.get(
            "/api/alerts",
            params={"srcIp": src_ip, "page": 0, "size": 100, "sort": "createdAt,desc"},
            headers=self._request_headers(),
        )
        response.raise_for_status()
        result = response.json()
        content = result.get("content") if isinstance(result, dict) else None
        if not isinstance(content, list):
            raise TypeError("Backend alerts response must contain a content list")
        return content

    def check_ip_history(self, src_ip: str) -> dict[str, Any]:
        return self._get(f"/api/ip-history/{quote(src_ip, safe='')}")

    def update_status(self, incident_id: int, status: str) -> dict[str, Any]:
        response = self.client.patch(
            f"/api/incidents/{incident_id}/status",
            json={"status": status},
            headers=self._request_headers(),
        )
        response.raise_for_status()
        return response.json()

    def save_analysis(
        self, incident_id: int, result: dict[str, Any]
    ) -> dict[str, Any]:
        response = self.client.put(
            f"/api/incidents/{incident_id}/analysis",
            json=result,
            headers=self._request_headers(),
        )
        response.raise_for_status()
        return response.json()

    def set_analysis_pending(
        self,
        incident_id: int,
        analysis_pending: bool,
        analysis_error: str | None = None,
    ) -> dict[str, Any]:
        response = self.client.patch(
            f"/api/incidents/{incident_id}/analysis-pending",
            json={
                "analysisPending": analysis_pending,
                "analysisError": analysis_error,
            },
            headers=self._request_headers(),
        )
        response.raise_for_status()
        return response.json()

    def get_assets(self) -> list[dict[str, Any]]:
        result = self._get("/api/assets")
        if not isinstance(result, list):
            raise TypeError("Backend assets response must be a list")
        return result

    def save_agent_trace(
        self, incident_id: int, agent_trace: list[dict[str, Any]]
    ) -> dict[str, Any]:
        response = self.client.patch(
            f"/api/incidents/{incident_id}/agent-trace",
            json={"agentTrace": agent_trace},
            headers=self._request_headers(),
        )
        response.raise_for_status()
        result = response.json()
        return result if isinstance(result, dict) else {}

    def execute_simulated_block(self, action_id: int) -> dict[str, Any]:
        response = self.client.post(
            "/api/blocked-ips/simulated",
            json={"actionId": action_id},
            headers=self._request_headers(),
        )
        response.raise_for_status()
        return response.json()

    def execute_dry_run(self, action_id: int, execution: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "actionId": action_id,
            "beforeState": json.dumps(execution.get("before", {}), sort_keys=True),
            "afterState": json.dumps(execution.get("after", {}), sort_keys=True),
            "rollbackPayload": json.dumps(execution.get("rollback", {}), sort_keys=True),
            "rollbackPath": str(execution.get("rollback_path")
                                  or execution.get("rollback", {}).get("iptables")
                                  or "DRY_RUN_NO_SIDE_EFFECT"),
        }
        response = self.client.post(
            "/api/blocked-ips/dry-run",
            json=payload,
            headers=self._request_headers(),
        )
        response.raise_for_status()
        return response.json()

    def save_report(
        self, incident_id: int, report: dict[str, Any]
    ) -> dict[str, Any]:
        response = self.client.post(
            "/api/reports",
            json={"incidentId": incident_id, "report": report},
            headers=self._request_headers(),
        )
        response.raise_for_status()
        result = response.json()
        if not isinstance(result, dict) or not isinstance(result.get("id"), int):
            raise TypeError("Backend report response must contain a numeric id")
        return result

    def _get(self, path: str, incident_id: int | None = None) -> Any:
        headers = self._request_headers()
        if incident_id is not None:
            value = str(incident_id)
            headers.update({"X-Incident-ID": value, "X-Correlation-ID": value})
        response = self.client.get(path, headers=headers)
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        self.client.close()
