import hmac
import json
import logging
import os
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agents.backend import BackendClient
from agents.consumer import IncidentInvestigationConsumer
from agents.investigation import InvestigationRunner
from agents.llm import fallback_provider_statuses, openrouter_runtime_status
from agents.logging_config import (
    configure_json_logging,
    incident_log_context,
    tenant_log_context,
)
from detector.drift import DriftMonitor, load_reference
from detector_service import MODEL_PATH, DetectorService
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    generate_latest,
)
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    model_validator,
)

logger = logging.getLogger(__name__)
_runner: InvestigationRunner | None = None
_runner_lock = threading.Lock()
_investigation_thread: threading.Thread | None = None
_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
_MODEL_DIR = _REPOSITORY_ROOT / "models"
_RULES_DIR = _REPOSITORY_ROOT / "config" / "rules"
_KNOWLEDGE_DIR = Path(os.getenv(
    "RAG_KNOWLEDGE_DIR", str(_REPOSITORY_ROOT / "data" / "knowledge")
))
_MITRE_PATH = _KNOWLEDGE_DIR / "mitre" / "enterprise-attack.json"


def get_investigation_runner() -> InvestigationRunner:
    global _runner
    with _runner_lock:
        if _runner is None:
            _runner = InvestigationRunner(BackendClient())
        return _runner


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _investigation_thread
    configure_json_logging()
    connector_thread = _start_connector_consumer()
    if os.getenv("INVESTIGATION_KAFKA_ENABLED", "false").lower() != "true":
        try:
            yield
        finally:
            _investigation_thread = None
            _stop_connector_consumer(connector_thread)
            if _runner is not None:
                _runner.close()
        return

    bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", os.getenv("KAFKA_BOOTSTRAP", "localhost:9092"))
    consumer = IncidentInvestigationConsumer(
        get_investigation_runner(),
        bootstrap=bootstrap,
        topic=os.getenv("KAFKA_INCIDENT_TOPIC", "incidents.created"),
        group_id=os.getenv("KAFKA_INVESTIGATION_GROUP", "aegismesh-investigator"),
    )
    stop_event = threading.Event()
    thread = threading.Thread(
        target=consumer.run,
        args=(stop_event,),
        name="incident-investigation-consumer",
        daemon=True,
    )
    _investigation_thread = thread
    thread.start()
    try:
        yield
    finally:
        stop_event.set()
        thread.join(timeout=10)
        _investigation_thread = None
        _stop_connector_consumer(connector_thread)
        if _runner is not None:
            if thread.is_alive():
                logger.warning(
                    "Investigation consumer did not stop in time; leaving shared "
                    "backend/checkpoint connections open until process exit"
                )
            else:
                _runner.close()


_connector_thread: threading.Thread | None = None
_connector_stop: threading.Event | None = None
_connector_consumer: Any | None = None


def _start_connector_consumer() -> threading.Thread | None:
    """Start the Phase 3 connector consumer when enabled; else no-op."""
    global _connector_thread, _connector_stop, _connector_consumer
    if os.getenv("CONNECTOR_KAFKA_ENABLED", "false").lower() != "true":
        return None
    from connectors.service import ConnectorConsumer

    topics = tuple(
        t.strip() for t in os.getenv(
            "CONNECTOR_TOPICS",
            "events.network_flow,events.auth_log,events.firewall_alert,"
            "events.endpoint_event,events.server_log",
        ).split(",") if t.strip()
    )
    stop_event = threading.Event()
    consumer = ConnectorConsumer(
        flow_detector=service,
        topics=topics,
        alert_topic=os.getenv("KAFKA_ALERT_TOPIC", "alerts.detected"),
        bootstrap=os.getenv(
            "KAFKA_BOOTSTRAP_SERVERS", os.getenv("KAFKA_BOOTSTRAP", "localhost:9092")),
        group_id=os.getenv("KAFKA_CONNECTOR_GROUP", "aegismesh-connectors"),
        dlq_path=(Path(os.environ["CONNECTOR_DLQ_PATH"])
                  if os.environ.get("CONNECTOR_DLQ_PATH") else None),
        stop_event=stop_event,
    )
    _connector_stop = stop_event
    _connector_consumer = consumer
    thread = threading.Thread(
        target=consumer.run, name="security-connector-consumer", daemon=True)
    thread.start()
    _connector_thread = thread
    logger.info("Connector consumer started topics=%s", topics)
    return thread


def _stop_connector_consumer(thread: threading.Thread | None) -> None:
    global _connector_thread, _connector_stop, _connector_consumer
    if thread is None:
        return
    if _connector_stop is not None:
        _connector_stop.set()
    thread.join(timeout=10)
    if thread.is_alive():
        logger.warning("Connector consumer did not stop in time")
    _connector_thread = None
    _connector_stop = None
    _connector_consumer = None


class InvestigationRequest(BaseModel):
    incident_id: int = Field(gt=0)


class ResumeRequest(BaseModel):
    incident_id: int = Field(gt=0)
    proposal_id: str = Field(min_length=1, max_length=64)
    action_id: int = Field(gt=0)
    decision: str = Field(pattern=r"^(APPROVED|REJECTED)$")
    comment: str = Field(min_length=1, max_length=2000)
    decided_at: datetime | None = None


class PredictionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    features: dict[str, StrictFloat | StrictInt] | None = Field(
        default=None, min_length=1, max_length=1000
    )

    @model_validator(mode="before")
    @classmethod
    def validate_event_shape(cls, value):
        if not isinstance(value, dict):
            return value
        if len(value) > 1000:
            raise ValueError("Prediction event contains too many fields")
        for key in value:
            if not isinstance(key, str) or not key or len(key) > 128:
                raise ValueError("Prediction field names must be 1-128 characters")
        raw_features = value.get("features")
        if raw_features is not None:
            if not isinstance(raw_features, dict) or not raw_features:
                raise ValueError("features must be a non-empty object")
            if len(raw_features) > 1000:
                raise ValueError("Prediction event contains too many features")
            if any(not isinstance(key, str) or not key or len(key) > 128
                   for key in raw_features):
                raise ValueError("Feature names must be 1-128 characters")
        return value


app = FastAPI(title="AegisMesh AI Service", version="2.0", lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def log_resume_validation_error(
    request: Request,
    exc: RequestValidationError,
):
    if request.url.path == "/resume":
        errors = [
            {
                "loc": error.get("loc"),
                "msg": error.get("msg"),
                "type": error.get("type"),
            }
            for error in exc.errors()
        ]
        body = exc.body
        body_length = (
            len(body) if isinstance(body, (str, bytes, bytearray)) else None
        )
        body_keys = list(body.keys()) if isinstance(body, dict) else None
        logger.warning(
            "Rejected invalid resume payload: errors=%s body_type=%s "
            "body_length=%s body_keys=%s",
            errors,
            type(body).__name__,
            body_length,
            body_keys,
        )
    return await request_validation_exception_handler(request, exc)


@app.middleware("http")
async def correlation_context(request, call_next):
    incident_id = request.headers.get("X-Incident-ID")
    if incident_id is not None and not (
        incident_id.isascii()
        and all(char.isalnum() or char in "._-" for char in incident_id)
        and len(incident_id) <= 64
    ):
        incident_id = None
    correlation_id = request.headers.get("X-Correlation-ID")
    if correlation_id is not None and not (
        correlation_id.isascii()
        and all(char.isalnum() or char in "._-" for char in correlation_id)
        and len(correlation_id) <= 64
    ):
        correlation_id = None
    tenant_id = request.headers.get("X-Tenant-Id")
    if request.url.path == "/resume":
        logger.info(
            "Received resume request headers: content_type=%s content_length=%s "
            "transfer_encoding=%s",
            request.headers.get("content-type"),
            request.headers.get("content-length"),
            request.headers.get("transfer-encoding"),
        )
    with tenant_log_context(tenant_id), incident_log_context(incident_id):
        response = await call_next(request)
    response.headers["X-Correlation-ID"] = correlation_id or incident_id or "unassigned"
    return response

_drift_reference_path = _MODEL_DIR / "drift_reference.json"
_drift_monitor = (
    DriftMonitor(load_reference(_drift_reference_path))
    if _drift_reference_path.is_file()
    else None
)

# The CICIDS detector service. SHADOW_MODE=true scores and logs alerts
# without raising incidents (Phase 4 shadow mode).
service = DetectorService(
    MODEL_PATH,
    shadow_mode=os.environ.get("SHADOW_MODE", "false").lower() == "true",
    dlq_path=Path(os.environ["DLQ_PATH"]) if os.environ.get("DLQ_PATH") else None,
    drift_monitor=_drift_monitor,
)

_events = Counter("aegismesh_events_total", "Flow events scored")
_alerts = Counter("aegismesh_alerts_total", "Alerts raised (not in shadow mode)")
_unknown = Counter("aegismesh_unknown_family_total", "UNKNOWN_ANOMALY alerts")
_skipped = Counter("aegismesh_events_skipped_total", "Malformed events skipped")
_dlq = Counter("aegismesh_dlq_total", "Events sent to dead-letter queue")
_latency = Gauge("aegismesh_inference_latency_seconds", "Inference latency")
_model_version = Gauge(
    "aegismesh_model_version_info", "Model version", ["version"]
)
_degraded = Gauge("aegismesh_degraded", "Detector degraded status (1=degraded)")
_metrics_lock = threading.Lock()
_last_metrics = {
    "events": 0,
    "alerts": 0,
    "unknown": 0,
    "skipped": 0,
    "dlq": 0,
}


@app.get("/health")
def health() -> dict:
    snapshot = service.health()
    _degraded.set(1 if snapshot["detector"].get("degraded") else 0)
    version = snapshot["detector"].get("model_version") or "none"
    _model_version.labels(version=version).set(1)
    return snapshot


@app.get("/agent/status")
def agent_status() -> dict[str, Any]:
    provider = os.getenv("LLM_PROVIDER", "mock").strip().lower() or "mock"
    fallback_providers = [] if provider == "mock" else [
        item for item in fallback_provider_statuses()
        if item["name"] != provider
    ]
    fallback_ready = any(item["configured"] for item in fallback_providers)
    if provider == "mock":
        primary_ready = True
        model = "MockProvider"
    elif provider == "openai":
        primary_ready = bool(os.getenv("OPENAI_API_KEY", "").strip())
        model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    elif provider == "openrouter":
        primary_ready = bool(os.getenv("OPENROUTER_API_KEY", "").strip())
        model = os.getenv(
            "OPENROUTER_MODEL",
            "nvidia/nemotron-3-ultra-550b-a55b:free",
        )
    else:
        primary_ready = False
        model = None

    provider_ready = primary_ready or fallback_ready
    provider_state = (
        "configured" if primary_ready
        else "fallback_configured" if fallback_ready
        else "misconfigured"
    )
    provider_retry_after_seconds = 0
    if provider == "openrouter" and primary_ready:
        runtime = openrouter_runtime_status()
        provider_state = runtime["state"]
        provider_retry_after_seconds = runtime["retry_after_seconds"]
        if provider_state == "rate_limited" and fallback_ready:
            provider_state = "fallback_configured"

    return {
        "provider": provider,
        "model": model,
        "provider_ready": provider_ready,
        "provider_state": provider_state,
        "provider_retry_after_seconds": provider_retry_after_seconds,
        "fallback_providers": fallback_providers,
        "investigation_consumer_enabled": (
            os.getenv("INVESTIGATION_KAFKA_ENABLED", "false").lower() == "true"
        ),
        "investigation_consumer_running": (
            _investigation_thread is not None and _investigation_thread.is_alive()
        ),
        "investigation_topic": os.getenv(
            "KAFKA_INCIDENT_TOPIC", "incidents.created"
        ),
        "checkpoint_configured": bool(
            os.getenv("LANGGRAPH_CHECKPOINT_DB", "data/state/investigations.sqlite3")
        ),
        "connector_consumer_enabled": (
            os.getenv("CONNECTOR_KAFKA_ENABLED", "false").lower() == "true"
        ),
        "connector_consumer_running": (
            _connector_thread is not None and _connector_thread.is_alive()
        ),
        "connector_consumer_state": (
            getattr(_connector_consumer, "state", None)
            if _connector_consumer is not None else None
        ),
        "detector_consumer": _detector_consumer_status(),
    }


def _detector_consumer_status() -> dict[str, Any]:
    """Read the DetectionConsumer heartbeat file (separate process)."""
    path = Path(os.environ.get(
        "DETECTOR_STATUS_PATH",
        str(_REPOSITORY_ROOT / "data" / "state" / "detection_consumer.json"),
    ))
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        updated = datetime.strptime(
            str(payload.get("updated_at") or ""),
            "%Y-%m-%dT%H:%M:%SZ",
        ).replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - updated).total_seconds()
    except Exception:
        return {"reported": False}
    state = payload.get("state")
    return {
        "reported": True,
        "state": state,
        "running": state in {"polling", "reconnecting"} and age < 60,
        "last_seen_seconds": round(max(age, 0.0), 1),
        "pid": payload.get("pid"),
        "stats": payload.get("stats"),
    }


@app.get("/models")
def models() -> dict[str, Any]:
    detector_health = service.health()["detector"]
    model_version = detector_health.get("model_version")
    manifest_path = _MODEL_DIR / "detector.manifest.json"
    metrics_path = _MODEL_DIR / "metrics.json"
    manifest = (
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_path.is_file()
        else {}
    )
    training_metrics = (
        json.loads(metrics_path.read_text(encoding="utf-8"))
        if metrics_path.is_file()
        else {}
    )

    deployment = training_metrics.get("deployment_model", {})
    metrics_match = (
        bool(model_version)
        and deployment.get("model_version") == model_version
        and training_metrics.get("evaluation_status") == "complete"
    )
    evaluation = (
        training_metrics.get("protocol_a", {}).get("mean_and_worst_day", {})
        if metrics_match
        else {}
    )

    return {
        "model_version": model_version,
        "status": detector_health.get("status", "unavailable"),
        "artifact_verified": detector_health.get("artifact_verified", False),
        "degraded": detector_health.get(
            "degraded", detector_health.get("status") == "degraded"
        ),
        "degraded_reason": detector_health.get("degraded_reason"),
        "trained_at": manifest.get("trained_at_utc"),
        "feature_count": len(manifest.get("feature_list", [])),
        "evaluation_status": (
            training_metrics.get("evaluation_status") if metrics_match else None
        ),
        "metrics_match_active_model": metrics_match,
        "precision": evaluation.get("precision"),
        "recall": evaluation.get("recall"),
        "false_positive_rate": evaluation.get("false_positive_rate"),
        "drift": (
            _drift_monitor.evaluate()
            if _drift_monitor is not None
            else {"status": "not_configured"}
        ),
    }


@app.get("/coverage")
def coverage(tenant: str | None = None) -> dict[str, Any]:
    from agents.tenancy import normalize_tenant

    tenant_slug = None
    if tenant:
        try:
            tenant_slug = normalize_tenant(tenant)
        except ValueError:
            tenant_slug = None
    technique_metadata: dict[str, dict[str, str]] = {}
    if _MITRE_PATH.is_file():
        mitre_data = json.loads(_MITRE_PATH.read_text(encoding="utf-8"))
        for technique in mitre_data.get("techniques", []):
            technique_id = technique.get("id")
            if isinstance(technique_id, str):
                technique_metadata[technique_id] = {
                    "name": str(technique.get("name", technique_id)),
                    "tactic": str(technique.get("tactic", "Unknown")),
                }

    rules = []
    for path in sorted(_RULES_DIR.glob("*.yaml")):
        import yaml

        payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        rule = payload.get("rule", {})
        if not isinstance(rule, dict):
            continue
        attack_ids = rule.get("attack_ids", [])
        if not isinstance(attack_ids, list):
            attack_ids = []
        enabled = bool(rule.get("enabled", False))
        overrides = rule.get("tenant_overrides")
        if tenant_slug and isinstance(overrides, dict):
            enabled = enabled and bool(overrides.get(tenant_slug, True))
        rules.append({
            "id": str(rule.get("id", path.stem)),
            "name": str(rule.get("name", path.stem)),
            "threat_class": str(rule.get("threat_class", "unknown")),
            "engine": str(rule.get("engine", "threshold")),
            "event_class": str(rule.get("event_class", "-")),
            "enabled": enabled,
            "attack_ids": [str(item) for item in attack_ids if isinstance(item, str)],
        })

    enabled_rules = [rule for rule in rules if rule["enabled"]]
    covered_ids = sorted({
        technique_id
        for rule in enabled_rules
        for technique_id in rule["attack_ids"]
    })
    techniques = [
        {
            "technique_id": technique_id,
            **technique_metadata.get(
                technique_id,
                {"name": technique_id, "tactic": "Unknown"},
            ),
        }
        for technique_id in covered_ids
    ]
    return {
        "rule_count": len(rules),
        "enabled_rule_count": len(enabled_rules),
        "technique_count": len(covered_ids),
        "techniques": techniques,
        "rules": rules,
        "tenant": tenant_slug,
    }


@app.get("/metrics")
def metrics():
    from fastapi.responses import Response

    snapshot = service.metrics_snapshot()
    current_metrics = {
        "events": int(snapshot["events_total"]),
        "alerts": int(snapshot["alerts_total"]),
        "unknown": int(snapshot["unknown_family_alerts_total"]),
        "skipped": int(snapshot["skipped_events_total"]),
        "dlq": int(snapshot["dlq_count"]),
    }
    counters = {
        "events": _events,
        "alerts": _alerts,
        "unknown": _unknown,
        "skipped": _skipped,
        "dlq": _dlq,
    }
    with _metrics_lock:
        for key, current in current_metrics.items():
            previous = _last_metrics[key]
            if current > previous:
                counters[key].inc(current - previous)
                _last_metrics[key] = current
    if snapshot["mean_latency_seconds"] is not None:
        _latency.set(snapshot["mean_latency_seconds"])
    version = snapshot.get("model_version") or "none"
    _model_version.labels(version=version).set(1)
    _degraded.set(1 if snapshot.get("degraded") else 0)
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def _request_tenant(x_tenant_id: str | None) -> str:
    from agents.tenancy import DEFAULT_TENANT, normalize_tenant

    if x_tenant_id is None:
        return DEFAULT_TENANT
    try:
        return normalize_tenant(x_tenant_id) or DEFAULT_TENANT
    except ValueError as ex:
        raise HTTPException(status_code=400, detail=str(ex)) from ex


@app.post("/investigate")
def investigate(
    request: InvestigationRequest,
    x_service_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict:
    expected_token = os.getenv("INVESTIGATION_SERVICE_TOKEN", "")
    if (
        len(expected_token) < 32
        or expected_token != expected_token.strip()
        or not x_service_token
        or not hmac.compare_digest(expected_token, x_service_token)
    ):
        raise HTTPException(status_code=401, detail="Invalid service token")
    return get_investigation_runner().run(
        request.incident_id, tenant_id=_request_tenant(x_tenant_id)
    )


@app.post("/resume")
def resume(
    request: ResumeRequest,
    x_service_token: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> dict:
    expected_token = os.getenv("INVESTIGATION_SERVICE_TOKEN", "")
    if (
        len(expected_token) < 32
        or expected_token != expected_token.strip()
        or not x_service_token
        or not hmac.compare_digest(expected_token, x_service_token)
    ):
        raise HTTPException(status_code=401, detail="Invalid service token")
    try:
        return get_investigation_runner().resume(
            request.incident_id,
            request.proposal_id,
            request.action_id,
            request.decision,
            request.comment,
            request.decided_at.isoformat() if request.decided_at else None,
            tenant_id=_request_tenant(x_tenant_id),
        )
    except ValueError as ex:
        raise HTTPException(status_code=409, detail=str(ex)) from ex


@app.post("/predict")
def predict(event: PredictionRequest) -> dict:
    return service.ingest(event.model_dump(exclude_none=True, exclude_unset=True))
