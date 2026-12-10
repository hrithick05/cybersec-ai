from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import pandas as pd
from kafka import KafkaConsumer, KafkaProducer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from streaming.producer import row_to_event

from phase6_measurement_utils import (
    load_dotenv,
    machine_metadata,
    summarize,
)


def request_json(url: str, *, data: dict | None = None, token: str | None = None) -> Any:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload = json.dumps(data).encode("utf-8") if data is not None else None
    last_error: Exception | None = None
    for _attempt in range(3):
        request = urllib.request.Request(url, data=payload, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"HTTP {exc.code} from {url}") from exc
        except (TimeoutError, urllib.error.URLError, ConnectionError) as exc:
            last_error = exc
            time.sleep(0.5)
    raise last_error if last_error is not None else RuntimeError(f"Failed to reach {url}")


def attack_events(path: Path, count: int, seed: int) -> list[Any]:
    events = []
    row_offset = 0
    for chunk in pd.read_csv(
        path,
        chunksize=4096,
        encoding="cp1252",
        low_memory=False,
        on_bad_lines="skip",
    ):
        chunk.columns = [str(column).strip() for column in chunk.columns]
        label_column = next(
            (column for column in chunk.columns if column.lower() == "label"),
            None,
        )
        if label_column is None:
            raise ValueError(f"No Label column in {path.name}")
        labels = chunk[label_column].fillna("BENIGN").astype(str).str.strip().str.upper()
        for local_index in range(len(chunk)):
            if labels.iloc[local_index] == "BENIGN":
                continue
            row = chunk.iloc[local_index].to_dict()
            event = row_to_event(
                row,
                capture_file=path.name,
                row_index=row_offset + local_index,
            )
            if event is None:
                continue
            event.event_id = str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"phase6-latency:{seed}:{path.name}:{row_offset + local_index}",
            ))
            events.append(event)
            if len(events) == count:
                return events
        row_offset += len(chunk)
    return events


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Measure flow publication, alert publication, and API incident visibility."
    )
    parser.add_argument("--bootstrap", default="127.0.0.1:9092")
    parser.add_argument("--backend-url", default="http://127.0.0.1:8080")
    parser.add_argument("--data-file", type=Path,
                        default=ROOT / "data" / "TrafficLabelling"
                        / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv")
    parser.add_argument("--events", type=int, default=20)
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--dotenv")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "results" / "phase6_pipeline_latency.json")
    args = parser.parse_args()
    if args.events < 1:
        parser.error("--events must be positive")
    load_dotenv(args.dotenv)

    backend_url = args.backend_url.rstrip("/")
    health = request_json(backend_url + "/actuator/health")
    if health.get("status") != "UP":
        raise RuntimeError("Backend health is not UP; refusing to publish benchmark flows")
    username = os.getenv("AEGISMESH_BENCH_USER", os.getenv("ADMIN_USERNAME", "admin"))
    password = os.getenv("AEGISMESH_BENCH_PASSWORD", os.getenv("ADMIN_PASSWORD"))
    if not password:
        raise RuntimeError(
            "Set AEGISMESH_BENCH_PASSWORD (and optionally AEGISMESH_BENCH_USER) "
            "for the local API login"
        )
    login = request_json(
        backend_url + "/api/auth/login",
        data={"username": username, "password": password},
    )
    token = login.get("token")
    if not token:
        raise RuntimeError("Local API login did not return a JWT")

    events = attack_events(args.data_file, args.events, args.seed)
    if not events:
        raise RuntimeError(f"No attack-labeled flows found in {args.data_file.name}")
    baseline = request_json(backend_url + "/api/incidents?page=0&size=200", token=token)
    if not isinstance(baseline, dict) or "content" not in baseline:
        raise RuntimeError("Incident list response did not contain a paged content field")

    group_id = f"phase6-latency-{uuid.uuid4().hex[:12]}"
    alert_consumer = KafkaConsumer(
        "alerts.detected",
        bootstrap_servers=args.bootstrap,
        group_id=group_id,
        enable_auto_commit=False,
        auto_offset_reset="latest",
        key_deserializer=lambda raw: raw,
        value_deserializer=lambda raw: raw,
    )
    producer = KafkaProducer(
        bootstrap_servers=args.bootstrap,
        acks="all",
        key_serializer=None,
        value_serializer=None,
    )
    flow_times: dict[str, int] = {}
    alert_times: dict[str, int] = {}
    incident_seen: dict[str, int] = {}
    source_ips = {event.src_ip for event in events}
    last_detail_poll: dict[int, float] = {}
    try:
        assignment_deadline = time.monotonic() + 15
        while not alert_consumer.assignment() and time.monotonic() < assignment_deadline:
            alert_consumer.poll(timeout_ms=100)
        if not alert_consumer.assignment():
            raise TimeoutError("Alert observer did not get a Kafka partition assignment")

        for event in events:
            metadata = producer.send(
                "network.events",
                key=event.src_ip.encode("utf-8"),
                value=event.model_dump_json().encode("utf-8"),
            ).get(timeout=15)
            flow_times[event.event_id] = (
                int(metadata.timestamp) if metadata.timestamp is not None
                else int(time.time() * 1000)
            )
        producer.flush(timeout=15)

        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline and len(incident_seen) < len(events):
            records = alert_consumer.poll(timeout_ms=100)
            for batch in records.values():
                for record in batch:
                    try:
                        alert = json.loads(record.value)
                    except (json.JSONDecodeError, TypeError):
                        continue
                    event_id = alert.get("event_id")
                    if event_id in flow_times and record.timestamp is not None:
                        alert_times[event_id] = int(record.timestamp)

            page = request_json(
                backend_url + "/api/incidents?page=0&size=200",
                token=token,
            )
            for item in page.get("content", []):
                if item.get("srcIp") not in source_ips:
                    continue
                incident_id = item.get("id")
                if not isinstance(incident_id, int):
                    continue
                now = time.monotonic()
                if now - last_detail_poll.get(incident_id, 0) < 0.25:
                    continue
                last_detail_poll[incident_id] = now
                detail = request_json(
                    f"{backend_url}/api/incidents/{incident_id}",
                    token=token,
                )
                for alert in detail.get("alerts", []):
                    event_id = alert.get("eventId")
                    if event_id in flow_times and event_id not in incident_seen:
                        incident_seen[event_id] = int(time.time() * 1000)

        rows = []
        for event in events:
            event_id = event.event_id
            visible_at = incident_seen.get(event_id)
            alert_at = alert_times.get(event_id)
            rows.append({
                "flow_published": event_id in flow_times,
                "alert_observed": alert_at is not None,
                "incident_visible": visible_at is not None,
                "flow_to_incident_ms": (
                    visible_at - flow_times[event_id] if visible_at is not None else None
                ),
                "alert_to_incident_ms": (
                    visible_at - alert_at
                    if visible_at is not None and alert_at is not None else None
                ),
            })
    finally:
        alert_consumer.close()
        producer.close()

    flow_latencies = [
        row["flow_to_incident_ms"] for row in rows
        if row["flow_to_incident_ms"] is not None
    ]
    alert_latencies = [
        row["alert_to_incident_ms"] for row in rows
        if row["alert_to_incident_ms"] is not None
    ]
    result = {
        "schema_version": 1,
        "machine": machine_metadata(),
        "dataset": args.data_file.name,
        "dataset_selection": (
            f"first {len(events)} valid attack-labeled flows in CSV order; labels are not published"
        ),
        "seed": args.seed,
        "sample_size_requested": args.events,
        "sample_size_published": len(flow_times),
        "alerts_observed": len(alert_times),
        "incidents_visible": len(incident_seen),
        "flow_to_incident_latency_ms": summarize(flow_latencies),
        "alert_to_incident_latency_ms": summarize(alert_latencies),
        "measurement": (
            "Flow time is Kafka record timestamp on network.events; alert time is the "
            "Kafka record timestamp on alerts.detected; incident time is the first successful "
            "authenticated GET /api/incidents/{id} whose embedded alerts contain the event ID. "
            "API polling interval is 100 ms; missing alerts/incidents remain missing."
        ),
        "events": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if len(incident_seen) == len(events) else 2


if __name__ == "__main__":
    raise SystemExit(main())
