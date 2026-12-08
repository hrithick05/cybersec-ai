"""Raw-record parsers for Phase 3 security data connectors.

Each parser accepts one ``raw`` payload from the ingest envelope (a string
line/block or a JSON object) and returns zero or more
:class:`~connectors.normalized.NormalizedEvent` objects. Input that cannot
be interpreted raises :class:`ParseError`; the consumer dead-letters it.

Supported formats:
- ``auth_log``: Linux ``auth.log``/``syslog`` sshd/sudo lines (and JSON
  records carrying equivalent fields).
- ``windows_security`` (``endpoint_event``): Windows Security event JSON —
  EventID 4624 (logon), 4625 (failed logon), 4688 (process creation) subset.
- ``firewall_alert``: generic firewall CSV or JSON rows.
- ``suricata`` (``firewall_alert``): Suricata EVE JSON alert records.
- ``zeek`` (``network_flow``): Zeek ``conn.log`` TSV including ``#fields``.
- ``server_log``: permissive JSON-lines/syslog application logs.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Any

from connectors.normalized import (
    Endpoint,
    NormalizedEvent,
    content_ref,
    event_id_for,
)


class ParseError(ValueError):
    """Raised when a raw record cannot be parsed into normalized events."""


def _iso(value: Any, fallback: str) -> str:
    """Best-effort ISO-8601 timestamp; falls back to the envelope time."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            pass
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            return datetime.fromisoformat(
                text.replace("Z", "+00:00")
            ).isoformat()
        except ValueError:
            pass
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
            try:
                return datetime.strptime(text[:19], fmt).replace(
                    tzinfo=UTC).isoformat()
            except ValueError:
                continue
    if fallback:
        return fallback
    return datetime.now(UTC).isoformat()


def _syslog_time(month: str, day: str, clock: str, fallback: str) -> str:
    """Parse ``Dec  6 11:01:02``; year comes from the envelope timestamp."""
    year = datetime.now(UTC).year
    if fallback:
        try:
            year = datetime.fromisoformat(
                fallback.replace("Z", "+00:00")).year
        except ValueError:
            pass
    months = {m: i + 1 for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
    mon = months.get(month[:3].title())
    if mon is None:
        return fallback or datetime.now(UTC).isoformat()
    try:
        dt = datetime(
            year, mon, int(day), *[int(p) for p in clock.split(":")[:3]],
            tzinfo=UTC)
    except (ValueError, TypeError):
        return fallback or datetime.now(UTC).isoformat()
    return dt.isoformat()


def _valid_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text in {"-", "::", "0.0.0.0"}:
        return None
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        return None


def _dig_eventdata(node: dict[str, Any]) -> dict[str, Any]:
    """Flatten Windows ``Event.EventData.Data`` into name→value pairs.

    Handles the common ``{"Name": ..., "Value": ...}`` (or ``#name`` /
    ``#text``) element lists, plain dicts, and bare value lists.
    """
    event = node.get("Event") if isinstance(node.get("Event"), dict) else node
    data = (event.get("EventData") or event.get("eventData")
            or node.get("EventData") or {})
    if not isinstance(data, dict):
        return {}
    inner = data.get("Data", data)
    if isinstance(inner, dict):
        return dict(inner)
    if isinstance(inner, list):
        flattened: dict[str, Any] = {}
        for index, item in enumerate(inner):
            if isinstance(item, dict):
                name = item.get("Name") or item.get("#name") or item.get("name")
                value = item.get("Value", item.get("#text", item.get("value")))
                if name is not None:
                    flattened[str(name)] = value
                else:
                    flattened[str(index)] = value
            else:
                flattened[str(index)] = item
        return flattened
    return {}


def _first(d: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in d and d[key] not in (None, ""):
            return d[key]
    return None


# -- Linux auth.log / syslog -----------------------------------------------

_SSHD_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd\[\d+\]:\s+(?P<msg>.*)$")
_SUDO_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sudo:\s+(?P<user>\S+).*?(?P<cmd>COMMAND=.*)$")
_FAILED_RE = re.compile(
    r"Failed\s+\w+\s+for\s+(?:(?:invalid\s+user|user)\s+)?(?P<user>\S+)"
    r"\s+from\s+(?P<ip>\S+)\s+port\s+\d+")
_ACCEPTED_RE = re.compile(
    r"Accepted\s+\w+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+")
_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")


def parse_auth_log(raw: Any, *, fallback_ts: str = "") -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    lines = raw.splitlines() if isinstance(raw, str) else [raw]
    for line in lines:
        line = line.strip() if isinstance(line, str) else line
        if not line:
            continue
        if isinstance(line, dict):
            event = _auth_json(line, fallback_ts)
            if event is not None:
                events.append(event)
            continue
        if not isinstance(line, str):
            raise ParseError("auth_log records must be strings or objects")
        match = _SSHD_RE.match(line) or _SUDO_RE.match(line)
        if not match:
            # Non-auth syslog noise is skipped, not fatal.
            continue
        ts = _syslog_time(
            match.group("ts").split()[0], match.group("ts").split()[1],
            match.group("ts").split()[2], fallback_ts)
        host = match.group("host")
        msg = match.groupdict().get("msg") or line
        outcome = "success" if "Accepted" in msg else (
            "failure" if ("Failed" in msg or "Invalid user" in msg) else "info")
        user = _first(
            {k: v for k, v in match.groupdict().items() if v}, "user")
        ip = _valid_ip(_first(
            {k: v for k, v in match.groupdict().items() if v}, "ip"))
        if user is None:
            failed = _FAILED_RE.search(msg) or _INVALID_RE.search(msg)
            accepted = _ACCEPTED_RE.search(msg)
            hit = failed or accepted
            if hit:
                user = hit.group("user")
                ip = ip or _valid_ip(hit.group("ip"))
        events.append(NormalizedEvent(
            event_id=event_id_for(line, ts, "linux-authlog"),
            timestamp=ts,
            source="linux-authlog",
            event_type="auth_log",
            src=Endpoint(ip=ip, user=user),
            dst=Endpoint(host=host),
            data={
                "service": "sshd" if "sshd" in line else "sudo",
                "outcome": outcome,
                "message": msg[:500],
                "raw_line": line[:1000],
            },
            raw_ref=content_ref(line),
        ))
    if not events and isinstance(raw, str) and raw.strip():
        raise ParseError("no parseable auth.log lines in record")
    return events


def _auth_json(node: dict[str, Any], fallback_ts: str) -> NormalizedEvent | None:
    service = str(_first(node, "service", "process", "source") or "auth")
    message = str(_first(node, "message", "msg", "raw_line", "line") or "")
    outcome = str(_first(node, "outcome", "result", "status") or "").lower()
    if outcome not in {"success", "failure", "failed", "info"}:
        outcome = ("success" if "accepted" in message.lower()
                   else "failure" if "failed" in message.lower()
                   or "invalid" in message.lower() else "info")
    user = _first(node, "user", "username", "target_user", "TargetUserName")
    ip = _valid_ip(_first(node, "ip", "src_ip", "source_ip", "IpAddress",
                          "ipAddress", "srcIp"))
    host = _first(node, "host", "hostname", "computer", "dest_host")
    ts = _iso(_first(node, "timestamp", "time", "ts", "datetime"), fallback_ts)
    failed = _FAILED_RE.search(message) or _INVALID_RE.search(message)
    accepted = _ACCEPTED_RE.search(message)
    hit = failed or accepted
    if user is None and hit is not None:
        user = hit.group("user")
    if ip is None and hit is not None:
        ip = _valid_ip(hit.group("ip"))
    if user is None and ip is None and outcome == "info":
        return None
    return NormalizedEvent(
        event_id=event_id_for(node, ts, "auth-json"),
        timestamp=ts,
        source="auth-json",
        event_type="auth_log",
        src=Endpoint(ip=ip, user=user),
        dst=Endpoint(host=str(host) if host else None),
        data={
            "service": service,
            "outcome": "failure" if outcome == "failed" else outcome,
            "message": message[:500],
        },
        raw_ref=content_ref(node),
    )


# -- Windows Security event JSON -------------------------------------------

_WINDOWS_OUTCOMES = {
    "4624": "success",   # logon
    "4625": "failure",   # failed logon
    "4634": "logout",
    "4648": "success",   # explicit credentials
    "4688": "process",
}


def parse_windows_security(raw: Any, *, fallback_ts: str = "") -> list[NormalizedEvent]:
    records = raw if isinstance(raw, list) else [raw]
    events: list[NormalizedEvent] = []
    for record in records:
        if isinstance(record, str):
            try:
                record = json.loads(record)
            except json.JSONDecodeError as exc:
                raise ParseError(f"windows event is not valid JSON: {exc}") from exc
        if not isinstance(record, dict):
            raise ParseError("windows event must be an object or JSON string")
        system = record.get("Event", {}).get("System", {}) if isinstance(
            record.get("Event"), dict) else record.get("System", record)
        if not isinstance(system, dict):
            raise ParseError("windows event missing System block")
        event_id = _first(system, "EventID", "event_id", "EventId", "id")
        try:
            event_id_int = int(str(event_id))
        except (TypeError, ValueError):
            raise ParseError(f"windows event missing numeric EventID: {event_id!r}")
        outcome = _WINDOWS_OUTCOMES.get(str(event_id_int))
        if outcome is None:
            # Other event IDs are valid records but produce no auth signal.
            continue
        data = _dig_eventdata(record)
        flat = {**system, **data}
        user = _first(flat, "TargetUserName", "target_user", "SubjectUserName",
                      "user", "User")
        ip = _valid_ip(_first(flat, "IpAddress", "ip", "SourceNetworkAddress",
                              "src_ip", "WorkstationName"))
        host = _first(flat, "Computer", "computer", "host", "WorkstationName")
        time_created = _first(system, "TimeCreated", "timestamp", "time",
                              "datetime", "EventTime")
        if isinstance(time_created, dict):
            time_created = time_created.get("SystemTime") or time_created.get(
                "#text")
        ts = _iso(time_created, fallback_ts)
        events.append(NormalizedEvent(
            event_id=event_id_for(record, ts, "windows-security"),
            timestamp=ts,
            source="windows-security",
            event_type="endpoint_event",
            src=Endpoint(ip=ip, user=user),
            dst=Endpoint(host=str(host) if host else None),
            data={
                "windows_event_id": event_id_int,
                "outcome": outcome,
                "logon_type": _first(flat, "LogonType", "logon_type"),
                "process_name": _first(flat, "NewProcessName", "process_name",
                                       "Image"),
                "command_line": _first(flat, "CommandLine", "command_line",
                                       "ParentCommandLine"),
                "message": str(record)[:500],
            },
            raw_ref=content_ref(record),
        ))
    if not events and records:
        raise ParseError("no supported Windows security events (4624/4625/4688) found")
    return events


# -- generic firewall (CSV / JSON) ------------------------------------------

_FIREWALL_OUTCOMES = {"allow", "deny", "drop", "reject", "blocked", "alert"}


def _firewall_event(node: dict[str, Any], fallback_ts: str) -> NormalizedEvent:
    action = str(_first(node, "action", "verdict", "decision", "result") or "").lower()
    src_ip = _valid_ip(_first(node, "src_ip", "source_ip", "srcip", "source",
                              "src", "origin"))
    dst_ip = _valid_ip(_first(node, "dst_ip", "dest_ip", "destination_ip",
                              "dest", "dst", "target"))
    src_host = _first(node, "src_host", "source_host", "srcname")
    dst_host = _first(node, "dst_host", "dest_host", "destination_host")
    ts = _iso(_first(node, "timestamp", "time", "datetime", "ts",
                     "date"), fallback_ts)
    return NormalizedEvent(
        event_id=event_id_for(node, ts, "firewall"),
        timestamp=ts,
        source="firewall",
        event_type="firewall_alert",
        src=Endpoint(ip=src_ip, host=str(src_host) if src_host else None),
        dst=Endpoint(ip=dst_ip, host=str(dst_host) if dst_host else None),
        protocol=str(_first(node, "protocol", "proto") or "") or None,
        data={
            "action": action or "unknown",
            "reason": str(_first(node, "reason", "signature", "rule",
                                 "category", "msg", "message") or "")[:300],
            "src_port": _first(node, "src_port", "source_port"),
            "dst_port": _first(node, "dst_port", "dest_port", "destination_port"),
            "severity": _first(node, "severity", "priority", "level"),
        },
        raw_ref=content_ref(node),
    )


def _json_lines(text: str) -> list[Any] | None:
    """Parse NDJSON text; returns None when any line is not JSON."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    parsed = []
    for line in lines:
        try:
            parsed.append(json.loads(line))
        except json.JSONDecodeError:
            return None
    return parsed


def parse_firewall_alert(raw: Any, *, fallback_ts: str = "") -> list[NormalizedEvent]:
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ParseError("empty firewall record")
        if text.startswith("{") or text.startswith("["):
            try:
                return parse_firewall_alert(json.loads(text), fallback_ts=fallback_ts)
            except json.JSONDecodeError:
                pass
            ndjson = _json_lines(text)
            if ndjson is not None:
                return parse_firewall_alert(ndjson, fallback_ts=fallback_ts)
        # CSV: header row names columns; subsequent rows are records.
        try:
            rows = list(csv.DictReader(io.StringIO(text)))
        except csv.Error as exc:
            raise ParseError(f"firewall CSV parse failed: {exc}") from exc
        if not rows:
            raise ParseError("no firewall CSV rows parsed")
        return [_firewall_event(row, fallback_ts) for row in rows]
    if isinstance(raw, list):
        return [
            _suricata_event(item, fallback_ts)
            if isinstance(item, dict)
            and (item.get("event_type") == "alert" or "alert" in item)
            else _firewall_event(item, fallback_ts)
            for item in raw
        ]
    if isinstance(raw, dict):
        # Suricata EVE alert?
        if raw.get("event_type") == "alert" or "alert" in raw:
            return [_suricata_event(raw, fallback_ts)]
        return [_firewall_event(raw, fallback_ts)]
    raise ParseError("unsupported firewall record type")


def _suricata_event(node: dict[str, Any], fallback_ts: str) -> NormalizedEvent:
    alert = node.get("alert") if isinstance(node.get("alert"), dict) else {}
    ts = _iso(node.get("timestamp"), fallback_ts)
    return NormalizedEvent(
        event_id=event_id_for(node, ts, "suricata"),
        timestamp=ts,
        source="suricata",
        event_type="firewall_alert",
        src=Endpoint(ip=_valid_ip(node.get("src_ip"))),
        dst=Endpoint(ip=_valid_ip(node.get("dest_ip"))),
        protocol=str(node.get("proto") or "") or None,
        data={
            "action": "alert",
            "reason": str(alert.get("signature", "suricata alert"))[:300],
            "category": str(alert.get("category", ""))[:120],
            "severity": alert.get("severity"),
            "suricata_gid": alert.get("signature_id"),
        },
        raw_ref=content_ref(node),
    )


# -- Zeek conn.log ----------------------------------------------------------

_ZEEK_FIELDS = (
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes",
    "conn_state", "local_orig", "local_resp", "missed_bytes", "history",
    "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "tunnel_parents",
)


def parse_zeek_connlog(raw: Any, *, fallback_ts: str = "") -> list[NormalizedEvent]:
    """Parse Zeek ``conn.log`` text (``#fields`` header required once)."""
    if not isinstance(raw, str):
        raise ParseError("zeek conn.log must be text")
    lines = [line for line in raw.splitlines() if line.strip()]
    fields: list[str] | None = None
    events: list[NormalizedEvent] = []
    for line in lines:
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if line.startswith("#"):
            continue
        if fields is None:
            raise ParseError("zeek conn.log missing #fields header")
        cols = line.split("\t")
        if len(cols) != len(fields):
            # Zeek sometimes emits fewer trailing columns; pad.
            cols += ["-"] * (len(fields) - len(cols))
            if len(cols) > len(fields):
                continue
        record = dict(zip(fields, cols))
        ts = _iso(record.get("ts"), fallback_ts)
        src_ip = _valid_ip(record.get("id.orig_h"))
        dst_ip = _valid_ip(record.get("id.resp_h"))
        if src_ip is None and dst_ip is None:
            continue
        events.append(NormalizedEvent(
            event_id=event_id_for(record, ts, "zeek"),
            timestamp=ts,
            source="zeek",
            event_type="network_flow",
            src=Endpoint(ip=src_ip, port=_int_or_none(record.get("id.orig_p"))),
            dst=Endpoint(ip=dst_ip, port=_int_or_none(record.get("id.resp_p"))),
            protocol=record.get("proto") or None,
            data={
                "conn_state": record.get("conn_state"),
                "service": record.get("service"),
                "duration": record.get("duration"),
                "orig_bytes": record.get("orig_bytes"),
                "resp_bytes": record.get("resp_bytes"),
                "history": record.get("history"),
            },
            raw_ref=content_ref(record),
        ))
    if fields is None:
        raise ParseError("zeek conn.log contains no #fields header")
    return events


def _int_or_none(value: Any) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


# -- generic server_log ------------------------------------------------------

_SYSLOG_GENERIC = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>\S+?):\s*(?P<msg>.*)$")


def parse_server_log(raw: Any, *, fallback_ts: str = "") -> list[NormalizedEvent]:
    if isinstance(raw, str) and "\n" in raw.strip():
        # Multi-line payloads (log files, JSONL) are split per line.
        return [
            event
            for line in raw.splitlines()
            if line.strip()
            for event in parse_server_log(line, fallback_ts=fallback_ts)
        ]
    records = raw if isinstance(raw, list) else [raw]
    events: list[NormalizedEvent] = []
    for record in records:
        if isinstance(record, str):
            text = record.strip()
            if not text:
                continue
            if text.startswith("{"):
                try:
                    record = json.loads(text)
                except json.JSONDecodeError:
                    record = text
            else:
                match = _SYSLOG_GENERIC.match(text)
                if match:
                    ts = _syslog_time(
                        match.group("ts").split()[0], match.group("ts").split()[1],
                        match.group("ts").split()[2], fallback_ts)
                    events.append(NormalizedEvent(
                        event_id=event_id_for(text, ts, "server-log"),
                        timestamp=ts,
                        source="server-log",
                        event_type="server_log",
                        dst=Endpoint(host=match.group("host")),
                        data={"process": match.group("proc"),
                              "message": match.group("msg")[:500]},
                        raw_ref=content_ref(text),
                    ))
                    continue
                # Plain text line without syslog prefix.
                events.append(NormalizedEvent(
                    event_id=event_id_for(text, fallback_ts, "server-log"),
                    timestamp=fallback_ts or datetime.now(UTC).isoformat(),
                    source="server-log",
                    event_type="server_log",
                    data={"message": text[:500]},
                    raw_ref=content_ref(text),
                ))
                continue
        if not isinstance(record, dict):
            raise ParseError("server_log records must be strings or objects")
        ts = _iso(_first(record, "timestamp", "time", "datetime", "ts", "@timestamp"),
                  fallback_ts)
        host = _first(record, "host", "hostname", "computer", "server")
        level = _first(record, "level", "severity", "log_level")
        message = str(_first(record, "message", "msg", "line", "event",
                             "raw_line") or json.dumps(record)[:300])
        ip = _valid_ip(_first(record, "ip", "src_ip", "source_ip", "client"))
        events.append(NormalizedEvent(
            event_id=event_id_for(record, ts, "server-log"),
            timestamp=ts,
            source="server-log",
            event_type="server_log",
            src=Endpoint(ip=ip),
            dst=Endpoint(host=str(host) if host else None),
            data={
                "level": str(level) if level is not None else None,
                "process": _first(record, "process", "service", "logger"),
                "message": message[:500],
            },
            raw_ref=content_ref(record),
        ))
    if not events and records:
        raise ParseError("no parseable server_log records")
    return events


def parse_network_flow(raw: Any, *, fallback_ts: str = "") -> list[NormalizedEvent]:
    """``network_flow`` accepts Zeek conn.log text or plain JSON flow records."""
    if isinstance(raw, str) and ("#fields" in raw or "\t" in raw):
        return parse_zeek_connlog(raw, fallback_ts=fallback_ts)
    if isinstance(raw, (dict, list)):
        records = raw if isinstance(raw, list) else [raw]
        events: list[NormalizedEvent] = []
        for record in records:
            if not isinstance(record, dict):
                raise ParseError("network_flow JSON records must be objects")
            src_ip = _valid_ip(_first(record, "src_ip", "source_ip", "srcip",
                                      "id.orig_h", "source"))
            dst_ip = _valid_ip(_first(record, "dst_ip", "dest_ip", "dstip",
                                      "id.resp_h", "destination"))
            if src_ip is None and dst_ip is None:
                raise ParseError("network_flow record has no usable IPs")
            ts = _iso(_first(record, "timestamp", "ts", "time", "datetime",
                             "start_time"), fallback_ts)
            features = record.get("features")
            events.append(NormalizedEvent(
                event_id=event_id_for(record, ts, "flow-json"),
                timestamp=ts,
                source=str(_first(record, "source", "sensor", "agent") or "flow-json"),
                event_type="network_flow",
                src=Endpoint(
                    ip=src_ip,
                    port=_int_or_none(_first(record, "src_port", "source_port",
                                             "id.orig_p", "sport"))),
                dst=Endpoint(
                    ip=dst_ip,
                    port=_int_or_none(_first(record, "dst_port", "dest_port",
                                             "id.resp_p", "dport"))),
                protocol=str(_first(record, "protocol", "proto") or "") or None,
                data={
                    "conn_state": _first(record, "conn_state", "state"),
                    "service": _first(record, "service"),
                },
                raw_ref=content_ref(record),
            ))
            if isinstance(features, dict):
                events[-1].data["features"] = {
                    str(k): float(v) for k, v in features.items()
                    if isinstance(v, (int, float)) and not isinstance(v, bool)
                }
        return events
    raise ParseError("unsupported network_flow record")


# -- dispatch ---------------------------------------------------------------

_PARSERS = {
    "auth_log": parse_auth_log,
    "firewall_alert": parse_firewall_alert,
    "endpoint_event": parse_windows_security,
    "server_log": parse_server_log,
    "network_flow": parse_network_flow,
}

# event_class -> accepted raw shapes, documented for operators.
PARSER_DOCS = {
    "auth_log": "Linux auth.log/syslog lines or JSON auth records",
    "firewall_alert": "generic firewall CSV/JSON or Suricata EVE alert JSON",
    "endpoint_event": "Windows Security event JSON (4624/4625/4688 subset)",
    "server_log": "JSON-lines or syslog application logs",
    "network_flow": "Zeek conn.log (with #fields header) or JSON flow records",
}


def parse_event(event_class: str, raw: Any, *, fallback_ts: str = "") -> list[NormalizedEvent]:
    """Dispatch to the parser registered for ``event_class``."""
    parser = _PARSERS.get(event_class)
    if parser is None:
        raise ParseError(f"no parser registered for event class {event_class!r}")
    return parser(raw, fallback_ts=fallback_ts)
