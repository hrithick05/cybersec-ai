"""Phase 3 connector tests: parsers, auth rules, consumer, mapping layer."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from connectors.normalized import NormalizedEvent
from connectors.parsers import ParseError, parse_event
from connectors.rules import AuthRuleEngine
from connectors.service import ConnectorConsumer

FIXTURES = Path(__file__).parent / "fixtures" / "logs"
RULES_DIR = Path(__file__).resolve().parents[2] / "config" / "rules"


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _envelope(event_class: str, raw, tenant: str = "default") -> bytes:
    return json.dumps({
        "schema": "ingest.v1",
        "event_class": event_class,
        "tenant_id": tenant,
        "received_at": "2026-12-06T12:00:00Z",
        "raw": raw,
    }).encode()


class FakeProducer:
    def __init__(self) -> None:
        self.sent: list[tuple[str, bytes, bytes | None]] = []

    def send(self, topic, key=None, value=None):
        self.sent.append((topic, key, value))

    def flush(self):
        pass

    def close(self):
        pass


def _auth_event(ts: str, *, ip: str, user: str, outcome: str,
                host: str = "web-01") -> NormalizedEvent:
    return NormalizedEvent(
        event_id=f"e-{ts}-{user}",
        timestamp=ts,
        source="linux-authlog",
        event_type="auth_log",
        src={"ip": ip, "user": user},
        dst={"host": host},
        data={"outcome": outcome, "service": "sshd"},
    )


# -- parsers ---------------------------------------------------------------


def test_parse_auth_log_fixture():
    events = parse_event("auth_log", _fixture("auth.log"),
                         fallback_ts="2026-12-06T12:00:00Z")
    assert len(events) >= 10
    failures = [e for e in events if e.data["outcome"] == "failure"]
    successes = [e for e in events if e.data["outcome"] == "success"]
    assert len(failures) == 5
    assert failures[0].src.ip == "45.155.204.10"
    assert failures[0].src.user == "admin"
    assert any(e.src.user == "alice" for e in successes)
    # sudo line parsed as info event
    assert any("COMMAND" in e.data.get("message", "") for e in events)


def test_parse_windows_security_fixture():
    events = parse_event("endpoint_event", json.loads(_fixture("windows_events.json")),
                         fallback_ts="2026-12-06T12:00:00Z")
    assert len(events) == 3
    outcomes = {e.data["windows_event_id"]: e.data["outcome"] for e in events}
    assert outcomes[4625] == "failure"
    assert outcomes[4624] == "success"
    assert outcomes[4688] == "process"
    failed = next(e for e in events if e.data["windows_event_id"] == 4625)
    assert failed.src.user == "administrator"
    assert failed.src.ip == "185.220.101.44"
    proc = next(e for e in events if e.data["windows_event_id"] == 4688)
    assert proc.data["process_name"].endswith("cmd.exe")


def test_parse_firewall_csv_fixture():
    events = parse_event("firewall_alert", _fixture("firewall.csv"),
                         fallback_ts="2026-12-06T12:00:00Z")
    assert len(events) == 3
    actions = {e.data["action"] for e in events}
    assert actions == {"deny", "allow", "drop"}
    deny = next(e for e in events if e.data["action"] == "deny")
    assert deny.src.ip == "185.220.101.44"
    assert "ET MALWARE" in deny.data["reason"]


def test_parse_suricata_eve_fixture():
    raw = "\n".join(line for line in _fixture("suricata_eve.json").splitlines() if line.strip())
    events = parse_event("firewall_alert", raw, fallback_ts="2026-12-06T12:00:00Z")
    assert len(events) == 2
    assert all(e.source == "suricata" for e in events)
    assert "Mirai" in events[0].data["reason"]


def test_parse_zeek_connlog_fixture():
    events = parse_event("network_flow", _fixture("zeek_conn.log"),
                         fallback_ts="2026-12-06T12:00:00Z")
    assert len(events) == 2
    first = events[0]
    assert first.src.ip == "185.220.101.44"
    assert first.src.port == 51000
    assert first.dst.ip == "10.0.0.10"
    assert first.dst.port == 445
    assert first.protocol == "tcp"
    # No CICIDS features → must never reach the ML model.
    assert "features" not in first.data


def test_parse_server_log_fixture():
    events = parse_event("server_log", _fixture("server_app.jsonl"),
                         fallback_ts="2026-12-06T12:00:00Z")
    assert len(events) == 3
    assert events[0].dst.host == "app-01"
    assert events[1].data["level"] == "ERROR"


def test_parse_rejects_garbage():
    with pytest.raises(ParseError):
        parse_event("auth_log", "this is not a syslog line at all {{{")
    with pytest.raises(ParseError):
        parse_event("no_such_class", "{}")
    with pytest.raises(ParseError):
        parse_event("network_flow", "not json not zeek")


# -- auth rule engine -------------------------------------------------------


def _engine() -> AuthRuleEngine:
    return AuthRuleEngine(RULES_DIR)


def _signals(engine, tenant, events):
    out = []
    for event in events:
        out.extend(engine.evaluate(tenant, event))
    return out


def test_brute_force_rule_fires_at_threshold():
    engine = _engine()
    base = datetime(2026, 12, 6, 11, 0, tzinfo=UTC)
    events = [
        _auth_event((base + timedelta(seconds=i * 3)).isoformat(),
                    ip="45.155.204.10", user="root", outcome="failure")
        for i in range(5)
    ]
    signals = _signals(engine, "default", events)
    bf = [s for s in signals if s["threat_class"] == "brute_force"]
    assert len(bf) == 1
    assert bf[0]["attack_ids"] == ["T1110"]
    assert "5 failed" in bf[0]["evidence"][0]


def test_brute_force_below_threshold_does_not_fire():
    engine = _engine()
    base = datetime(2026, 12, 6, 11, 0, tzinfo=UTC)
    events = [
        _auth_event((base + timedelta(seconds=i * 3)).isoformat(),
                    ip="45.155.204.10", user="root", outcome="failure")
        for i in range(4)
    ]
    assert not [s for s in _signals(engine, "default", events)
                if s["threat_class"] == "brute_force"]


def test_password_spray_distinct_accounts():
    engine = _engine()
    base = datetime(2026, 12, 6, 3, 0, tzinfo=UTC)
    events = [
        _auth_event((base + timedelta(seconds=i * 10)).isoformat(),
                    ip="103.75.190.5", user=f"user{i}", outcome="failure")
        for i in range(10)
    ]
    signals = _signals(engine, "default", events)
    spray = [s for s in signals if s["threat_class"] == "password_spray"]
    assert len(spray) == 1
    assert spray[0]["attack_ids"] == ["T1110.003"]


def test_impossible_travel_fires_for_distant_quick_logins():
    engine = _engine()
    t0 = datetime(2026, 12, 6, 9, 0, tzinfo=UTC)
    events = [
        _auth_event(t0.isoformat(), ip="8.8.8.8", user="alice",
                    outcome="success"),
        _auth_event((t0 + timedelta(hours=1)).isoformat(), ip="1.1.1.1",
                    user="alice", outcome="success"),
    ]
    signals = _signals(engine, "default", events)
    travel = [s for s in signals if s["threat_class"] == "impossible_travel"]
    assert len(travel) == 1
    assert travel[0]["attack_ids"] == ["T1078"]
    assert travel[0]["matched"]["distance_km"] > 500


def test_impossible_travel_ignores_same_region_and_slow_travel():
    engine = _engine()
    t0 = datetime(2026, 12, 6, 9, 0, tzinfo=UTC)
    # Same /24 → distance ~0.
    same = _signals(engine, "default", [
        _auth_event(t0.isoformat(), ip="8.8.8.8", user="bob", outcome="success"),
        _auth_event((t0 + timedelta(minutes=30)).isoformat(), ip="8.8.8.9",
                    user="bob", outcome="success"),
    ])
    assert not [s for s in same if s["threat_class"] == "impossible_travel"]
    # Distant but 10h apart → plausible travel.
    slow = _signals(engine, "default", [
        _auth_event(t0.isoformat(), ip="8.8.8.8", user="carol",
                    outcome="success"),
        _auth_event((t0 + timedelta(hours=10)).isoformat(), ip="1.1.1.1",
                    user="carol", outcome="success"),
    ])
    assert not [s for s in slow if s["threat_class"] == "impossible_travel"]


def test_off_hours_login_rule():
    engine = _engine()
    night = _auth_event("2026-12-06T23:30:00+00:00", ip="45.155.204.10",
                        user="svc-backup", outcome="success")
    day = _auth_event("2026-12-06T12:00:00+00:00", ip="192.168.1.5",
                      user="alice", outcome="success")
    signals = _signals(engine, "default", [night, day])
    off = [s for s in signals if s["threat_class"] == "off_hours_login"]
    assert len(off) == 1
    assert off[0]["matched"]["account"] == "svc-backup"


def test_rule_disabled_per_tenant():
    rules_dir = Path(__file__).parent / "fixtures" / "rules_disabled"
    rules_dir.mkdir(parents=True, exist_ok=True)
    (rules_dir / "auth-brute.yaml").write_text(
        "rule:\n"
        "  id: AUTH-T\n"
        "  name: test brute\n"
        "  threat_class: brute_force\n"
        "  attack_ids: [\"T1110\"]\n"
        "  engine: auth_stateful\n"
        "  event_class: all\n"
        "  alert_type: \"Brute Force Login\"\n"
        "  severity: HIGH\n"
        "  confidence: 0.9\n"
        "  enabled: true\n"
        "  tenant_overrides: {acme: false}\n"
        "  params: {window_seconds: 300, threshold: 2}\n",
        encoding="utf-8")
    engine = AuthRuleEngine(rules_dir)
    base = datetime(2026, 12, 6, 11, 0, tzinfo=UTC)
    events = [
        _auth_event((base + timedelta(seconds=i)).isoformat(),
                    ip="1.2.3.4", user="root", outcome="failure")
        for i in range(3)
    ]
    assert _signals(engine, "acme", events) == []
    assert len(_signals(engine, "default", events)) == 1


# -- connector consumer -----------------------------------------------------


def _consumer(tmp_path, *, flow_detector=None, engine=None) -> ConnectorConsumer:
    return ConnectorConsumer(
        flow_detector=flow_detector,
        rule_engine=engine or AuthRuleEngine(RULES_DIR),
        alert_producer=FakeProducer(),
        topics=["events.auth_log", "events.network_flow"],
        dlq_path=tmp_path / "dlq.jsonl",
    )


def test_consumer_auth_bruteforce_end_to_end(tmp_path):
    consumer = _consumer(tmp_path)
    base = datetime(2026, 12, 6, 11, 0, tzinfo=UTC)
    results = []
    for i in range(5):
        ts = (base + timedelta(seconds=i * 3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        line = (f"Dec  6 11:00:0{i} web-01 sshd[1{i}00]: Failed password for "
                f"root from 45.155.204.10 port 5100{i} ssh2")
        results.append(consumer.handle_value(
            _envelope("auth_log", line), topic="events.auth_log"))
    assert results[-1]["alerts"] == 1
    assert consumer._stats["alerts"] == 1
    sent = consumer.alert_producer.sent
    assert len(sent) == 1
    topic, _key, value = sent[0]
    assert topic == "alerts.detected"
    alert = json.loads(value)
    assert alert["attack_type"] == "Brute Force Login"
    assert alert["tenant_id"] == "default"
    assert alert["rule_id"] == "AUTH-001"


def test_consumer_malformed_goes_to_dlq(tmp_path):
    consumer = _consumer(tmp_path)
    result = consumer.handle_value(b"not-json{{{")
    assert result["status"] == "malformed"
    result = consumer.handle_value(_envelope("auth_log", "garbage {{{"))
    assert result["status"] == "malformed"
    assert consumer._stats["malformed"] == 2
    dlq_lines = (tmp_path / "dlq.jsonl").read_text().strip().splitlines()
    assert len(dlq_lines) == 2


def test_consumer_invalid_envelope_goes_to_dlq(tmp_path):
    consumer = _consumer(tmp_path)
    result = consumer.handle_value(json.dumps({"foo": "bar"}).encode())
    assert result["status"] == "malformed"
    assert consumer._stats["malformed"] == 1


def test_mapping_layer_never_sends_featureless_flow_to_ml(tmp_path):
    class ExplodingDetector:
        def predict(self, event):
            raise AssertionError("ML detector must not see featureless flows")

    consumer = _consumer(tmp_path, flow_detector=ExplodingDetector())
    # Zeek conn.log has no CICIDS features.
    result = consumer.handle_value(
        _envelope("network_flow", _fixture("zeek_conn.log")),
        topic="events.network_flow")
    assert result["status"] == "ok"
    assert result["events"] == 2


def test_mapping_layer_sends_featured_flow_to_ml(tmp_path):
    class FakeDetector:
        def __init__(self):
            self.calls = []

        def predict(self, event):
            self.calls.append(event)
            return {"available": True, "is_attack": True,
                    "attack_family": "DDoS", "attack_probability": 0.9,
                    "model_version": "test"}

    detector = FakeDetector()
    consumer = _consumer(tmp_path, flow_detector=detector)
    flow = {
        "timestamp": "2026-12-06T10:00:00Z",
        "src_ip": "45.155.204.10", "dst_ip": "10.0.0.1",
        "src_port": 51000, "dst_port": 80, "protocol": "tcp",
        "features": {"Flow Duration": 1000.0, "Total Fwd Packets": 10.0},
    }
    result = consumer.handle_value(
        _envelope("network_flow", flow), topic="events.network_flow")
    assert result["status"] == "ok"
    assert len(detector.calls) == 1
    assert detector.calls[0]["features"]["Flow Duration"] == 1000.0
    assert consumer._stats["alerts"] == 1
    alert = json.loads(consumer.alert_producer.sent[0][2])
    assert alert["attack_type"] == "DDoS"
    assert alert["tenant_id"] == "default"


def test_consumer_tenant_propagates_to_alert(tmp_path):
    consumer = _consumer(tmp_path)
    consumer.handle_value(
        _envelope("auth_log",
                  "Dec  6 11:00:01 web-01 sshd[1]: Failed password for "
                  "root from 45.155.204.10 port 51000 ssh2",
                  tenant="acme"),
        topic="events.auth_log")
    # No alert yet (single failure) — verify tenant scoping instead via a
    # full brute-force burst under tenant 'acme'.
    for i in range(1, 5):
        consumer.handle_value(_envelope(
            "auth_log",
            f"Dec  6 11:00:0{i} web-01 sshd[{100 + i}]: Failed password for "
            f"root from 45.155.204.10 port 5100{i} ssh2",
            tenant="acme"), topic="events.auth_log")
    alert = json.loads(consumer.alert_producer.sent[-1][2])
    assert alert["tenant_id"] == "acme"


def test_rule_engine_loads_rules_when_cwd_is_ai_service(monkeypatch):
    # Regression: the service runs with CWD=ai-service/, so the default
    # "config/rules" is repo-root relative. The engine must fall back to the
    # repository root or it silently loads zero rules.
    ai_service_dir = Path(__file__).resolve().parents[1]
    assert not (ai_service_dir / "config" / "rules").is_dir()
    monkeypatch.chdir(ai_service_dir)
    monkeypatch.delenv("DETECTION_RULES_DIR", raising=False)

    engine = AuthRuleEngine()

    assert len(engine.rules) >= 4


def test_consumer_run_reconnects_after_broker_failure(tmp_path):
    consumer = _consumer(tmp_path)
    consumer.reconnect_backoff_seconds = 0.01
    stop = consumer._stop_event

    class ExplodingPoller:
        def __init__(self) -> None:
            self.closed = False

        def poll(self, timeout_ms=0):
            raise RuntimeError("Invalid file descriptor: -1")

        def commit(self):
            pass

        def close(self):
            self.closed = True

    class IdlePoller:
        def __init__(self) -> None:
            self.calls = 0
            self.closed = False

        def poll(self, timeout_ms=0):
            self.calls += 1
            if self.calls >= 2:
                stop.set()
            return {}

        def commit(self):
            pass

        def close(self):
            self.closed = True

    exploding = ExplodingPoller()
    idle = IdlePoller()
    clients = [exploding, idle]
    consumer.kafka_consumer = lambda: clients.pop(0)

    stats = consumer.run()

    assert exploding.closed and idle.closed
    assert consumer.state == "stopped"
    assert stats["processed"] == 0
