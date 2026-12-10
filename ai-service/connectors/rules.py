"""Stateful authentication rule engine (Phase 3).

Transparent, deterministic rules over normalized ``auth_log`` /
``endpoint_event`` records — no LLM, no fabricated features. Each rule is
defined by a YAML file in ``config/rules`` with ``engine: auth_stateful``
and is individually enable/disable-able per tenant via ``tenant_overrides``.

Rules implemented:
- ``brute_force`` — N failed authentications for one (source, account)
  pair inside a sliding window (MITRE T1110).
- ``password_spray`` — N distinct accounts failing from one source inside
  a wider window (MITRE T1110.003).
- ``impossible_travel`` — successful logins for one account from geo
  points too far apart for the elapsed time, using the local GeoIP stub
  (MITRE T1078).
- ``off_hours_login`` — successful login outside configured UTC hours
  (MITRE T1078).

State is in-memory per (tenant, rule) — the same lifetime as the
connector consumer. A fired rule clears its window key so alerts re-arm
instead of repeating every event.
"""
from __future__ import annotations

import os
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

import yaml

from connectors import geoip
from connectors.normalized import NormalizedEvent

def _parse_ts(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


@dataclass(frozen=True)
class AuthRule:
    id: str
    name: str
    threat_class: str
    attack_ids: list[str]
    alert_type: str
    severity: str
    confidence: float
    event_class: str
    enabled: bool
    params: dict[str, Any] = field(default_factory=dict)
    tenant_overrides: dict[str, bool] = field(default_factory=dict)

    def enabled_for(self, tenant: str) -> bool:
        return self.enabled and bool(self.tenant_overrides.get(tenant, True))


@dataclass
class _Window:
    events: deque[tuple[datetime, dict[str, Any]]]


class AuthRuleEngine:
    """Evaluates ``auth_stateful`` rules against normalized events."""

    def __init__(
        self,
        rules_dir: str | Path | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._clock = clock or (lambda: datetime.now(UTC))
        root = Path(rules_dir) if rules_dir is not None else Path(
            os.getenv("DETECTION_RULES_DIR", "config/rules"))
        if not root.is_dir():
            repo_root = Path(__file__).resolve().parents[2]
            candidate = repo_root / "config" / "rules"
            if candidate.is_dir():
                root = candidate
        self.rules: list[AuthRule] = self._load(root)
        # state[(tenant, rule_id, key)] -> _Window or custom state
        self._state: dict[tuple[str, str, str], Any] = {}

    # -- config ---------------------------------------------------------

    def _load(self, rules_dir: Path) -> list[AuthRule]:
        rules: list[AuthRule] = []
        if not rules_dir.is_dir():
            return rules
        for path in sorted(rules_dir.glob("*.yaml")):
            try:
                payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            except yaml.YAMLError:
                continue
            rule = payload.get("rule", {})
            if not isinstance(rule, dict):
                continue
            if rule.get("engine") != "auth_stateful":
                continue
            rules.append(AuthRule(
                id=str(rule.get("id", path.stem)),
                name=str(rule.get("name", path.stem)),
                threat_class=str(rule.get("threat_class", "unknown")),
                attack_ids=[str(a) for a in rule.get("attack_ids", [])
                            if isinstance(a, str)],
                alert_type=str(rule.get("alert_type", rule.get("name", path.stem))),
                severity=str(rule.get("severity", "MEDIUM")).upper(),
                confidence=float(rule.get("confidence", 0.7)),
                event_class=str(rule.get("event_class", "auth_log")),
                enabled=bool(rule.get("enabled", True)),
                params=dict(rule.get("params", {}) or {}),
                tenant_overrides={
                    str(k): bool(v)
                    for k, v in dict(rule.get("tenant_overrides", {}) or {}).items()
                },
            ))
        return rules

    # -- public API ------------------------------------------------------

    def evaluate(
        self, tenant: str, event: NormalizedEvent
    ) -> list[dict[str, Any]]:
        """Return detection signals for one normalized event."""
        if event.event_type not in {"auth_log", "endpoint_event"}:
            return []
        signals: list[dict[str, Any]] = []
        for rule in self.rules:
            if not rule.enabled_for(tenant):
                continue
            if rule.event_class != "all" and rule.event_class != event.event_type:
                continue
            signal = self._apply(rule, tenant, event)
            if signal is not None:
                signals.append(signal)
        return signals

    # -- per-rule logic ---------------------------------------------------

    def _apply(
        self, rule: AuthRule, tenant: str, event: NormalizedEvent
    ) -> dict[str, Any] | None:
        outcome = str(event.data.get("outcome") or "").lower()
        is_failure = outcome in {"failure", "failed"}
        is_success = outcome in {"success", "process"}
        ts = _parse_ts(event.timestamp) or self._clock()

        if rule.threat_class == "brute_force":
            return self._brute_force(rule, tenant, event, ts, is_failure)
        if rule.threat_class == "password_spray":
            return self._password_spray(rule, tenant, event, ts, is_failure)
        if rule.threat_class == "impossible_travel":
            return self._impossible_travel(rule, tenant, event, ts, is_success)
        if rule.threat_class == "off_hours_login":
            return self._off_hours(rule, tenant, event, ts, is_success)
        return None

    @staticmethod
    def _src_key(event: NormalizedEvent) -> str:
        return (event.src.ip or event.src.host
                or event.src.user or "unknown")

    @staticmethod
    def _account(event: NormalizedEvent) -> str:
        return (event.src.user or event.data.get("account")
                or event.data.get("username") or "*")

    def _window(self, tenant: str, rule: AuthRule, key: str,
                window_seconds: int) -> deque:
        """Get-or-create the event deque for ``key``.

        Pruning is the caller's job: each rule drops entries older than the
        *event* timestamp so replayed histories behave deterministically.
        """
        state_key = (tenant, rule.id, key)
        window = self._state.get(state_key)
        if window is None:
            window = _Window(deque())
            self._state[state_key] = window
        return window.events

    def _signal(self, rule: AuthRule, event: NormalizedEvent,
                evidence: list[str], matched: dict[str, Any]) -> dict[str, Any]:
        return {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "detector_id": f"auth-rule:{rule.id}",
            "detector_version": "1.0",
            "threat_class": rule.threat_class,
            "attack_ids": rule.attack_ids,
            "alert_type": rule.alert_type,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "evidence": evidence[:10],
            "matched": matched,
            "event_id": event.event_id,
            "timestamp": event.timestamp,
        }

    def _brute_force(self, rule, tenant, event, ts, is_failure):
        if not is_failure:
            return None
        window_s = int(rule.params.get("window_seconds", 300))
        threshold = int(rule.params.get("threshold", 5))
        key = f"{self._src_key(event)}|{self._account(event)}"
        window = self._window(tenant, rule, key, window_s)
        # The window prunes by wall clock; events carry their own ts, so
        # prune by the newest event ts instead for replay determinism.
        window.append((ts, {"user": self._account(event)}))
        cutoff = ts - timedelta(seconds=window_s)
        while window and window[0][0] < cutoff:
            window.popleft()
        if len(window) >= threshold:
            count = len(window)
            window.clear()
            return self._signal(rule, event,
                                [f"{count} failed authentications for "
                                 f"{self._account(event)} from "
                                 f"{self._src_key(event)} within {window_s}s"],
                                {"source": self._src_key(event),
                                 "account": self._account(event),
                                 "failures": count})
        return None

    def _password_spray(self, rule, tenant, event, ts, is_failure):
        if not is_failure:
            return None
        window_s = int(rule.params.get("window_seconds", 600))
        threshold = int(rule.params.get("distinct_accounts", 10))
        key = self._src_key(event)
        window = self._window(tenant, rule, key, window_s)
        window.append((ts, {"user": self._account(event)}))
        cutoff = ts - timedelta(seconds=window_s)
        while window and window[0][0] < cutoff:
            window.popleft()
        distinct = {entry[1]["user"] for entry in window}
        if len(distinct) >= threshold:
            users = sorted(distinct)[:10]
            window.clear()
            return self._signal(rule, event,
                                [f"{len(distinct)} distinct accounts failed "
                                 f"from {key} within {window_s}s: "
                                 f"{', '.join(users[:5])}"],
                                {"source": key, "distinct_accounts": len(distinct),
                                 "accounts": users})
        return None

    def _impossible_travel(self, rule, tenant, event, ts, is_success):
        if not is_success:
            return None
        account = self._account(event)
        if account == "*":
            return None
        src_ip = event.src.ip
        if not src_ip:
            return None
        origin = geoip.lookup(src_ip)
        if origin is None:
            return None
        max_km = float(rule.params.get("max_distance_km", 500))
        max_hours = float(rule.params.get("max_hours", 3))
        state_key = (tenant, rule.id, f"travel|{account}")
        last = self._state.get(state_key)
        self._state[state_key] = {"ts": ts, "geo": origin, "ip": src_ip}
        if not isinstance(last, dict):
            return None
        prev_ts = last.get("ts")
        prev_geo = last.get("geo")
        if not isinstance(prev_ts, datetime) or prev_geo is None:
            return None
        elapsed_h = abs((ts - prev_ts).total_seconds()) / 3600.0
        if elapsed_h <= 0 or elapsed_h >= max_hours:
            return None
        distance = geoip.distance_km(prev_geo, origin)
        if distance < max_km:
            return None
        required_kmh = distance / elapsed_h
        return self._signal(rule, event,
                            [f"Account {account} logged in from "
                             f"{prev_geo.country} ({last.get('ip')}) then "
                             f"{origin.country} ({src_ip}) "
                             f"{distance:.0f} km apart in {elapsed_h:.1f}h "
                             f"({required_kmh:.0f} km/h)"],
                            {"account": account,
                             "from": {"ip": last.get("ip"),
                                      "country": prev_geo.country},
                             "to": {"ip": src_ip, "country": origin.country},
                             "distance_km": round(distance, 1),
                             "elapsed_hours": round(elapsed_h, 2)})

    def _off_hours(self, rule, tenant, event, ts, is_success):
        if not is_success:
            return None
        start_h = int(rule.params.get("start_hour_utc", 6))
        end_h = int(rule.params.get("end_hour_utc", 22))
        hour = ts.hour
        inside = start_h <= hour < end_h if start_h < end_h else (
            hour >= start_h or hour < end_h)
        if inside:
            return None
        cooldown_s = int(rule.params.get("cooldown_seconds", 3600))
        account = self._account(event)
        key = f"{self._src_key(event)}|{account}"
        state_key = (tenant, rule.id, f"offhours|{key}")
        last = self._state.get(state_key)
        if isinstance(last, datetime) and (ts - last).total_seconds() < cooldown_s:
            return None
        self._state[state_key] = ts
        return self._signal(rule, event,
                            [f"Successful login for {account} from "
                             f"{self._src_key(event)} at {hour:02d}:00 UTC "
                             f"(outside {start_h:02d}:00-{end_h:02d}:00)"],
                            {"source": self._src_key(event),
                             "account": account, "hour_utc": hour})


def load_rules(rules_dir: str | Path | None = None) -> list[AuthRule]:
    return AuthRuleEngine(rules_dir).rules
