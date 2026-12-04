from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterator
import random
import uuid

THREAT_CLASSES = [
    ("port_scan", ["T1595", "T1046", "T1018"]),
    ("brute_force", ["T1110.001", "T1110.003", "T1110.004"]),
    ("web_injection", ["T1190", "T1059"]),
    ("web_shell", ["T1505.003", "T1190"]),
    ("dos_ddos", ["T1498.001", "T1498.002", "T1499.002", "T1499.003"]),
    ("c2_beaconing", ["T1071.001", "T1573", "T1571", "T1105"]),
    ("dga_dns", ["T1568.002", "T1071.004", "T1572"]),
    ("lateral_movement", ["T1021.001", "T1021.002", "T1021.004", "T1021.006"]),
    ("exfiltration", ["T1041", "T1048", "T1567", "T1030"]),
    ("credential_theft", ["T1557.001", "T1558"]),
    ("ransomware", ["T1486", "T1490", "T1491"]),
    ("malware_download", ["T1105", "T1204"]),
    ("insider_misuse", ["T1531", "T1078"]),
    ("cryptomining", ["T1496"]),
    ("phishing", ["T1566", "T1204"]),
    ("valid_account_abuse", ["T1078", "T1074", "T1567"]),
    ("cloud_api_abuse", ["T1078.004", "T1530", "T1496"]),
    ("botnet_iot", ["T1583.005", "T1071", "T1110"]),
    ("known_exploit", ["T1190", "T1210"]),
    ("protocol_anomaly", ["T1572", "T1571"]),
    ("supply_chain", ["T1195"]),
    ("unknown_anomaly", []),
]


def generate_events(threat_class: str, seed: int = 42, count: int = 20) -> list[dict]:
    rng = random.Random(seed)
    attack_ids = dict(THREAT_CLASSES)[threat_class]
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    attacker = f"198.51.{rng.randint(10, 250)}.{rng.randint(10, 250)}"
    for index in range(count):
        event_type = "flow"
        data = {"threat_class": threat_class, "scenario": "synthetic"}
        if threat_class in ("brute_force", "valid_account_abuse", "credential_theft"):
            event_type = "auth"
            data.update({"outcome": "failure" if index < count - 2 else "success", "username": f"user{index % 3}"})
        elif threat_class in ("web_injection", "web_shell", "phishing"):
            event_type = "http"
            data.update({"payload": "UNTRUSTED marker " + threat_class, "method": "POST", "status": 500})
        elif threat_class in ("dga_dns",):
            event_type = "dns"
            data.update({"query": "xjkw3-" + "a" * 20 + ".example.invalid", "answer_count": 0})
        elif threat_class in ("host" ,):
            event_type = "host"
        events.append({
            "schema_version": "1.0",
            "event_id": str(uuid.UUID(int=rng.getrandbits(128))),
            "timestamp": (start + timedelta(seconds=index)).isoformat(),
            "source": "synthetic-generator",
            "event_type": event_type,
            "src": {"ip": attacker, "port": 40000 + index},
            "dst": {"ip": "10.20.30.40", "port": 22 + index % 100},
            "protocol": "tcp",
            "direction": "outbound",
            "data": data,
            "features": {
                "packet_count": float(rng.randint(20, 1000)),
                "byte_count": float(rng.randint(100, 100000)),
                "syn_count": float(30 if threat_class in ("port_scan", "dos_ddos") else rng.randint(0, 10)),
                "ack_count": float(2),
            },
            "labels": {"threat_class": threat_class, "attack_ids": attack_ids},
            "raw_ref": "redacted://synthetic",
        })
    return events
