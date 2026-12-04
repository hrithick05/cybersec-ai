from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
classes = [
    ("port_scan", ["T1595", "T1046", "T1018"], "MONITOR_ONLY"),
    ("brute_force", ["T1110.001", "T1110.003", "T1110.004"], "BLOCK_IP"),
    ("web_injection", ["T1190", "T1059"], "WAF_RULE"),
    ("web_shell", ["T1505.003", "T1190"], "ISOLATE_DEVICE"),
    ("dos_ddos", ["T1498.001", "T1498.002", "T1499.002", "T1499.003"], "RATE_LIMIT_IP"),
    ("c2_beaconing", ["T1071.001", "T1573", "T1571", "T1105"], "SINKHOLE_DOMAIN"),
    ("dga_dns", ["T1568.002", "T1071.004", "T1572"], "SINKHOLE_DOMAIN"),
    ("lateral_movement", ["T1021.001", "T1021.002", "T1021.004", "T1021.006"], "ISOLATE_DEVICE"),
    ("exfiltration", ["T1041", "T1048", "T1567", "T1030"], "RESTRICT_ACCESS"),
    ("credential_theft", ["T1557.001", "T1558"], "ESCALATE_TO_HUMAN"),
    ("ransomware", ["T1486", "T1490", "T1491"], "ISOLATE_DEVICE"),
    ("malware_download", ["T1105", "T1204"], "ISOLATE_DEVICE"),
    ("insider_misuse", ["T1531", "T1078"], "ESCALATE_TO_HUMAN"),
    ("cryptomining", ["T1496"], "ISOLATE_DEVICE"),
    ("phishing", ["T1566", "T1204"], "SINKHOLE_DOMAIN"),
    ("valid_account_abuse", ["T1078", "T1074", "T1567"], "FORCE_PASSWORD_RESET"),
    ("cloud_api_abuse", ["T1078.004", "T1530", "T1496"], "DISABLE_ACCOUNT"),
    ("botnet_iot", ["T1583.005", "T1071", "T1110"], "ISOLATE_DEVICE"),
    ("known_exploit", ["T1190", "T1210"], "ESCALATE_TO_HUMAN"),
    ("protocol_anomaly", ["T1572", "T1571"], "MONITOR_ONLY"),
    ("supply_chain", ["T1195"], "ESCALATE_TO_HUMAN"),
    ("unknown_anomaly", [], "MONITOR_ONLY"),
]

playbook_dir = ROOT / "config" / "playbooks"
rule_dir = ROOT / "config" / "rules"
knowledge_dir = ROOT / "data" / "knowledge"
playbook_dir.mkdir(parents=True, exist_ok=True)
rule_dir.mkdir(parents=True, exist_ok=True)
knowledge_dir.mkdir(parents=True, exist_ok=True)

for index, (name, attack_ids, action) in enumerate(classes, 1):
    attack_yaml = ", ".join(f'"{item}"' for item in attack_ids)
    (playbook_dir / f"{name}.yaml").write_text(
        f"threat_class: {name}\n"
        f"attack_ids: [{attack_yaml}]\n"
        "min_risk_score_to_propose: 55\n"
        "candidate_actions:\n"
        f"  - action_type: {action}\n"
        "    preconditions: [not_protected]\n"
        "    expiry_ttl: 24h\n"
        "never_do: []\n"
        "required_evidence: [detector_corroboration]\n"
        "false_positive_checks: [allowlist, business_context]\n"
        "escalation_conditions: [unknown_anomaly, critical_asset]\n",
        encoding="utf-8",
    )
    (rule_dir / f"{index:02d}-{name}.yaml").write_text(
        f"rule:\n"
        f"  id: AEG-{index:03d}\n"
        "  version: 1\n"
        f"  name: Synthetic {name.replace('_', ' ')} detection\n"
        f"  threat_class: {name}\n"
        f"  attack_ids: [{attack_yaml}]\n"
        "  event_types: [flow, dns, http, auth, ids_alert, host, cloud, email]\n"
        "  condition:\n"
        "    type: threshold\n"
        "    count_gte: 1\n"
        "    window_seconds: 300\n"
        "  severity: MEDIUM\n"
        "  confidence: 0.75\n"
        "  false_positive_notes: Requires analyst context and allowlist review\n"
        "  enabled: true\n",
        encoding="utf-8",
    )
    (knowledge_dir / f"{name}.md").write_text(
        f"# {name.replace('_', ' ').title()}\n\n"
        f"MITRE ATT&CK mappings: {', '.join(attack_ids) if attack_ids else 'UNKNOWN_ANOMALY'}.\n\n"
        "Investigate evidence, false positives, and containment options before proposing a response.\n",
        encoding="utf-8",
    )

print("Generated 22 playbooks, 22 starter rules, and 22 knowledge documents.")
