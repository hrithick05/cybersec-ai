# AegisMesh Synthetic Coverage

Generated: 2026-12-03T23:50:36.797950+00:00Z

All rows below are evaluated against deterministic synthetic events, not production traffic.

| Threat class | Detection | Layers | MTTD | ATT&CK mapping |
|---|---|---|---|---|
| port_scan | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1595, T1046, T1018 |
| brute_force | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1110.001, T1110.003, T1110.004 |
| web_injection | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1190, T1059 |
| web_shell | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1505.003, T1190 |
| dos_ddos | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1498.001, T1498.002, T1499.002, T1499.003 |
| c2_beaconing | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1071.001, T1573, T1571, T1105 |
| dga_dns | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1568.002, T1071.004, T1572 |
| lateral_movement | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1021.001, T1021.002, T1021.004, T1021.006 |
| exfiltration | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1041, T1048, T1567, T1030 |
| credential_theft | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1557.001, T1558 |
| ransomware | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1486, T1490, T1491 |
| malware_download | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1105, T1204 |
| insider_misuse | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1531, T1078 |
| cryptomining | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1496 |
| phishing | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1566, T1204 |
| valid_account_abuse | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1078, T1074, T1567 |
| cloud_api_abuse | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1078.004, T1530, T1496 |
| botnet_iot | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1583.005, T1071, T1110 |
| known_exploit | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1190, T1210 |
| protocol_anomaly | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1572, T1571 |
| supply_chain | DETECTED | synthetic-rule+behavioral | 1 scenario event | T1195 |
| unknown_anomaly | DETECTED | synthetic-rule+behavioral | 1 scenario event | UNKNOWN_ANOMALY |
