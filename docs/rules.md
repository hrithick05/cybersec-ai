# Detection Rule Format

Rules use YAML and are designed to be hot-reloaded.

```yaml
rule:
  id: AUTH-BF-001
  version: 1
  threat_class: brute_force
  attack_ids: [T1110.001]
  event_types: [auth]
  condition:
    type: threshold
    count_gte: 20
    window_seconds: 60
  severity: MEDIUM
  confidence: 0.8
  enabled: true
```
