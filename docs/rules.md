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

## Stateful auth rules (Phase 3)

Rules may declare `engine: auth_stateful` to run inside the AI-service
`AuthRuleEngine` (`ai-service/connectors/rules.py`) instead of the streaming
detector's threshold engine. They evaluate normalized `auth_log` /
`endpoint_event` records with per-(tenant, rule) sliding-window state and
support `tenant_overrides: {<tenant>: false}` plus a `params` block:

```yaml
rule:
  id: AUTH-001
  engine: auth_stateful
  event_class: all            # auth_log | endpoint_event | all
  alert_type: "Brute Force Login"
  attack_ids: ["T1110"]
  severity: HIGH
  confidence: 0.85
  enabled: true
  tenant_overrides: {acme: false}
  params:
    window_seconds: 300
    threshold: 5
```

Implemented `threat_class` values: `brute_force`, `password_spray`,
`impossible_travel`, `off_hours_login`. See `docs/connectors.md`.
