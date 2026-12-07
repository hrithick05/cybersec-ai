---
title: Port-scan and service-discovery response
technique_id: T1046
tactic: Discovery
recommended_whitelisted_actions:
  - ENRICH
  - MONITOR_ONLY
  - RATE_LIMIT_IP
  - BLOCK_IP
  - ESCALATE_TO_HUMAN
---
# Port-scan and service-discovery response

## Indicators

- One source contacts many destination ports or hosts within a short interval.
- Sequential or randomized connection attempts, repeated resets, and a high
  proportion of refused or timed-out connections.
- Probes target management ports, newly exposed services, or internal
  segments that the source does not normally access.

## Investigation steps

1. Group flow and firewall records by source, destination, port, and time.
   Record scan breadth, rate, protocol, and connection outcomes.
2. Check asset inventory and service ownership to determine whether the
   destination ports should be reachable.
3. Compare the source and time window with approved vulnerability scans,
   monitoring tools, and change tickets.
4. Review subsequent connections and authentication activity for successful
   access or exploitation attempts.
5. Preserve flow records and notify the service owner if exposed services are
   unexpected.

## Recommended whitelisted actions

`ENRICH`, `MONITOR_ONLY`, `RATE_LIMIT_IP`, `BLOCK_IP`, and
`ESCALATE_TO_HUMAN`. Prefer observation and scoped controls until authorized
scanning and shared infrastructure have been ruled out.
