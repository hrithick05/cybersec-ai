---
title: Distributed denial-of-service response
technique_id: T1498
tactic: Impact
recommended_whitelisted_actions:
  - ENRICH
  - MONITOR_ONLY
  - RATE_LIMIT_IP
  - WAF_RULE
  - ESCALATE_TO_HUMAN
---
# Distributed denial-of-service response

## Indicators

- Traffic, connection, or request rates rise sharply above the service
  baseline, accompanied by latency, errors, or availability loss.
- A destination, protocol, URL, or backend pool receives disproportionate
  traffic; sources may be numerous or spoofed.
- Network saturation, connection-state exhaustion, or repeated expensive
  application requests correlate with the service impact.

## Investigation steps

1. Confirm user impact and identify affected service, network path, and start
   time using health checks and telemetry.
2. Compare packet, connection, request, and error rates with recent baselines;
   distinguish volumetric pressure from an application-layer bottleneck.
3. Coordinate with network operations, the hosting provider, and service
   owners. Preserve traffic summaries and change history.
4. Validate that any rate limit or web rule is scoped to the affected path and
   will not block expected customers or shared services.
5. Monitor service recovery and record every mitigation change for later
   review.

## Recommended whitelisted actions

`ENRICH`, `MONITOR_ONLY`, `RATE_LIMIT_IP`, `WAF_RULE`, and
`ESCALATE_TO_HUMAN`. Use bounded, reversible controls and provider-assisted
mitigation; do not deploy broad network blocks based only on volume.
