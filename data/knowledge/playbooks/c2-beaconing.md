---
title: Command-and-control beaconing response
technique_id: T1071.001
tactic: Command and Control
recommended_whitelisted_actions:
  - ENRICH
  - MONITOR_ONLY
  - SINKHOLE_DOMAIN
  - BLOCK_IP
  - ISOLATE_DEVICE
  - ESCALATE_TO_HUMAN
---
# Command-and-control beaconing response

## Indicators

- A host makes recurring outbound connections at regular or jittered intervals
  to a rare domain, address, or certificate.
- A process with no expected network role initiates HTTP or HTTPS sessions with
  repeated request sizes, unusual user agents, or low-volume callbacks.
- DNS, proxy, TLS, and endpoint events show a consistent destination or
  process-to-network relationship.

## Investigation steps

1. Identify the host, user, process, destination, and interval; correlate
   endpoint telemetry with DNS, proxy, firewall, and TLS metadata.
2. Check destination age and reputation, certificate history, domain
   ownership, and whether the service is approved by the organization.
3. Review process lineage, persistence indicators, recent downloads, and
   neighboring hosts for related activity.
4. Preserve endpoint and network evidence. Coordinate containment with the
   system owner and incident lead.
5. Reassess after any approved containment and monitor for alternate
   destinations or renewed callbacks.

## Recommended whitelisted actions

`ENRICH`, `MONITOR_ONLY`, `SINKHOLE_DOMAIN`, `BLOCK_IP`, `ISOLATE_DEVICE`, and
`ESCALATE_TO_HUMAN`. Isolation and sinkholing require owner review and
appropriate approval; verify shared hosting before blocking an address.
