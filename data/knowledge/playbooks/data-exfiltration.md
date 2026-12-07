---
title: Suspected data-exfiltration response
technique_id: T1041
tactic: Exfiltration
recommended_whitelisted_actions:
  - ENRICH
  - SNAPSHOT_EVIDENCE
  - MONITOR_ONLY
  - BLOCK_IP
  - ISOLATE_DEVICE
  - ESCALATE_TO_HUMAN
---
# Suspected data-exfiltration response

## Indicators

- A host sends an unusual volume of data to an uncommon external destination,
  especially outside normal working hours.
- Sensitive files are accessed or staged shortly before outbound transfers.
- Endpoint, proxy, DNS, or flow telemetry ties the transfer to an unapproved
  process, account, or command-and-control destination.

## Investigation steps

1. Identify the source host, user, destination, protocol, transfer volume, and
   time range. Preserve flow, proxy, endpoint, and data-access records.
2. Determine which data may have been accessed, staged, or transferred with
   the data owner and privacy or legal contacts as required.
3. Check whether the destination and transfer are approved business activity;
   compare with historical baselines and recent account or endpoint changes.
4. Coordinate containment with the incident lead. Assess business impact
   before blocking shared services or isolating a critical host.
5. Record evidence handling, decisions, approvals, and follow-up monitoring.

## Recommended whitelisted actions

`ENRICH`, `SNAPSHOT_EVIDENCE`, `MONITOR_ONLY`, `BLOCK_IP`, `ISOLATE_DEVICE`,
and `ESCALATE_TO_HUMAN`. Preserve evidence and involve data owners before
interrupting transfers or isolating production systems.
