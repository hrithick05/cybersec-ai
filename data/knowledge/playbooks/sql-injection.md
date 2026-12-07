---
title: SQL-injection investigation
technique_id: T1190
tactic: Initial Access
recommended_whitelisted_actions:
  - SNAPSHOT_EVIDENCE
  - MONITOR_ONLY
  - WAF_RULE
  - ESCALATE_TO_HUMAN
---
# SQL-injection investigation

## Indicators

- Requests contain unusual quote, comment, boolean, union, or time-delay
  patterns in parameters, headers, or path components.
- The application returns database errors, unexpected response delays, or
  anomalous status codes after input reaches a database-backed endpoint.
- Database audit events show unexpected reads, schema access, or writes that
  align with suspicious web requests.

## Investigation steps

1. Preserve request identifiers, timestamps, application logs, WAF events, and
   database audit records before changing rules.
2. Identify the endpoint, parameter, account, and data path involved; confirm
   whether the request reached the vulnerable query.
3. Ask the application owner to assess possible data exposure or modification.
   Do not execute suspicious payloads against production to reproduce them.
4. Review related requests and source context, distinguishing scanners and
   false positives from successful application behavior.
5. Recommend parameterized queries, input validation, and a code fix; validate
   any temporary protective rule with the application owner.

## Recommended whitelisted actions

`SNAPSHOT_EVIDENCE`, `MONITOR_ONLY`, `WAF_RULE`, and `ESCALATE_TO_HUMAN`.
Temporary filtering should be narrow and reviewed; application changes require
the normal release and approval process.
