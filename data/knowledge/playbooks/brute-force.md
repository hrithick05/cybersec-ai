---
title: Brute-force and password-spray response
technique_id: T1110
tactic: Credential Access
recommended_whitelisted_actions:
  - ENRICH
  - SNAPSHOT_EVIDENCE
  - RATE_LIMIT_IP
  - FORCE_PASSWORD_RESET
  - ESCALATE_TO_HUMAN
---
# Brute-force and password-spray response

## Indicators

- Many failed SSH, VPN, or web sign-ins from one source IP or a small source
  network.
- Attempts against one account with many candidate passwords, or one password
  tried across many usernames.
- A successful login immediately follows a burst of failures, especially from
  a new device, region, or autonomous system.
- Repeated authentication events against dormant or privileged accounts.

## Investigation steps

1. Establish the event window and correlate identity-provider, SSH, VPN, and
   application authentication logs by account, source, and outcome.
2. Check for a success after failures, new sessions, MFA challenges, password
   resets, and privilege or recovery-setting changes.
3. Confirm whether the source is an approved scanner, corporate egress, or
   known service before treating its address as hostile.
4. Preserve relevant authentication and endpoint evidence; identify other
   accounts and services exposed to the same source.
5. Escalate suspected account compromise to the identity owner and follow the
   organization's recovery process.

## Recommended whitelisted actions

`ENRICH`, `SNAPSHOT_EVIDENCE`, `RATE_LIMIT_IP`, `FORCE_PASSWORD_RESET`, and
`ESCALATE_TO_HUMAN`. Apply account or network changes only under the relevant
approval policy; do not lock accounts solely on a single noisy signal.
