---
title: OWASP Top 10:2025
---
# OWASP Top 10:2025

This concise reference summarizes application-security risks for defensive
triage. Confirm findings with application owners and evidence before changing
production controls.

## A01: Broken Access Control

Users can access data or actions outside their intended permissions. Review
authorization decisions, object-level access checks, role changes, and
unexpected cross-tenant access. Enforce server-side least privilege and test
authorization boundaries.

## A02: Security Misconfiguration

Unsafe defaults, exposed management interfaces, permissive cloud settings, or
incomplete hardening increase attack surface. Compare deployed settings with
approved baselines, remove unnecessary services, and keep configuration under
review.

## A03: Software Supply Chain Failures

Compromised or vulnerable dependencies, build systems, and update channels can
affect applications before runtime. Inventory components, verify provenance
and integrity, monitor advisories, and restrict build credentials.

## A04: Cryptographic Failures

Sensitive data may be exposed by weak algorithms, poor key handling, or missing
encryption. Identify affected data flows, verify transport and storage
protections, rotate exposed keys, and use maintained cryptographic libraries.

## A05: Injection

Untrusted input can alter database queries, operating-system commands, or
interpreted templates. Review input-to-interpreter flows, correlate errors and
security alerts, prefer parameterized APIs, and validate data at trust
boundaries.

## A06: Insecure Design

Missing threat models and abuse-case controls can make insecure behavior part
of a system's architecture. Review design assumptions, trust boundaries, and
failure behavior; define security requirements before implementation.

## A07: Authentication Failures

Weak identity verification, session handling, or credential protections can
allow account takeover. Review failed and successful sign-ins, session
rotation, multi-factor coverage, and account recovery controls.

## A08: Software or Data Integrity Failures

Untrusted updates, artifacts, or serialized data may be accepted without
integrity checks. Verify signatures and provenance, protect deployment
pipelines, and validate data at import and deserialization boundaries.

## A09: Security Logging and Alerting Failures

Insufficient or untrusted logs make attacks difficult to detect and
investigate. Verify event coverage, timestamps, access controls, retention,
alert routing, and the ability to reconstruct an incident timeline.

## A10: Mishandling of Exceptional Conditions

Unhandled errors and inconsistent failure behavior can expose data or weaken
security controls. Review error paths, timeouts, resource exhaustion, and
fail-open behavior; return safe errors while preserving useful audit events.
