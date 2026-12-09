# Controlled Response Adapters

Phase 5 replaces the implicit simulated-only block path with an adapter
boundary. The AI investigation graph invokes an adapter only after the backend
has validated and recorded an `APPROVED` decision.

## Adapter modes

### SIMULATED

`SimulatedAdapter` is the default. It records a simulated block, an explicit
before/after state, and a rollback operation. It cannot contact a firewall,
router, cloud provider, host, or identity provider.

### DRY_RUN

`DryRunCommandAdapter` returns exact:

- iptables command
- nftables command
- rollback command

It is recorded by `POST /api/blocked-ips/dry-run` and creates no `blocked_ips`
row. The adapter mode, command payload, before/after state, rollback path, and
expiry are persisted in audit logs and action state.

### REAL

`RealAdapter` is a skeleton only. It is rejected unless all of these are true:

- `AEGISMESH_REAL_RESPONSE_ENABLED=true`
- the tenant appears in `AEGISMESH_REAL_RESPONSE_TENANTS`
- the tenant opt-in entry has `enabled=true`
- the target is in at least one tenant allowlisted CIDR

The skeleton does not execute or roll back a provider command.

## Approval and safety

Execution remains impossible until an analyst or administrator approves with a
nonblank accountability comment. Rejected decisions set no adapter state.
Protected targets are refused before proposal. Backend proposal handling also
accepts only public-IP `BLOCK_IP` targets.

## Tenant enablement

Migration `V5__controlled_response_adapters` adds organization response
settings and execution provenance columns for actions, audit logs, and blocked
IP records. The default tenant is enabled for `BLOCK_IP` and uses
`SIMULATED`.

## Action types

Only `BLOCK_IP` is enabled today. `DISABLE_ACCOUNT` and `ISOLATE_HOST` exist
as future extension points and are not executed. A tenant may list additional
types, but proposal and execution code still refuse unimplemented types.
