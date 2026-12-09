from agents.response_adapters import (
    DryRunCommandAdapter,
    RealAdapter,
    SimulatedAdapter,
)


def test_simulated_adapter_rollback_round_trip():
    calls = []
    adapter = SimulatedAdapter(lambda action_id: calls.append(action_id) or {
        "actionId": action_id,
        "target": "8.8.8.8",
        "mode": "SIMULATED",
    })
    action = {"action_id": 42, "target": "8.8.8.8", "ttl_seconds": 3600}

    executed = adapter.execute(action)
    rolled_back = adapter.rollback(action)

    assert calls == [42]
    assert executed["status"] == "EXECUTED"
    assert executed["real"] is False
    assert rolled_back["status"] == "ROLLED_BACK"
    assert rolled_back["after"]["blocked"] is False


def test_dry_run_never_executes_and_has_exact_commands():
    adapter = DryRunCommandAdapter()
    action = {"action_id": 7, "target": "8.8.8.8", "ttl_seconds": 600}

    result = adapter.execute(action)

    assert result["mode"] == "DRY_RUN"
    assert result["executed"] is False
    assert "8.8.8.8/32" in result["commands"]["iptables"]
    assert "8.8.8.8/32" in result["commands"]["nftables"]
    assert "iptables -D INPUT" in result["rollback"]["iptables"]


def test_real_adapter_is_flagged_off_by_default(monkeypatch):
    monkeypatch.delenv("AEGISMESH_REAL_RESPONSE_ENABLED", raising=False)
    monkeypatch.delenv("AEGISMESH_REAL_RESPONSE_TENANTS", raising=False)
    adapter = RealAdapter()

    try:
        adapter.execute({"action_id": 1, "tenant_id": "default", "target": "8.8.8.8"})
    except PermissionError as exc:
        assert "disabled" in str(exc)
    else:
        raise AssertionError("real adapter must not execute with flag off")


def test_dry_run_refuses_command_injection_targets():
    adapter = DryRunCommandAdapter()
    for target in ("1.2.3.4; rm -rf /", "1.2.3.4 -j ACCEPT"):
        try:
            adapter.dry_run({"action_id": 9, "target": target, "ttl_seconds": 60})
        except ValueError as exc:
            assert "valid IP address" in str(exc)
        else:
            raise AssertionError(f"unsafe target accepted: {target}")


def test_real_adapter_refuses_allowlist_and_cidr_mismatch(monkeypatch):
    monkeypatch.setenv("AEGISMESH_REAL_RESPONSE_ENABLED", "true")
    monkeypatch.setenv(
        "AEGISMESH_REAL_RESPONSE_TENANTS",
        '{"acme":{"enabled":true,"allowed_cidrs":["10.0.0.0/8"]}}',
    )
    adapter = RealAdapter()

    try:
        adapter.execute({
            "action_id": 12,
            "tenant_id": "acme",
            "target": "8.8.8.8",
        })
    except PermissionError as exc:
        assert "allowlist" in str(exc)
    else:
        raise AssertionError("CIDR allowlist must refuse public target outside tenant range")