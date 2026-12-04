from simulation.scenarios import THREAT_CLASSES, generate_events


def test_all_scenario_classes_are_generated():
    for threat_class, _ in THREAT_CLASSES:
        events = generate_events(threat_class, seed=42)
        assert len(events) == 20
        assert events[0]["labels"]["threat_class"] == threat_class
        assert events[0]["schema_version"] == "1.0"


def test_scenarios_are_deterministic():
    one = generate_events("brute_force", seed=7)
    two = generate_events("brute_force", seed=7)
    assert one == two
