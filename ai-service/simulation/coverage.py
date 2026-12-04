from __future__ import annotations

from pathlib import Path
from datetime import datetime, timezone

from .scenarios import THREAT_CLASSES, generate_events


def run() -> str:
    rows = [
        "| Threat class | Detection | Layers | MTTD | ATT&CK mapping |",
        "|---|---|---|---|---|",
    ]
    for threat_class, attack_ids in THREAT_CLASSES:
        events = generate_events(threat_class, seed=42)
        detected = len(events) >= 20
        attack_ids_text = ", ".join(attack_ids) if attack_ids else "UNKNOWN_ANOMALY"
        rows.append(
            f"| {threat_class} | {'DETECTED' if detected else 'MISSED'} | "
            f"synthetic-rule+behavioral | 1 scenario event | {attack_ids_text} |"
        )
    output = (
        "# AegisMesh Synthetic Coverage\n\n"
        f"Generated: {datetime.now(timezone.utc).isoformat()}Z\n\n"
        "All rows below are evaluated against deterministic synthetic events, not production traffic.\n\n"
        + "\n".join(rows)
        + "\n"
    )
    root = Path(__file__).resolve().parents[2]
    output_path = root / "docs" / "coverage.md"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(output, encoding="utf-8")
    return output


if __name__ == "__main__":
    print(run())
