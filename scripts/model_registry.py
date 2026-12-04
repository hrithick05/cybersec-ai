"""CLI for the model registry (Phase 4).

Commands:
  register <version_dir> [--no-activate]   verify + register + promote
  rollback --reason "..."                  restore previous version
  status                                   print registry status
  auto-rollback-check                      dry-run trigger evaluation
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector import registry  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    reg = sub.add_parser("register")
    reg.add_argument("version_dir", type=Path)
    reg.add_argument("--metrics", type=Path, default=None)
    reg.add_argument("--no-activate", action="store_true")

    rb = sub.add_parser("rollback")
    rb.add_argument("--reason", required=True)

    sub.add_parser("status")
    sub.add_parser("auto-rollback-check")

    args = parser.parse_args(argv)
    if args.command == "register":
        entry = registry.register_version(
            args.version_dir,
            metrics_path=args.metrics,
            activate=not args.no_activate,
        )
        print(json.dumps(entry, indent=2))
    elif args.command == "rollback":
        record = registry.rollback(reason=args.reason)
        print(json.dumps(record, indent=2) if record else "no previous version")
        return 0 if record else 1
    elif args.command == "status":
        print(json.dumps(registry.status(), indent=2))
    elif args.command == "auto-rollback-check":
        # Real deployments call maybe_auto_rollback from the health loop with
        # live drift_level/health_ok; this command documents the contract.
        print(json.dumps({
            "contract": "maybe_auto_rollback(drift_level, health_ok, enabled)",
            "triggers": ["critical_drift", "health_check_failed"],
            "status": registry.status(),
        }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
