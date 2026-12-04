from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ["PYTHONPATH"] = str(ROOT / "ai-service")


def run(command: list[str]) -> None:
    result = subprocess.run(command, cwd=ROOT, env=os.environ.copy())
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == "__main__":
    run([sys.executable, "-m", "pytest", "ai-service/tests", "-q"])
    run([sys.executable, "-m", "simulation.coverage"])
    print("AegisMesh verification passed")
