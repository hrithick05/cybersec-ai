from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ["PYTHONPATH"] = str(ROOT / "ai-service")


def run(command: list[str]) -> None:
    result = subprocess.run(
        command, cwd=ROOT, env=os.environ.copy(), check=False
    )
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == "__main__":
    run([sys.executable, "-m", "pytest", "ai-service/tests", "-q"])
    # Doc-vs-JSON consistency gate: fails if docs/evaluation.md drifts from
    # the JSON artifacts it is generated from.
    run([sys.executable, "scripts/render_eval.py", "--check"])
    # Artifact integrity gate: verifies the deployed bundle's manifest and
    # SHA-256 when the model artifact is present in the checkout.
    artifact_check = (
        "import sys\n"
        "sys.path.insert(0, 'ai-service')\n"
        "from pathlib import Path\n"
        "from detector import artifacts\n"
        "p = Path('models/detector.joblib')\n"
        "if p.exists():\n"
        "    artifacts.verify_artifact(p)\n"
    )
    run([sys.executable, "-c", artifact_check])
    run([sys.executable, "-m", "simulation.coverage"])
    print("AegisMesh verification passed")
