# AegisMesh

AegisMesh is an offline-first cybersecurity defence platform for synthetic telemetry, multi-layer detection, incident investigation, and simulated response approval.

## Quick start

```powershell
python -m pip install -r ai-service/requirements.txt
python scripts/verify.py
PYTHONPATH=ai-service python -m simulation.demo
```

For containers:

```powershell
docker compose --profile demo up --build
```

Train on supplied CICIDS CSV files:

```powershell
python -m pip install -r ai-service/requirements.txt
$env:PYTHONPATH = "ai-service"
python -m detector.train --smoke
python -m detector.train
```

The smoke run validates the pipeline on a deterministic 2% sample. The full nested leave-one-day-out evaluation caches cleaned data, resumes completed outer days by default, and writes per-day checkpoints under `results/` and final metrics to `models/metrics.json`. Use `--days Wednesday Friday` to select days or `--force` to rerun them. Cross-day results are reported per day; incomplete runs are not averaged.
Headline result (TrafficLabelling, 50k/100k caps, past-only 60-second per-source window features shared between training and `detector_service.py`): controlled ablation gives 62.61% mean cross-day recall at 0.22% FPR with window features vs 26.90% / 4.39% without; a ratios-only variant bounds the absolute-count shortcut at 55.85% recall. Flow rules are calibrated to ≤1% training-fold FPR and hybrid-OR is excluded from the headline (7.68% mean FPR); unseen families route to `UNKNOWN_ANOMALY` via a leave-one-family-out calibrated confidence threshold. Details in [docs/evaluation.md](docs/evaluation.md).
Evaluation reports keep three questions separate ([full results](docs/evaluation.md)): A1 is seen-family cross-day detection (Wednesday-to-Friday and Friday-to-Wednesday), A2 measures cross-day detection and `UNKNOWN_ANOMALY` routing for families absent from training, and B is burst-grouped within-day detection with a five-minute time gap, explicitly labeled “in-distribution detection, not cross-day generalisation.” B is not evidence of cross-day generalization, and A1/A2 results are not pooled with it.
The running API supports `POST /predict` with a JSON event whose `features` object contains CICIDS column names and numeric values; incomplete feature vectors are rejected.

## Safety

All response actions are simulated. The platform has no real firewall, host isolation, or shell execution adapter.

## Demo API

With the AI service running:

- `GET /health`
- `POST /investigate?threat_class=brute_force&seed=42`
- `GET /metrics`
