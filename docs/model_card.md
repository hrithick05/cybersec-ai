# Model Card — CICIDS2017 Two-Stage Detector

## Intended use

Alert generation only. The detector consumes flow records (CICIDS2017 schema
or the canonical snake_case event schema), computes past-only 60-second
per-source window aggregates, and emits per-flow verdicts: `is_attack`,
`attack_probability`, `attack_family` / `UNKNOWN_ANOMALY`, and named operating
points (`high_precision`, `high_recall`). It never executes actions; all
response decisions are gated downstream by `agents/safety.py` (action
whitelist, protected-IP list, human-approval tiers).

## Data and its flaws

- Source: CICIDS2017 `TrafficLabelling` CSVs (five capture days).
- **Development benchmark, not pristine validation**: all five days were seen
  during development. Leave-one-day-out (LODO) numbers measure cross-day
  generalization within this corpus only.
- Attack traffic is concentrated in single source IPs (~99% of Friday attack
  flows share one source), so per-source count/window features may encode
  capture artifacts rather than attack behavior.
- Tuesday brute-force recall is near zero (1.10%) — the pipeline does not
  detect that family cross-day.
- No external dataset validation has been performed (see below).

## Architecture

1. Preprocessor (imputer/scaler/feature selector) fit on training folds only.
2. Binary attack/benign model (inner day-grouped CV selects the family;
   calibrated probabilities).
3. Family classifier + LOFO-calibrated family-confidence routing
   (`lofo_family_confidence_v1`): low family confidence → `UNKNOWN_ANOMALY`.
4. Isolation-forest score is computed for diagnostics only.

## Measured results (development benchmark)

Regenerate from `models/metrics.json`; the rendered tables live in
`docs/evaluation.md`. Headline LODO means at the training-fold threshold:

| Day | Recall | Precision | FPR |
|-----|--------|-----------|-----|
| Friday | 91.76% | 99.69% | 0.196% |
| Thursday | 69.90% | 42.63% | 0.457% |
| Tuesday | 1.10% | 31.73% | 0.076% |
| Wednesday | 87.68% | 99.72% | 0.139% |
| **Mean** | **62.61%** | — | **0.217%** |

Protocol B (in-distribution time-gap split): ML-only recall 67.21%,
rules-only 19.44%, hybrid OR 67.34%. These are not comparable to LODO.

## Operating points

Two named thresholds are stored in the model bundle and manifest, chosen on
inner day-grouped CV out-of-fold scores only. Measured inner-OOF recall/FPR
for each is recorded in `models/metrics.json` → `deployment_model`.

## Serving safety

- Artifacts load only through SHA-256 manifest verification; mismatches
  refuse to load.
- Model load/inference failure → degraded mode serving calibrated flow rules
  (`flow_rules.joblib`), never silence, never automatic blocking.
- Malformed/poison events → JSONL dead-letter queue; consumer never blocks.
- Streaming window store is bounded (`max_sources`, TTL eviction) and rejects
  out-of-order per-source timestamps.
- Drift monitor (PSI per feature + score) runs label-free on a rolling
  window; thresholds are calibrated from observed day-to-day PSI.

## Known failures and limitations

- Tuesday brute force: ~1% cross-day recall.
- Thursday precision ~43% — high false-alarm rate on that day's mix.
- Single-source concentration of attacks (capture artifact risk).
- Unseen attack families route to `UNKNOWN_ANOMALY` at the LOFO-calibrated
  rate; family classification is only measured on shared training families.
- Evasion: see `results/adversarial_evasion.json` — slow-rate, padding,
  source-spreading and timing perturbations are evaluated; successful
  evasions are listed under "known limitations" in `docs/evaluation.md`.
- **Not externally validated**: no UNSW-NB15 or other external dataset has
  been evaluated. To run external validation, place a compatible CSV set
  under `data/<dataset>/` exposing the same TrafficLabelling schema and run
  the frozen deployment model through `Detector.predict`; report the score
  drop in `docs/evaluation.md`.

## Versioning

`models/versions/<version>/` holds registered artifacts;
`models/registry/index.json` tracks active/previous versions and rollback
history. See `docs/operations.md` for retraining, promotion, and rollback.
