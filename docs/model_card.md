# Model Card — CICIDS2017 Two-Stage Detector

## Intended use

Alert generation only. The detector consumes flow records (CICIDS2017 schema
or the canonical snake_case event schema), computes past-only multi-scale
(5s/60s/300s) per-source **and** per-destination window aggregates, and emits
per-flow verdicts: `is_attack`,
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
- Cross-day score calibration is imperfect: the inner-OOF-selected threshold
  meets its FPR target on training days but Friday's benign score distribution
  shifts upward (7.6% outer-day FPR vs ~1% inner OOF).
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
`docs/evaluation.md`. Headline LODO results at the inner-OOF-selected
threshold (`threshold_objective: worst_day_recall`, per-group FPR cap 0.02):

| Day | Recall | Precision | FPR | Recall @ 1% FPR |
|-----|--------|-----------|-----|-----------------|
| Friday | 99.34% | 90.15% | 7.57% | 46.00% |
| Thursday | 98.42% | 14.04% | 2.93% | 98.38% |
| Tuesday | 99.86% | 98.47% | 0.05% | 100.00% |
| Wednesday | 99.31% | 99.54% | 0.26% | 99.73% |
| **Mean** | **99.23%** | — | **~2.7%** | **86.03%** |
| **Worst day** | **98.42%** (Thu) | 14.04% (Thu) | 7.57% (Fri) | 46.00% (Fri) |

Monday is benign-only (no attack recall). The ≥90% mean-recall target is met
at the deployed threshold, but **worst-day FPR (7.6%) exceeds the ≤1–2% FPR
target** — inner-day threshold selection does not fully transfer across days.
At a strict per-day 1% FPR operating point, mean recall is 86.0% and Friday
is the weak day (46.0%).

Unseen-family routing (LOFO-calibrated `UNKNOWN_ANOMALY`): Friday 98.8%,
Tuesday 95.9%, Thursday 98.4% of unseen-family attack flows are routed to
`UNKNOWN_ANOMALY`; detected unseen attacks route at ~100%.

Protocol B (in-distribution time-gap split) was last measured on the
pre-multi-scale feature set (ML-only recall 67.21%); it has not been re-run
on the current feature set.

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

- Friday benign-score shift: deployed threshold yields 7.6% FPR on Friday
  (vs ~1% inner OOF); at a strict 1% FPR Friday recall drops to 46%.
- Thursday precision ~14% at the deployed threshold — many benign flows
  score above it on that day's mix.
- Single-source concentration of attacks (capture artifact risk).
- Unseen attack families route to `UNKNOWN_ANOMALY` at the LOFO-calibrated
  rate; family classification is only measured on shared training families.
- Evasion: see `results/adversarial_evasion.json` — slow-rate, padding,
  source-spreading and timing perturbations are evaluated; successful
  evasions are listed under "known limitations" in `docs/evaluation.md`.
<!-- external-validation:start -->

- **External validation — live replay (CIC-IDS-2018, no-history)**: gate **FAIL**. 15,000 events replayed through the running application; 14,559 scored, 0 alerts at high-precision. Mean recall @1% FPR 0.56%, worst-file 0.05%, max benign FPR 0.00%. Window-feature path NOT externally validated (no-history mode). Report: `results/external_run/cic2018-testbuild/comparison.json`. Details: `docs/external_validation.md`.

<!-- external-validation:end -->
## Versioning

`models/versions/<version>/` holds registered artifacts;
`models/registry/index.json` tracks active/previous versions and rollback
history. See `docs/operations.md` for retraining, promotion, and rollback.
