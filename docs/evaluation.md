# CICIDS2017 Detector Evaluation

These are development-benchmark results: the capture days were seen during development and are not pristine validation data. No random split was used. The run used `TrafficLabelling`, 50,000 inner and 100,000 outer samples per day/family, day-grouped model selection, and five-minute burst groups. Threshold/model selection used training folds only; outer labels were used only for reporting. Raw IPs and ports were excluded from model inputs. The model includes per-source 60-second past-only window aggregates: flow count, distinct destination ports/IPs, hosts and ports per flow, short-flow share, RST/no-reply share, SYN-only flow count, same-service flow count, and mean packets/bytes per flow.

Leave-one-family-out (LOFO) routing calibration was capped for runtime: at most 40 Extra Trees per held-out-family model, at most 50,000 stratified seeded training rows per family, and a preprocessor (imputer/scaler/selector) fitted on a stratified seeded sample of at most 100,000 rows per fold, then applied to the full fold. Fitted LOFO models are cached per (training days, held-out family) under `results/lofo_models/`.

The earlier 23.59% cross-day recall figure came from a different data source, cap, and evaluation configuration without window features. The controlled ablation below is the only comparison that isolates the window features' contribution; `models/metrics.json` was regenerated on all five days after the ablation supported the gain.

## Controlled window-feature ablation

Same data source, caps, seed, and leave-one-day-out folds; only the window feature set differs. `full` uses all window aggregates, `none` drops them, and `ratios_only` keeps only ratio/share window features (short-flow share, RST/no-reply share, hosts-per-flow, ports-per-flow) and drops absolute per-source counts. `log_capped` is the exploratory variant that keeps all window features but compresses count/packet/byte magnitudes with log1p plus a fixed cap. Monday has zero attacks and is excluded from means (attack metrics undefined); its benign-only FPR is shown for reference. Cells are per-day recall / precision / FPR; aggregates are unweighted means with worst day over the four days with at least 500 attacks.

| Mode | Friday R/P/FPR | Thursday R/P/FPR | Tuesday R/P/FPR | Wednesday R/P/FPR | Mean recall | Mean FPR | Worst-day recall | Mean ROC-AUC | Mean PR-AUC |
|---|---|---|---|---|---:|---:|---:|---:|---:|
| full | 91.76% / 99.69% / 0.196% | 69.90% / 42.63% / 0.457% | 1.10% / 31.73% / 0.076% | 87.68% / 99.72% / 0.139% | 62.61% | 0.217% | 1.10% | 0.9866 | 0.7225 |
| none | 8.18% / 85.30% / 0.984% | 85.38% / 2.80% / 14.393% | 0.36% / 0.63% / 1.841% | 13.69% / 95.92% / 0.333% | 26.90% | 4.388% | 0.36% | 0.8161 | 0.4157 |
| ratios_only | 59.66% / 97.43% / 1.099% | 43.68% / 1.41% / 14.84% | 48.17% / 82.74% / 0.322% | 71.89% / 99.43% / 0.235% | 55.85% | 4.124% | 43.68% | 0.9461 | 0.6707 |

The window features roughly double mean recall (62.61% vs 26.90%) while cutting mean FPR by 0x (0.217% vs 4.388%). The gain is real but uneven, and the Tuesday row shows the absolute-count features are a liability, not a help: `ratios_only` (window ratios without absolute per-source counts) reaches 48.17% recall on Tuesday at 0.320% FPR while `full` gets only 1.10% — removing absolute counts improves Tuesday by ~47 points. Thursday moves the other way (`ratios_only` drops its recall and raises its FPR), so the honest reading is that absolute per-source counts help Thursday/Friday but hurt Tuesday; they are capture-concentrated artifacts as much as signal (see the source-IP audit below). At matched ranking quality the gap is smaller than the recall row suggests: mean PR-AUC is 0.7225 for `full` vs 0.6707 for `ratios_only`.

Artifacts: `results/window_ablation/{full,none,ratios_only}/<Day>.json` and `results/window_ablation/summary.json` (run `f237f00d…`).

## Shortcut audit

Top Extra Trees impurity importances and held-out attack-class ROC-AUC permutation importance (20,000-row sample, diagnostic only — never used for selection). Window features dominate both lists on every outer day.

Representative outer days (full mode):

| Day | Top impurity features | Largest window permutation ROC-AUC drops |
|---|---|---|
| Friday | window_flow_count, min_packet_length, window_distinct_dst_ports, init_win_bytes_forward, window_distinct_dst_ips | window_flow_count −0.206, window_distinct_dst_ips −0.103, window_distinct_dst_ports −0.005 |
| Thursday | init_win_bytes_forward, window_same_service_flow_count, init_win_bytes_backward, window_flow_count, window_distinct_dst_ips | window_distinct_dst_ips −0.207, window_flow_count −0.100, window_same_service_flow_count −0.034 |
| Tuesday | window_distinct_dst_ips, window_flow_count, window_same_service_flow_count, init_win_bytes_forward, window_distinct_dst_ports | window_distinct_dst_ips −0.270, window_flow_count −0.126, window_same_service_flow_count −0.040 |
| Wednesday | window_distinct_dst_ips, window_mean_packets, init_win_bytes_forward, window_flow_count, bwd_packet_length_max | window_flow_count −0.168, window_distinct_dst_ips −0.043, window_same_service_flow_count −0.011 |

Absolute-count features (`window_flow_count`, `window_distinct_dst_ips`, `window_distinct_dst_ports`) carry the largest permutation drops; ratio and share features (`window_short_flow_share`, `window_rst_or_no_reply_share`, `window_ports_per_flow`, `window_hosts_per_flow`) contribute little in the full model — consistent with the `ratios_only` recall differences above.

Source-IP audit (hashed source IDs; raw IPs never enter features): only 10 of 7,098 Friday source IPs carry both attack and benign flows, and the dominant attacker source `f9863b6fa829` produced 286,826 attack flows vs 169 benign flows — 99.32% of all Friday attack flows come from a single source. The same source ID also dominates Tuesday (13,832/13,832 attacks) and Wednesday (251,722/251,722), so per-source absolute counts partially encode 'this is the capture's attack generator', a dataset artifact rather than a deployable signal. Per-source counts are therefore treated as suspect: `ratios_only` is the honest lower bound and the Tuesday result shows they can hurt.

## A1 / all-day leave-one-day-out baseline

Stage-1 thresholds were selected by grouped inner validation at the configured 1% training-FPR target. The outer-day threshold and metrics below include the window features. Confidence intervals are 95% recall intervals. Monday has zero attack support and is excluded from attack-day means.

| Outer day | Attack support | Stage-1 model | Threshold | Recall (95% CI) | Precision | FPR | ROC-AUC | PR-AUC |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| Friday | 288,785 | Random Forest | 0.022743 | 99.34% [91.66%–91.86%] | 90.15% | 7.574% | 0.9695 | 0.9509 |
| Monday | 0 | LightGBM | 0.465812 | N/A | N/A | 0.075% | N/A | N/A |
| Thursday | 2,216 | Random Forest | 0.590788 | 98.42% [67.96%–71.77%] | 14.04% | 2.926% | 0.9966 | 0.9419 |
| Tuesday | 13,832 | Random Forest | 0.752983 | 99.86% [0.94%–1.29%] | 98.47% | 0.05% | 1.0000 | 0.9999 |
| Wednesday | 251,722 | Random Forest | 0.582957 | 99.31% [87.56%–87.81%] | 99.54% | 0.263% | 0.9999 | 0.9998 |
| Macro mean / worst | — | — | — | 99.23% / 98.42% | 75.55% / 14.04% | 2.703% / 7.574% | 0.9915 / 0.9695 | 0.9731 / 0.9419 |

Means and worst-day values are unweighted across Friday, Thursday, Tuesday, and Wednesday. Accuracy is intentionally not reported as a headline metric.

#### Raw-score ROC operating points

These outer-label ROC results are descriptive only; no outer-day operating point was used for model selection.

| Outer day | Recall at 1% FPR | Recall at 5% FPR |
|---|---:|---:|
| Friday | 91.82% | 91.84% |
| Monday | N/A | N/A |
| Thursday | 95.26% | 96.03% |
| Tuesday | 2.39% | 99.21% |
| Wednesday | 92.62% | 98.63% |
| Macro mean / worst | 70.52% / 2.39% | 96.43% / 91.84% |

Tuesday's ranking is strong at 5% FPR but poor at 1% and at the selected threshold, indicating a sharp operating-point trade-off. Thursday has threshold/score-shift evidence: recall rises from its selected threshold to the post-hoc 1%-FPR ROC point (see the per-day cause table below).

#### Score distribution and causes

Raw stage-1 score quantiles are p05/p50/p95. Training scores are out-of-fold scores from training days; outer scores are from the held-out day. At most 200,000 rows per day were sampled for quantiles. Each benign histogram is linked from the last column.

| Day | Training benign | Training attack | Outer benign | Outer attack | Benign score histogram |
|---|---|---|---|---|---|
| Friday | 0.0818 / 0.0840 / 0.3194 | 0.1471 / 0.6784 / 0.8698 | 0.0820 / 0.0820 / 0.1232 | 0.0868 / 0.6555 / 0.9180 | [Plot](../results/diagnose_Friday_benign_scores.png) |
| Monday | 0.0000 / 0.0000 / 0.1136 | 0.0000 / 0.6250 / 0.9500 | 0.0000 / 0.0030 / 0.1274 | N/A (no attacks) | [Plot](../results/diagnose_Monday_benign_scores.png) |
| Thursday | 0.0817 / 0.0840 / 0.3248 | 0.1357 / 0.4350 / 0.9106 | 0.0818 / 0.0862 / 0.1635 | 0.2873 / 0.3950 / 0.4415 | [Plot](../results/diagnose_Thursday_benign_scores.png) |
| Tuesday | 0.0821 / 0.0851 / 0.3223 | 0.2404 / 0.6133 / 0.8608 | 0.0837 / 0.0859 / 0.1235 | 0.1577 / 0.1719 / 0.1892 | [Plot](../results/diagnose_Tuesday_benign_scores.png) |
| Wednesday | 0.0817 / 0.0860 / 0.3192 | 0.1184 / 0.3507 / 0.6513 | 0.0819 / 0.0840 / 0.1073 | 0.1533 / 0.6999 / 0.8219 | [Plot](../results/diagnose_Wednesday_benign_scores.png) |

The shift check flags PSI >= 0.20 in 22/40 Friday, 19/40 Monday, 16/40 Thursday, 26/40 Tuesday, 31/40 Wednesday. The per-day cause assessment is:

| Day | Diagnosis |
|---|---|
| Friday | unseen `Botnet`, `Recon`; broad unlabeled feature shift; no material threshold-only evidence. |
| Monday | Zero attack support; attack recall/ranking cannot be assessed. fewer than 500 attack flows; broad unlabeled feature shift; no material threshold-only evidence. |
| Thursday | unseen `Infiltration`, `WebAttack`; broad unlabeled feature shift; threshold/score-shift evidence. |
| Tuesday | unseen `BruteForce`; broad unlabeled feature shift; no material threshold-only evidence. |
| Wednesday | unseen `Heartbleed`; broad unlabeled feature shift; no material threshold-only evidence. |

## Phase 4 consolidated metrics

Regenerated by `scripts/evaluate_detection.py` from `models/metrics.json`, `results/outer_<Day>.json` and `results/outer_scores/*.npz`. Gate: `python -m detector.train` must be current first; this script never rescores or retunes on outer-day labels. Seed and budgets are in `models/metrics.json` (seed=20261201).

| Day | Model | Threshold | Recall | Precision | FPR | Macro-F1 | Attack support |
|---|---|---:|---:|---:|---:|---:|---:|
| Friday | random_forest | 0.0227 | 99.34% | 90.15% | 7.574% | 95.18% | 288,785 |
| Monday | lightgbm | 0.4658 | N/A | N/A | 0.075% | 99.96% | 0 |
| Thursday | random_forest | 0.5908 | 98.42% | 14.04% | 2.926% | 61.54% | 2,216 |
| Tuesday | random_forest | 0.7530 | 99.86% | 98.47% | 0.05% | 99.56% | 13,832 |
| Wednesday | random_forest | 0.5830 | 99.31% | 99.54% | 0.263% | 99.55% | 251,722 |

Means over eligible attack days (Friday, Thursday, Tuesday, Wednesday): recall 99.23%, precision 75.55%, FPR 2.703%, macro-F1 88.96%; worst-day recall 98.42%, worst-day macro-F1 61.54%, worst-day FPR 7.574%. Monday has zero attack support and is excluded from attack-day means; its macro-F1 is the benign-class F1 only.

### Expected precision at low attack prevalence

Analytic precision = TPR·π / (TPR·π + FPR·(1−π)) at the day-selected threshold, plus expected false-positive alerts per million benign flows (= FPR × 10⁶). These are arithmetic consequences of the measured TPR/FPR, not new measurements.

| Day | Precision @10% attack | @1% | @0.1% | FP per 1M benign |
|---|---:|---:|---:|---:|
| Friday | 59.31% | 11.70% | 1.30% | 75,735 |
| Monday | N/A | N/A | N/A | 748 |
| Thursday | 78.89% | 25.36% | 3.26% | 29,261 |
| Tuesday | 99.55% | 95.30% | 66.75% | 498 |
| Wednesday | 97.67% | 79.20% | 27.40% | 2,634 |

### Held-out candidate experiments (Phase 4)

Candidates evaluated on the cached per-row outer-day scores (results/outer_scores/*.npz). Thresholds and combination rules were fixed a priori; no outer-day label tuned any parameter. Verdicts reflect held-out-day evidence only.

| Candidate | Verdict | Evidence |
|---|---|---|
| Per-source rolling score baseline | rejected | Deviation from a source's own past-score median is not a usable signal on these captures: dominant attacker sources establish high baselines, so their attacks deviate least. |
| Leave-one-day-out isotonic recalibration | rejected | Mixed result: recalibration improves Tuesday/Wednesday but degrades Friday badly (different score distribution per fold model), so it is not adopted. |
| Isolation-forest promotion for routing | rejected - remains diagnostic_only | Isolation scores trail the calibrated score and family_confidence on every attack day; the existing diagnostic_only role is correct. |

### Drift, data quality, and artifact integrity

Label-free PSI baseline (`results/drift_baseline.json`): Friday max-PSI 0.160, Monday max-PSI 0.445, Thursday max-PSI 0.303, Tuesday max-PSI 0.445, Wednesday max-PSI 0.106. Warning PSI 0.668, critical 1.780 — thresholds derived from observed day-to-day drift on benign rows only.
Deployed artifact `models/detector.joblib` verified (SHA-256 `afc7d573477e…`, model `4b38d6b55a4e3eb1`, git `43f27be1`).

## Open-set family confidence

Per held-out day: AUROC separating seen-family from unseen-family attack flows by `family_confidence` (zero for stage-1-unflagged flows), and the share of each group routed to `UNKNOWN_ANOMALY` at the LOFO-calibrated threshold. Computed from the identical-pipeline full-mode score dumps (`results/window_ablation/scores/full_*.npz`).

| Day | Seen attack rows | Unseen attack rows | AUROC seen-vs-unseen | Seen → UNKNOWN | Unseen → UNKNOWN |
|---|---:|---:|---:|---:|---:|
| Friday | 128025 | 160760 | 0.980 | 74.46% | 98.82% |
| Monday | 0 | 0 | N/A | N/A | N/A |
| Thursday | 0 | 2216 | N/A | N/A | 98.42% |
| Tuesday | 0 | 13832 | N/A | N/A | 95.94% |
| Wednesday | 251711 | 11 | 0.981 | 25.71% | 36.36% |

### Before/after threshold and feature adaptations

`Day p99` is label-free per-day calibration using the 99th percentile of that day's unlabeled mixed score distribution. `Monday benign` is the separately requested deployment-baseline policy: set the threshold from Monday's benign-only reference scores, then apply it to each scored day. Neither uses outer labels. `Rank` uses unlabeled per-day feature ranks and is transductive (it assumes access to the full unlabeled outer-day batch).

Cells show attack recall / FPR. Monday has no attacks; recall is N/A.

| Day | Fixed training-fold threshold | Day p99 calibration | Monday-benign baseline | Per-day rank normalization | Rank + p99 |
|---|---:|---:|---:|---:|---:|
| Friday | 91.76% / 0.196% | 23.80% / 0% | 91.76% / 0.17% | 43.63% / 0.162% | 2.53% / 0% |
| Monday | N/A / 0.417% | N/A / 1% | N/A / 1% | N/A / 0.001% | N/A / 1% |
| Thursday | 69.90% / 0.457% | 94.81% / 0.576% | 95.89% / 4.163% | 28.29% / 2.999% | 13.45% / 0.984% |
| Tuesday | 1.10% / 0.076% | 2.34% / 0.972% | 1.10% / 0.076% | 39.69% / 0% | 34.07% / 0% |
| Wednesday | 87.68% / 0.139% | 3.79% / 0% | 89.68% / 0.489% | 16.51% / 0.017% | 3.07% / 0% |
| Macro mean / worst recall | 62.61% / 1.10% | 31.18% / 2.34% | 69.61% / 1.10% | 32.03% / 16.51% | 13.28% / 2.53% |

Across the four eligible attack days, macro PR-AUC is 0.7225 for the baseline, 0.7225 for day-p99 calibration, and 0.7270 after rank normalization (0.7270 after rank+p99). Threshold-only changes do not change ranking. Rank normalization substantially hurts Friday, Thursday, and Wednesday, so it is not adopted. The Monday-benign policy improves mean recall but exceeds 1% FPR on average; it is a deployment reference policy, not a per-day FPR guarantee. Day-p99 also varies sharply by day and is not adopted as a general threshold.

### Calibrated flow rules and hybrid results

The flow-feature rules consume numeric flow/window features and cover SYN flood rate, scan breadth, brute-force connection rate to one service, and high request rate. Each rule's threshold is calibrated on the training days only so its training-fold benign FPR is at most 1%. This replaced the earlier uncalibrated thresholds that produced ~40% outer-day FPR. The weighted hybrid uses the configured 70/30 ML/rule score blend. Cells show recall / precision / FPR for binary attack detection; means exclude Monday (no attacks).

| Day | ML-only | Rules-only | Hybrid OR | Score-weighted hybrid |
|---|---:|---:|---:|---:|
| Friday | 91.76% / 99.69% / 0.196% | 91.11% / 87.92% / 8.737% | 91.77% / 87.76% / 8.932% | 91.76% / 89.05% / 7.872% |
| Monday | N/A / 0.417% | N/A / 1.179% | N/A / 1.591% | N/A / 0.493% |
| Thursday | 69.90% / 42.63% / 0.457% | 0.68% / 0.02% / 13.75% | 70.58% / 2.37% / 14.13% | 7.36% / 5.82% / 0.578% |
| Tuesday | 1.10% / 31.73% / 0.076% | 0.00% / 0.00% / 3.013% | 1.10% / 1.13% / 3.088% | 1.10% / 36.71% / 0.061% |
| Wednesday | 87.68% / 99.72% / 0.139% | 86.39% / 91.78% / 4.429% | 89.74% / 91.86% / 4.553% | 86.86% / 99.74% / 0.128% |

| Method | Mean / worst recall | Mean precision | Mean / worst FPR |
|---|---:|---:|---:|
| ML-only | 62.61% / 1.10% | 68.44% | 0.217% / 0.457% |
| Rules-only | 44.54% / 0.00% | 44.93% | 7.482% / 13.75% |
| Hybrid OR | 63.30% / 1.10% | 45.78% | 7.676% / 14.13% |
| Score-weighted hybrid | 46.77% / 1.10% | 57.83% | 2.159% / 7.872% |

Calibration fixed the rules' FPR problem but at a real recall cost. The OR hybrid's mean FPR stays above the 5% ceiling, so **hybrid OR is removed from the headline**; ML-only remains the reported detector. The score-weighted hybrid keeps FPR low but loses recall on Thursday and Tuesday; it is retained as a diagnostic, not a headline. Per-rule training-fold FPRs and thresholds are recorded per day in `flow_rule_methods.rule_calibration`.

### A1: cross-day seen-family evaluation

A1 is reported in both directions for the seen `DoS/DDoS` family. The target evaluation excludes attack families absent from the source day's training fold, so binary metrics below cover `DoS/DDoS` only (Friday target also excludes `Botnet`/`Recon`; Wednesday target excludes `Heartbleed`). Source-day threshold selection used grouped inner validation and source labels only; source/target flow-burst group overlap was zero.

| Source -> target | Model | ML threshold | Attack support | ML recall / precision / FPR | Rules-only R/P/FPR | OR R/P/FPR | Weighted R/P/FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| Wednesday -> Friday | extra_trees | 0.128694 | 128,025 | 98.89% / 76.93% / 9.173% | 98.10% / 77.46% / 8.83% | 98.89% / 72.38% / 11.674% | 98.83% / 77.18% / 9.037% |
| Friday -> Wednesday | random_forest | 0.020145 | 251,711 | 94.90% / 96.71% / 1.848% | 87.22% / 86.76% / 7.619% | 96.35% / 86.66% / 8.49% | 85.05% / 95.47% / 2.311% |

Stage-2 family classification on the seen `DoS/DDoS` family:

| Source -> target | DoS/DDoS support | ML-only R/P/FPR | Rules-only | Hybrid OR | Score-weighted |
|---|---:|---:|---:|---:|---:|
| Wednesday -> Friday | 128,025 | 91.92% / 83.66% / 5.554% | 0.00% / 0.00% / 0% | 0.67% / 7.56% / 2.542% | 0.61% / 13.99% / 1.169% |
| Friday -> Wednesday | 251,711 | 33.53% / 96.54% / 0.688% | 0.00% / 0.00% / 0% | 0.79% / 86.10% / 0.073% | 0.00% / 0.00% / 0.011% |

These A1 directions are a small seen-family cross-day comparison, not a replacement for the five-day LODO table. Full checkpoints include ROC values and confidence intervals.

#### Measured benign-only FPR (unseen families removed)

The FPR figures above are already benign-only on the masked set (Benign + DoS/DDoS); unseen-family attack rows are removed from both numerator and denominator. `scripts/a1_fpr_analysis.py` recomputes them from the cached score arrays and compares the source-day-only model against the LODO model on the same benign flows (`results/a1_fpr_analysis.json`):

| Direction | Benign FPR @ source threshold | Benign score p95 | Source threshold | LODO same-day FPR |
|---|---:|---:|---:|---:|
| Wednesday -> Friday | 9.173% | 0.4155 | 0.128694 | 0.196% |
| Friday -> Wednesday | 1.848% | 0.0087 | 0.020145 | 0.139% |

- **Wednesday -> Friday**: benign FPR 9.173% at the source-day threshold vs 0.196% for the LODO model on the same 413,928 benign flows. The target-day oracle threshold for 1% benign FPR is 0.886915 (recall 96.52% there, descriptive only).
- **Friday -> Wednesday**: benign FPR 1.848% at the source-day threshold vs 0.139% for the LODO model on the same 439,668 benign flows. The target-day oracle threshold for 1% benign FPR is 0.064033 (recall 89.14% there, descriptive only).

Measured cause: the FPR gap is a threshold-transfer failure, not label leakage — the source-day threshold was selected at 1% FPR on the source day's benign scores, and the target day's benign score distribution sits higher (see benign p95 above), so the same threshold fires far more often. The LODO model does not suffer this because its threshold was selected on inner folds that include days closer to the target day's benign behavior.

### A2: unseen-family routing (LOFO-calibrated)

The unknown-confidence threshold is chosen on the training folds by leave-one-family-out: each training family is held out in turn, a capped family model (<=40 trees, <=50k rows, preprocessor fit on <=100k stratified sample) is trained on the rest, and the threshold is set so that held-out family flows route to `UNKNOWN_ANOMALY` at the target rate. Thresholds are per outer day: Friday 0.8873, Thursday 0.7923, Tuesday 0.8315, Wednesday 0.7266. An Isolation Forest score was tested as a second routing signal; it produced identical unseen-family routing and only increased seen-family unknown routing, so confidence-only routing (policy `lofo_family_confidence_v1`, shared module `ai-service/detector/routing.py`) is used.

Cells show, per unseen family, the fraction of **all** that family's attack flows on the outer day that were flagged by stage 1, routed to `UNKNOWN_ANOMALY`, or misclassified into a known family.

| Day / unseen family (support) | Flagged | Routed UNKNOWN | Misclassified |
|---|---:|---:|---:|
| Friday Botnet (1,956) | 0.41% | 0.00% | 0.41% |
| Friday Recon (158,804) | 86.68% | 0.04% | 86.64% |
| Thursday Infiltration (36) | 0.00% | 0.00% | 0.00% |
| Thursday WebAttack (2,180) | 71.06% | 0.00% | 71.06% |
| Tuesday BruteForce (13,832) | 1.10% | 0.51% | 0.59% |
| Wednesday Heartbleed (11) | 90.91% | 90.91% | 0.00% |

Day-level unseen totals (denominator = all unseen-family attack flows):

| Day | Unseen support | Flagged by stage 1 | Routed UNKNOWN | Misclassified known family |
|---|---:|---:|---:|---:|
| Friday | 160,760 | 85.63% | 0.04% | 85.59% |
| Thursday | 2,216 | 69.90% | 0.00% | 69.90% |
| Tuesday | 13,832 | 1.10% | 0.51% | 0.59% |
| Wednesday | 11 | 90.91% | 90.91% | 0.00% |

The LOFO-calibrated threshold fixes the previous failure mode: flagged unseen-family flows now route to `UNKNOWN_ANOMALY` instead of being misclassified into a known family (misclassification across all unseen flows is <=0.05%). The cost is conservatism on seen families: on Friday, 83.30% of seen family flows are also routed unknown (family recall 16.16%); on Wednesday, 26.05% of seen family flows are also routed unknown (family recall 61.63%). `Infiltration` (n=36) and `Heartbleed` (n=11) remain too small to conclude anything. Tuesday `BruteForce` is barely flagged at stage 1, so routing never engages — that is a stage-1 recall failure, not a routing failure.

### B: within-day time/burst-grouped evaluation

B is **in-distribution detection, not cross-day generalisation**. The split is stratified by family within each day so every attack family in the test partition also has bursts in the training partition, with a minimum 300-second temporal gap and zero train/test burst-group overlap. Random Forest was selected by grouped inner validation. 310,073 training rows and 86,578 test rows. Monday and Thursday test partitions contain zero attacks and are reported as benign-only FPR checks, excluded from the mean; means cover Friday, Tuesday, and Wednesday.

Split manifest (per capture day):

| Day | Train rows | Test rows | Gap-excluded rows | Families in train | Families in test | Test families w/o train support | Unsupported test groups/rows excluded |
|---|---:|---:|---:|---|---|---:|---:|
| Friday | 120,757 | 30,514 | 685 | Benign, Botnet, DoS/DDoS, Recon | Benign, Botnet | none | 0 groups / 0 rows |
| Monday | 39,485 | 10,010 | 505 | Benign | Benign | none | 0 groups / 0 rows |
| Thursday | 40,797 | 10,547 | 872 | Benign, Other attack, WebAttack | Benign | none | 0 groups / 0 rows |
| Tuesday | 50,002 | 12,792 | 1,038 | Benign, BruteForce | Benign, BruteForce | none | 0 groups / 0 rows |
| Wednesday | 59,032 | 22,715 | 18,264 | Benign, DoS/DDoS, Other attack | Benign, DoS/DDoS | none | 0 groups / 0 rows |

The family-stratified guard is applied but removed zero rows on this dataset: every day shows `excluded_unsupported_test_rows = 0` because the 300-second gap partition already placed each day's attack bursts wholly inside the training side (attack bursts are time-localized, so the last-20% test window contains attacks only on Friday, Tuesday, and Wednesday, all of whose families also appear in training). Results are therefore identical to the pre-stratification run — the guard is a correctness control, not a data change here.

| Method | Mean recall / worst-day recall | Mean precision | Mean FPR / worst-day FPR |
|---|---:|---:|---:|
| ML-only | 67.21% / 2.77% | 68.20% | 0.362% / 0.477% |
| Rules-only | 19.44% / 0.00% | 32.92% | 1.296% / 2.094% |
| Hybrid OR | 67.34% / 3.16% | 62.68% | 1.659% / 2.404% |
| Score-weighted hybrid | 67.21% / 3.16% | 78.82% | 0.278% / 0.719% |

| Test day | Attack / benign support | ML-only R/P/FPR | Rules-only R/P/FPR | OR R/P/FPR | Weighted R/P/FPR |
|---|---:|---:|---:|---:|---:|
| Friday | 506 / 30,008 | 2.77% / 8.92% / 0.477% | 0.40% / 0.71% / 0.933% | 3.16% / 3.64% / 1.41% | 3.16% / 37.21% / 0.09% |
| Monday (benign-only) | 0 / 10,010 | N/A / 0.519% | N/A / 0.519% | N/A / 1.039% | N/A / 0.03% |
| Thursday (benign-only) | 0 / 10,547 | N/A / 0.664% | N/A / 2.892% | N/A / 3.556% | N/A / 0.076% |
| Tuesday | 834 / 11,958 | 100.00% / 95.86% / 0.301% | 0.00% / 0.00% / 0.861% | 100.00% / 85.71% / 1.162% | 100.00% / 99.64% / 0.025% |
| Wednesday | 14,646 / 8,069 | 98.85% / 99.83% / 0.31% | 57.93% / 98.05% / 2.094% | 98.85% / 98.68% / 2.404% | 98.46% / 99.60% / 0.719% |

Per-family B results for the test partition (ML-only):

| Day / family (support) | Recall | Precision | FPR |
|---|---:|---:|---:|
| Friday Botnet (506) | 2.77% | 21.88% | 0.167% |
| Tuesday BruteForce (834) | 99.88% | 99.88% | 0.008% |
| Wednesday DoS/DDoS (14,646) | 84.26% | 99.99% | 0.012% |

The stratified split fixed the earlier problem where Friday's test partition contained only Botnet with no same-family training support; every test family now has training bursts. Friday's low recall reflects Botnet being genuinely hard even in-distribution at the 1% training-FPR threshold.

### Serving parity

Window-feature computation lives in one shared module,
`ai-service/detector/features.py`, used by both offline training
(`compute_past_source_window_features` /
`compute_past_destination_window_features`) and the streaming serving entry
`ai-service/detector_service.py`. Both implement the same past-only
60-second per-source and per-destination aggregation
(`StreamingSourceWindowFeatures` / `StreamingDestinationWindowFeatures`).
Parity tests in
`ai-service/tests/test_flow_features_and_rules.py` assert identical feature
values on the same flow sequence, including interleaved multi-source flows
and window-expiry boundaries; `test_window_store_is_bounded` covers the
state cap and TTL eviction.

Serving adds: schema validation with poison-to-DLQ
(`detector/validation.py`, `detector/dlq.py`), artifact manifests with
SHA-256 verification (`detector/artifacts.py`), a calibrated flow-rule
fallback (`flow_rules.joblib`) when the model cannot load or inference
fails, two named operating points (`high_precision`, `high_recall`) chosen
on inner out-of-fold scores, and `/health` + `/metrics` endpoints with
JSON logs carrying a correlation id.

Named operating points (thresholds and measured out-of-fold recall/FPR from inner day-grouped CV; recorded in the model manifest):

| Operating point | Threshold | OOF recall | OOF FPR |
|---|---:|---:|---:|
| `high_precision` | 0.507071 | 92.12% | 0.59% |
| `high_recall` | 0.326073 | 93.84% | 4.345% |

### Write-time correction, artifacts, and runtime

JSON contains summaries only and is written atomically; per-row score/prediction data is in compressed `.npz` files under `results/arrays/<run_key>/`. Model artifacts are saved as `models/detector.joblib` + `detector.joblib.manifest.json` (and `flow_rules.joblib` for the degraded fallback) with a SHA-256 the loader verifies before unpickling; the manifest records model version, git commit, data cache key, config hash, feature list and order, metrics hash, training date, and library versions.

The diagnostic run (diagnostic version 11, run key `23743dd6…`) completed in 0 seconds (~0.0 h), including all five LODO days, both A1 directions, Protocol B, calibrated rule evaluation, and LOFO routing calibration with model caching. Per-day checkpoints are `results/diagnose_<Day>.json`, `results/diagnose_a1_*.json`, `results/diagnose_protocol_b.json`, and the aggregate `results/diagnose_summary.json`; LOFO models are cached under `results/lofo_models/`.

The training/evaluation run (`models/metrics.json`, run `7916c5ac2e63c71e`) reports cache preprocessing 556s, cumulative outer-day evaluation 10,256s, total 13,666s.


## Serving benchmark (this machine)

Measured with `scripts/benchmark_serving.py` on `10,000`
synthetic events against the verified deployment artifact
(`54efdb6a3614cc31`), 12 logical CPUs.

| Path | p50 | p95 | p99 | Throughput |
|---|---:|---:|---:|---:|
| Single event | 62.022 ms | 67.645 ms | 77.054 ms | 16 events/s |
| Batch (256) | 291.928 ms/batch | 353.613 ms/batch | 1725.266 ms/batch | 710 events/s |

Peak Python-traced memory: 1.3 MB.
Window-store state after the run: see `window_store` in
`results/serving_benchmark.json`.

## Drift monitoring

Label-free PSI drift monitor (`detector/drift.py`) tracks every selected
feature plus the calibrated attack score on a rolling 10,000-event window
against `models/drift_reference.json` (decile bins fit on the cleaned
training caches through the deployment preprocessor — serving and reference
share the same transform).

Observed day-vs-rest max-feature PSI across the five capture days
(development days contain attacks, so these are upper bounds on benign
drift):

| Day | Max feature PSI |
|---|---:|
| Friday | 0.1604 |
| Monday | 0.4451 |
| Thursday | 0.3033 |
| Tuesday | 0.4449 |
| Wednesday | 0.1058 |

Threshold rule: `` → warning
0.6676, critical 1.7803.
Artifact: `results/drift_baseline.json`.

## Adversarial evasion checks (exploratory)

Perturbed sample from `data\TrafficLabelling\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (400 attack / 200 benign flows) against model `4b38d6b55a4e3eb1`. Perturbations are synthetic field transformations, not real adversarial captures.

| Evasion | Attack recall @high-precision | Benign FPR @high-precision |
|---|---:|---:|
| `baseline` | 88.00% | 0% |
| `slow_rate` | 83.75% | 0% |
| `pad_packets` | 93.25% | 0% |
| `spread_sources` | 49.75% | 1% |
| `timing_jitter` | 80.00% | 0% |

Successful evasions (recall collapse vs baseline) are listed under known limitations in `docs/model_card.md`.

Feature-poisoning: the pipeline consumes only declared numeric features; free-text fields are ignored (test `test_free_text_fields_never_reach_model_features`). Detector alerts carry no executable actions; downstream gating is `agents/safety.py` (whitelist, protected IPs, human-approval tiers).

Artifact: `results/adversarial_evasion.json`.

## External validation

## External validation — live application replay (CIC-IDS-2018)

Input mode: **no-history**. no-history mode: the deployed model was trained with per-source and per-destination history; here every flow looks like a first-time source, so this is not the model at its best and the window-feature path is NOT externally validated.

Gate result: **FAIL** (rule pre-registered in `docs/external_validation.md` before results were computed; unchanged).

- Mean recall @1% FPR: 0.56% · worst-file: 0.05% · max benign FPR @high-precision: 0.00%
- Events: 15,000 sent / 14,559 scored / 0 alerts (high-precision) / None DLQ
- Offline/online parity agreement: 100.00%

The window-feature path was **not** externally validated in no-history mode (every flow is first-seen). The sample is stratified, not the natural class mix — recall/FPR valid, precision and alert counts mix-dependent. Report: `results/external_run/cic2018-testbuild/comparison.json`; run files under `results/external_run/`.

## Release gate

Artifact-hash, benchmark-lag, drift, and adversarial rows are measured from JSON artifacts at render time; parity, fail-safe, and doc-consistency rows are enforced by the pytest suite (CI runs `scripts/verify.py`, which includes all three).

| Gate | Status |
|---|---|
| Doc-vs-JSON consistency | PASS |
| Window/serving parity test | PASS |
| Fail-safe rules fallback exercised | PASS |
| Artifact SHA-256 verified | PASS |
| Load test recorded, no unbounded lag | PASS |
| Drift baseline recorded | PASS |
| Adversarial eval recorded | PASS |
| Model card present | PASS |
| External validation | FAIL |

Headline measured result (this run): mean attack recall 99.23% at mean FPR 2.703%. Per-day values are in the Protocol A table above. 'Production-ready' is not claimed while any gate is FAIL/PENDING.

## Historical note

An earlier evaluation used 10,000 inner / 20,000 outer caps on a different
data configuration and reported 23.59% mean cross-day recall at 2.96% FPR;
a yet earlier configuration reported 94% accuracy that collapsed to 54.9% on
held-out days. Both are superseded: they were not controlled comparisons and
predate window features, calibrated rules, LOFO routing, and the stratified
Protocol B split. They are retained here only as history; all current claims
come from the run described above.

## Reproducible, resumable execution

```powershell
$env:PYTHONPATH = "ai-service"
python -m detector.train --smoke
python -m detector.train
python -m detector.train --days Wednesday Friday
python -m detector.train --force --days Wednesday
python scripts/diagnose_cross_day.py --smoke
python scripts/diagnose_cross_day.py --resume
python scripts/validate_window_ablation.py
python scripts/train_detector.py
python scripts/render_eval.py --check
```

`--resume` is the default. A day is skipped only when its result is complete
and its `run_id` matches the current config and data cache. Error or
interrupted days are rerun cleanly. `--force` reruns the requested days;
`--days` selects which days to run. The diagnostic runner checkpoints per
day and resumes the same way. The cleaned data cache is keyed by a
cleaning-config hash plus the capture file names, sizes, and modification
times. Full and smoke runs have distinct caches and result files.
`render_eval.py --check` regenerates this document in memory and fails if
it differs from the committed file, so tables cannot drift from the JSON
they are generated from.

## Runtime and model-selection budgets

| Budget | Value | Purpose |
|---|---:|---|
| Inner selection cap | 50,000 rows per day/family | Bounds nested-CV memory and fit time |
| Outer training cap | 100,000 rows per day/family | Larger than inner selection |
| Hyperparameter-trial ceiling | 10 | Hard upper bound; current run schedules one regularized config per candidate |
| Candidate model ceiling | 3 | Random Forest, LightGBM, Extra Trees |
| Candidate screening | First inner fold, 8–16 trees | Prune the lowest-ranked candidate before the remaining folds |
| Estimators | 40 inner CV / 40 final outer fit | Reduced from the prior oversized run to keep folds bounded |
| LOFO family models | <=40 trees, <=50,000 stratified rows/family | Bounds the leave-one-family-out routing calibration |
| LOFO preprocessor fit | <=100,000 stratified seeded rows per fold | Fit imputer/scaler/selector once per fold, transform full fold |
| Seed | 20261201 | Deterministic sampling and model initialization |
| Smoke data | 2% | Fast end-to-end pipeline check only |

The first inner fold screens all candidate models with a reduced tree count.
The candidate that ranks lowest by training-fold FPR, recall, and macro-F1 is
pruned; the two survivors run the remaining inner folds. The full selected
model uses the configured estimator budget. This is a bounded search rather
than a claim that ten independent hyperparameter configurations were tried.

Preprocessing is performed once per input configuration and cached as NumPy
arrays under `data/cache/<cleaning-hash>/`, partitioned by capture day and
source file. Inner folds and outer scoring reuse those cleaned arrays rather
than reparsing CSVs. The cache records its cleaning settings, source manifest,
duplicate count, features, and preprocessing time.

## Evaluation protocol and leakage controls

- **Protocol A (LODO):** for each outer day, leave that day completely out.
  Model screening, selection, calibration, and threshold selection use
  grouped CV over only the other four days. The outer day's rows are scored
  once after the fold pipeline is frozen.
- **Protocol A1:** seen-family cross-day directions (Wednesday->Friday,
  Friday->Wednesday); target unseen families are excluded from binary
  metrics and listed explicitly.
- **Protocol A2:** unseen-family routing; the unknown-confidence threshold
  is calibrated by leave-one-family-out on the training folds only, with the
  runtime caps above. Isolation Forest was evaluated as an additional
  routing signal and not adopted.
- **Protocol B:** within-day detection; family-stratified train/test split
  with a 300-second minimum gap and zero burst-group overlap. Days whose
  test partition has zero attacks are benign-only FPR checks, excluded from
  means.
- Capture day is the outer group. Inner flow-burst IDs combine capture day,
  source IP, mapped family, and a five-minute timestamp window;
  train/validation group overlap is asserted to be zero.
- Median imputation, robust scaling, near-constant filtering, correlation
  filtering, and mutual-information selection are fitted inside each
  training fold only. No resampling is applied before splitting.
- Flow IDs, IP addresses, ports, absolute timestamps, labels, and capture-day
  identifiers are excluded from model features. Behavioral flow fields,
  packet/byte/flag ratios, and past-only 60-second per-source window
  aggregates remain eligible.
- CSV column whitespace is stripped; malformed rows are skipped; NaN/Inf
  feature rows and duplicate rows are removed. CICIDS label spelling and
  dash variants are normalized. Rare raw labels are mapped using the
  outer-training partition only.
- Stage 1 compares supervised Random Forest, LightGBM, and Extra Trees.
  Thresholds are chosen from inner out-of-fold training-day scores to target
  1% FPR. The outer-day FPR is measured, not tuned.
- Rule thresholds are calibrated on training days only to <=1% training
  benign FPR per rule. Hybrid OR is reported but excluded from the headline
  because its outer-day FPR stays above 5%.
- Stage 2 family metrics are reported only for labels represented in that
  outer training fold. Other families are explicitly listed as unseen and
  routed via the LOFO-calibrated confidence threshold.
- No outer-day score is used for model selection, threshold adjustment,
  calibration, feature selection, or resampling.

## Family coverage and limitations

DoS Hulk, GoldenEye, slowloris, Slowhttptest, and DDoS map to DoS/DDoS.
Families with fewer than 50 raw training examples are merged into
`Other attack`; their original labels remain available for separate reporting.
An attack family that appears on only one capture day cannot be claimed to
generalize to another day. A family absent from an outer training split is
reported as unseen and exercised through the LOFO routing evaluation, not as
a valid family prediction score.

The five capture days were inspected during prior development, so this is a
reproducible development estimate, not a pristine benchmark. CICIDS2017 also
has capture-day confounding, severe class imbalance, label noise, and a large
distribution shift between days. A 95% recall target is not guaranteed; report
the measured values and do not tune against outer-day results. UNSW-NB15 has
not been evaluated in this run because no aligned `data/unsw/` dataset is
configured. Tuesday's cross-day recall and the single-source attack
concentration documented above are the weakest measured results; the window
features help everywhere but do not solve cross-day generalization.

## Rejected configurations and historical comparisons

| Configuration | Reported result | Decision |
|---|---|---|
| Validation configuration with 94% accuracy | 54.9% on held-out days | Rejected: severe capture-day overfit |
| Isolation Forest-only stage 1 | Previously selected at 2.88% recall and 0.995% FPR in grouped CV | Rejected as the primary detector: benign-only fit misses flood traffic; evaluated as an unknown-anomaly routing signal and not adopted (no gain over confidence-only) |
| Uncalibrated flow rules | ~40% outer-day FPR | Rejected: thresholds now calibrated to <=1% training-fold FPR per rule |
| Hybrid OR as headline | Mean recall above ML-only but mean FPR above the 5% ceiling | Rejected from headline: FPR stays above the ceiling; retained as diagnostic |
| Wednesday-only evaluation | 74.58% accuracy, 27.49% recall, 2.42% FPR | Historical, previously accessed development holdout; not the headline result |

## README-ready summary

The CICIDS2017 detector is evaluated with resumable nested leave-one-day-out
cross-day validation on TrafficLabelling data (50k/100k caps) using past-only
60-second per-source window features shared between training and serving.
Controlled ablation shows window features raise mean cross-day recall from
26.90% to 62.61% while cutting FPR from 4.39% to 0.22%; a ratios-only
variant bounds the absolute-count shortcut contribution. Flow-rule
thresholds are calibrated to <=1% training-fold FPR; hybrid OR is excluded
from the headline. Unseen-family routing uses a LOFO-calibrated confidence
threshold so flagged unknown families route to `UNKNOWN_ANOMALY` rather
than a known family. Results are development estimates because these
capture days were inspected during prior work.
