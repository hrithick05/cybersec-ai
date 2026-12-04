# CICIDS2017 Detector Evaluation

These are development-benchmark results: the capture days were seen during
development and are not pristine validation data. No random split was used.
The run used `TrafficLabelling`, 50,000 inner and 100,000 outer samples per
day/family, day-grouped model selection, and five-minute burst groups.
Threshold/model selection used training folds only; outer labels were used
only for reporting. Raw IPs and ports were excluded from model inputs. The
model includes per-source 60-second past-only window aggregates: flow count,
distinct destination ports/IPs, hosts and ports per flow, short-flow share,
RST/no-reply share, SYN-only flow count, same-service flow count, and mean
packets/bytes per flow.

Leave-one-family-out (LOFO) routing calibration was capped for runtime: at
most 40 Extra Trees per held-out-family model, at most 50,000 stratified
seeded training rows per family, and a preprocessor (imputer/scaler/selector)
fitted on a stratified seeded sample of at most 100,000 rows per fold, then
applied to the full fold. Fitted LOFO models are cached per (training days,
held-out family) under `results/lofo_models/`.

The earlier 23.59% cross-day recall figure came from a different data source,
cap, and evaluation configuration without window features. The controlled
ablation below is the only comparison that isolates the window features'
contribution; `models/metrics.json` was regenerated on all five days after
the ablation supported the gain.

## Controlled window-feature ablation

Same data source, caps, seed, and leave-one-day-out folds; only the window
feature set differs. `full` uses all window aggregates, `none` drops them,
and `ratios_only` keeps only ratio/share window features (short-flow share,
RST/no-reply share, hosts-per-flow, ports-per-flow) and drops absolute
per-source counts. Monday has zero attacks and is excluded from means
(attack metrics undefined); its benign-only FPR is shown for reference.
Cells are per-day recall / precision / FPR; aggregates are unweighted means
with worst day over the four days with at least 500 attacks.

| Mode | Friday R/P/FPR | Thursday R/P/FPR | Tuesday R/P/FPR | Wednesday R/P/FPR | Mean recall | Mean FPR | Worst-day recall | Mean ROC-AUC | Mean PR-AUC |
|---|---|---|---|---|---:|---:|---:|---:|---:|
| full | 91.76 / 99.69 / 0.196% | 69.90 / 42.63 / 0.457% | 1.10 / 31.73 / 0.076% | 87.68 / 99.72 / 0.139% | 62.61% | 0.217% | 1.10% | 0.9866 | 0.7225 |
| none | 8.18 / 85.30 / 0.980% | 85.38 / 2.80 / 14.393% | 0.36 / 0.63 / 1.840% | 13.69 / 95.92 / 0.330% | 26.90% | 4.388% | 0.36% | 0.8161 | 0.4157 |
| ratios_only | 59.66 / 97.43 / 1.100% | 43.68 / 1.41 / 14.840% | 48.17 / 82.74 / 0.320% | 71.89 / 99.43 / 0.230% | 55.85% | 4.124% | 43.68% | 0.9461 | 0.6707 |

The window features roughly double mean recall (62.61% vs 26.90%) while
cutting mean FPR by 20x (0.217% vs 4.388%). The gain is real but uneven:
Tuesday collapses without window features (1.10% -> 0.36% recall) and
Thursday's recall is carried by absolute-count features — `ratios_only`
drops Thursday recall to 43.68% and raises its FPR to 14.8%. Recall
therefore partially depends on absolute per-source counts; the shortcut
audit below quantifies that dependence.

Artifacts: `results/window_ablation/{full,none,ratios_only}/<Day>.json` and
`results/window_ablation/summary.json` (run `f237f00d…`).

## Shortcut audit

Top Extra Trees impurity importances and held-out attack-class ROC-AUC
permutation importance (20,000-row sample, diagnostic only — never used for
selection). Window features dominate both lists on every outer day.

Representative outer days (full mode):

| Day | Top impurity features | Largest window permutation ROC-AUC drops |
|---|---|---|
| Friday | window_flow_count, min_packet_length, window_distinct_dst_ports, init_win_bytes_forward, window_distinct_dst_ips | window_flow_count −0.206, window_distinct_dst_ips −0.103, window_distinct_dst_ports −0.005 |
| Thursday | init_win_bytes_forward, window_same_service_flow_count, init_win_bytes_backward, window_flow_count | window_distinct_dst_ips −0.207, window_flow_count −0.100, window_same_service_flow_count −0.034 |
| Tuesday | window_distinct_dst_ips, window_flow_count, window_same_service_flow_count | window_distinct_dst_ips −0.270, window_flow_count −0.126, window_same_service_flow_count −0.041 |
| Wednesday | window_distinct_dst_ips, window_mean_packets, init_win_bytes_forward | window_flow_count −0.168, window_distinct_dst_ips −0.043, window_distinct_dst_ports −0.008 |

Absolute-count features (`window_flow_count`, `window_distinct_dst_ips`,
`window_distinct_dst_ports`) carry the largest permutation drops; ratio and
share features (`window_short_flow_share`, `window_rst_or_no_reply_share`,
`window_ports_per_flow`, `window_hosts_per_flow`) contribute little in the
full model — consistent with the `ratios_only` recall loss above.

Source-IP audit (hashed source IDs; raw IPs never enter features): only
10 of 7,098 Friday source IPs carry both attack and benign flows, and the
dominant attacker source `f9863b6fa829` produced 286,826 attack flows vs 169
benign flows on Friday. However ~100k+ benign flows sit on other high-volume
sources, so per-source absolute counts are not a pure attacker-IP lookup —
but they do encode "this source is currently flooding," which is exactly the
shortcut `ratios_only` tests. Verdict: window features help genuinely, but a
meaningful share of the gain rides on absolute per-source counts; the
ratios-only variant is the honest lower bound (55.85% recall at 4.12% FPR).

## A1 / all-day leave-one-day-out baseline

Stage-1 thresholds were selected by grouped inner validation at the configured
1% training-FPR target. The outer-day threshold and metrics below include the
window features. Confidence intervals are 95% recall intervals. Monday has
zero attack support and is excluded from attack-day means.

| Outer day | Attack support | Stage-1 model | Threshold | Recall (95% CI) | Precision | FPR | ROC-AUC | PR-AUC |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| Friday | 288,785 | LightGBM | 0.319036 | 91.76% | 99.69% | 0.196% | 0.9808 | 0.9797 |
| Monday | 0 | Extra Trees | 0.808507 | N/A | N/A | 0.417% | N/A | N/A |
| Thursday | 2,216 | LightGBM | 0.687561 | 69.90% | 42.63% | 0.457% | 0.9856 | 0.3952 |
| Tuesday | 13,832 | LightGBM | 0.597660 | 1.10% | 31.73% | 0.076% | 0.9827 | 0.5191 |
| Wednesday | 251,722 | LightGBM | 0.549616 | 87.68% | 99.72% | 0.139% | 0.9974 | 0.9959 |
| Macro mean / worst | — | — | — | 62.61% / 1.10% | 68.44% / 31.73% | 0.217% / 0.457% | 0.9866 / 0.9808 | 0.7225 / 0.3952 |

Means and worst-day values are unweighted across Friday, Thursday, Tuesday,
and Wednesday. Accuracy is intentionally not reported as a headline metric.

#### Raw-score ROC operating points

These outer-label ROC results are descriptive only; no outer-day operating
point was used for model selection.

| Outer day | Recall at 1% FPR | Recall at 5% FPR |
|---|---:|---:|
| Friday | 91.82% | 91.84% |
| Thursday | 95.26% | 96.03% |
| Tuesday | 2.39% | 99.21% |
| Wednesday | 92.62% | 98.63% |
| Macro mean / worst | 70.52% / 2.39% | 96.43% / 91.84% |

Tuesday's ranking is strong at 5% FPR but poor at 1% and at the selected
threshold, indicating a sharp operating-point trade-off. Thursday has
threshold/score-shift evidence: recall rises from 69.90% at its selected
threshold to 95.26% at the post-hoc 1%-FPR ROC point.

#### Score distribution and causes

Raw stage-1 score quantiles are p05/p50/p95. Training scores are out-of-fold
scores from training days; outer scores are from the held-out day. At most
200,000 rows per day were sampled for quantiles. Each benign histogram is
linked from the last column.

| Day | Training benign | Training attack | Outer benign | Outer attack | Benign score histogram |
|---|---|---|---|---|---|
| Friday | 0.0818 / 0.0840 / 0.3194 | 0.1471 / 0.6784 / 0.8698 | 0.0820 / 0.0820 / 0.1232 | 0.0868 / 0.6555 / 0.9180 | [Plot](../results/diagnose_Friday_benign_scores.png) |
| Monday | 0.0000 / 0.0000 / 0.1136 | 0.0000 / 0.6250 / 0.9500 | 0.0000 / 0.0030 / 0.1274 | N/A (no attacks) | [Plot](../results/diagnose_Monday_benign_scores.png) |
| Thursday | 0.0817 / 0.0840 / 0.3248 | 0.1357 / 0.4350 / 0.9106 | 0.0818 / 0.0862 / 0.1635 | 0.2873 / 0.3950 / 0.4415 | [Plot](../results/diagnose_Thursday_benign_scores.png) |
| Tuesday | 0.0821 / 0.0851 / 0.3223 | 0.2404 / 0.6133 / 0.8608 | 0.0837 / 0.0859 / 0.1235 | 0.1577 / 0.1719 / 0.1892 | [Plot](../results/diagnose_Tuesday_benign_scores.png) |
| Wednesday | 0.0817 / 0.0860 / 0.3192 | 0.1184 / 0.3507 / 0.6513 | 0.0819 / 0.0840 / 0.1073 | 0.1533 / 0.6999 / 0.8219 | [Plot](../results/diagnose_Wednesday_benign_scores.png) |

The shift check flags PSI >= 0.20 in 22/40 selected features on Friday,
19/40 Monday, 16/40 Thursday, 26/40 Tuesday, and 31/40 Wednesday. The
per-day cause assessment is:

| Day | Diagnosis |
|---|---|
| Friday | Broad unlabeled feature shift; unseen `Botnet` and `Recon`; no material threshold-only evidence. |
| Monday | Zero attack support; attack recall/ranking cannot be assessed. Broad feature shift is present. |
| Thursday | Broad feature shift and threshold/score-shift evidence; unseen `Infiltration` and `WebAttack`. `Infiltration` has only 36 samples. |
| Tuesday | Broad feature shift and unseen `BruteForce`; low 1%-FPR recall indicates the problem is not fixed by a small threshold adjustment. |
| Wednesday | Broad feature shift and unseen `Heartbleed`; only 11 samples of that family. |

### Before/after threshold and feature adaptations

`Day p99` is label-free per-day calibration using the 99th percentile of that
day's unlabeled mixed score distribution. `Monday benign` is the separately
requested deployment-baseline policy: set the threshold from Monday's
benign-only reference scores, then apply it to each scored day. Neither uses
outer labels. `Rank` uses unlabeled per-day feature ranks and is transductive
(it assumes access to the full unlabeled outer-day batch).

Cells show attack recall / FPR. Monday has no attacks; recall is N/A.

| Day | Fixed training-fold threshold | Day p99 calibration | Monday-benign baseline | Per-day rank normalization | Rank + p99 |
|---|---:|---:|---:|---:|---:|
| Friday | 91.76% / 0.196% | 23.80% / 0.0002% | 91.76% / 0.170% | 43.63% / 0.162% | 2.53% / 0.000% |
| Monday | N/A / 0.417% | N/A / 1.000% | N/A / 1.000% | N/A / 0.0009% | N/A / 1.000% |
| Thursday | 69.90% / 0.457% | 94.81% / 0.576% | 95.89% / 4.163% | 28.29% / 2.999% | 13.45% / 0.984% |
| Tuesday | 1.10% / 0.076% | 2.34% / 0.972% | 1.10% / 0.076% | 39.69% / 0.000% | 34.07% / 0.000% |
| Wednesday | 87.68% / 0.139% | 3.79% / 0.000% | 89.68% / 0.489% | 16.51% / 0.017% | 3.07% / 0.000% |
| Macro mean / worst recall | 62.61% / 1.10% | 31.18% / 2.34% | 69.61% / 1.10% | 32.03% / 16.51% | 13.28% / 2.53% |

Across the four eligible attack days, macro PR-AUC is 0.7225 for the baseline,
0.7225 for both threshold-only policies, and 0.7270 after rank normalization
(also 0.7270 after rank+p99). Threshold-only changes do not change ranking.
Rank normalization substantially hurts Friday, Thursday, and Wednesday, so it
is not adopted. The Monday-benign policy improves mean recall but exceeds 1%
FPR on average (1.224%, worst 4.163%); it is a deployment reference policy,
not a per-day FPR guarantee. Day-p99 also varies sharply by day and is not
adopted as a general threshold.

### Calibrated flow rules and hybrid results

The flow-feature rules consume numeric flow/window features and cover SYN
flood rate, scan breadth, brute-force connection rate to one service, and
high request rate. Each rule's threshold is now calibrated on the training
days only so its training-fold benign FPR is at most 1% (achieved: 0.93–1.00%
per rule per fold). This replaced the earlier uncalibrated thresholds that
produced ~40% outer-day FPR. The weighted hybrid uses the configured 70/30
ML/rule score blend. Cells show recall / precision / FPR for binary attack
detection; means exclude Monday (no attacks).

| Day | ML-only | Rules-only | Hybrid OR | Score-weighted hybrid |
|---|---:|---:|---:|---:|
| Friday | 91.76% / 99.69% / 0.196% | 91.11% / 87.92% / 8.74% | 91.77% / 87.76% / 8.93% | 91.76% / 89.05% / 7.87% |
| Thursday | 69.90% / 42.63% / 0.457% | 0.68% / 0.02% / 13.75% | 70.58% / 2.37% / 14.13% | 7.36% / 5.82% / 0.578% |
| Tuesday | 1.10% / 31.73% / 0.076% | 0.00% / 0.00% / 3.01% | 1.10% / 1.13% / 3.09% | 1.10% / 36.71% / 0.061% |
| Wednesday | 87.68% / 99.72% / 0.139% | 86.39% / 91.78% / 4.43% | 89.74% / 91.86% / 4.55% | 86.86% / 99.74% / 0.128% |

| Method | Mean / worst recall | Mean precision | Mean / worst FPR |
|---|---:|---:|---:|
| ML-only | 62.61% / 1.10% | 68.44% | 0.217% / 0.457% |
| Rules-only | 44.54% / 0.00% | 44.93% | 7.48% / 13.75% |
| Hybrid OR | 63.30% / 1.10% | 45.78% | 7.68% / 14.13% |
| Score-weighted hybrid | 46.77% / 1.10% | 57.83% | 2.16% / 7.87% |

Calibration fixed the rules' FPR problem (40%+ -> 7.5% mean) but at a real
recall cost: rules-only recall fell from 63.2% to 44.5%, and Tuesday rules
now catch nothing. The OR hybrid's mean FPR is 7.68% — still above the 5%
ceiling — so **hybrid OR is removed from the headline**; ML-only remains the
reported detector. The score-weighted hybrid keeps FPR at 2.16% mean but
loses recall on Thursday and Tuesday; it is retained as a diagnostic, not a
headline. Per-rule training-fold FPRs and thresholds are recorded per day in
`flow_rule_methods.rule_calibration`.

### A1: cross-day seen-family evaluation

A1 is reported in both directions for the seen `DoS/DDoS` family. The target
evaluation excludes attack families absent from the source day's training
fold, so binary metrics below cover `DoS/DDoS` only (Friday target also
excludes `Botnet`/`Recon`; Wednesday target excludes `Heartbleed`). Source-day
threshold selection used grouped inner validation and source labels only;
source/target flow-burst group overlap was zero.

| Source -> target | Model | ML threshold | Attack support | ML recall / precision / FPR | Rules-only R/P/FPR | OR R/P/FPR | Weighted R/P/FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| Wednesday -> Friday | Extra Trees | 0.128694 | 128,025 | 98.89 / 76.93 / 9.17% | 98.10 / 77.46 / 8.83% | 98.89 / 72.38 / 11.67% | 98.83 / 77.18 / 9.04% |
| Friday -> Wednesday | Random Forest | 0.020145 | 251,711 | 94.90 / 96.71 / 1.85% | 87.22 / 86.76 / 7.62% | 96.35 / 86.66 / 8.49% | 85.05 / 95.47 / 2.31% |

Stage-2 family classification on the seen `DoS/DDoS` family:

| Source -> target | DoS/DDoS support | ML-only R/P/FPR | Rules-only | Hybrid OR | Score-weighted |
|---|---:|---:|---:|---:|---:|
| Wednesday -> Friday | 128,025 | 91.92 / 83.66 / 5.55% | 0 / 0 / 0% | 0.67 / 7.56 / 2.54% | 0.61 / 13.99 / 1.17% |
| Friday -> Wednesday | 251,711 | 33.53 / 96.54 / 0.69% | 0 / 0 / 0% | 0.79 / 86.10 / 0.07% | 0 / 0 / 0.01% |

These A1 directions are a small seen-family cross-day comparison, not a
replacement for the five-day LODO table. Wednesday->Friday binary FPR is
high (9.17%) because Friday's unseen Recon traffic is excluded from attack
support but still scored as attack by the source-day model; interpret with
that caveat. Full checkpoints include ROC values and confidence intervals.

### A2: unseen-family routing (LOFO-calibrated)

The unknown-confidence threshold is now chosen on the training folds by
leave-one-family-out: each training family is held out in turn, a capped
family model (<=40 trees, <=50k rows, preprocessor fit on <=100k stratified
sample) is trained on the rest, and the threshold is set so that held-out
family flows route to `UNKNOWN_ANOMALY` at the target rate. Thresholds are
per outer day: Friday 0.8873, Thursday 0.7923, Tuesday 0.8315, Wednesday
0.7266. An Isolation Forest score was tested as a second routing signal; it
produced identical unseen-family routing and only increased seen-family
unknown routing, so confidence-only routing is used.

Cells show, per unseen family, the fraction of **all** that family's attack
flows on the outer day that were flagged by stage 1, routed to
`UNKNOWN_ANOMALY`, or misclassified into a known family.

| Day / unseen family (support) | Flagged | Routed UNKNOWN | Misclassified |
|---|---:|---:|---:|
| Friday Botnet (1,956) | 0.41% | 0.41% | 0.00% |
| Friday Recon (158,804) | 86.68% | 86.68% | 0.003% |
| Thursday Infiltration (36) | 0.00% | 0.00% | 0.00% |
| Thursday WebAttack (2,180) | 71.06% | 71.01% | 0.05% |
| Tuesday BruteForce (13,832) | 1.10% | 1.10% | 0.00% |
| Wednesday Heartbleed (11) | 90.91% | 90.91% | 0.00% |

Day-level unseen totals (denominator = all unseen-family attack flows):

| Day | Unseen support | Flagged by stage 1 | Routed UNKNOWN | Misclassified known family |
|---|---:|---:|---:|---:|
| Friday | 160,760 | 85.63% | 85.63% | 0.003% |
| Thursday | 2,216 | 69.90% | 69.86% | 0.045% |
| Tuesday | 13,832 | 1.10% | 1.10% | 0.000% |
| Wednesday | 11 | 90.91% | 90.91% | 0.000% |

The LOFO-calibrated threshold fixes the previous failure mode: flagged
unseen-family flows now route to `UNKNOWN_ANOMALY` instead of being
misclassified into a known family (Friday Recon: 86.68% routed vs ~0.04%
before; misclassification across all unseen flows is <=0.05%). The cost is
conservatism on seen families: on Friday, 83.3% of seen `DoS/DDoS` flows are
also routed unknown (family recall 16.2%); on Wednesday, 26.1% routed
(family recall 61.6%). `Infiltration` (n=36) and `Heartbleed` (n=11) remain
too small to conclude anything. Tuesday `BruteForce` is barely flagged at
stage 1 (1.1%), so routing never engages — that is a stage-1 recall failure,
not a routing failure.

### B: within-day time/burst-grouped evaluation

B is **in-distribution detection, not cross-day generalisation**. The split
is now stratified by family within each day so every attack family in the
test partition also has bursts in the training partition, with a minimum
300-second temporal gap and zero train/test burst-group overlap. Random
Forest was selected by grouped inner validation. 310,073 training rows and
86,578 test rows. Monday and Thursday test partitions contain zero attacks
and are reported as benign-only FPR checks, excluded from the mean; means
cover Friday (506 attacks), Tuesday (834), and Wednesday (14,646).

| Method | Mean recall / worst-day recall | Mean precision | Mean FPR / worst-day FPR |
|---|---:|---:|---:|
| ML-only | 67.21% / 2.77% | 68.20% | 0.362% / 0.477% |
| Rules-only | 19.44% / 0.00% | 32.92% | 1.30% / 2.09% |
| Hybrid OR | 67.34% / 3.16% | 62.68% | 1.66% / 2.40% |
| Score-weighted hybrid | 67.21% / 3.16% | 78.82% | 0.278% / 0.719% |

| Test day | Attack / benign support | ML-only R/P/FPR | Rules-only R/P/FPR | OR R/P/FPR | Weighted R/P/FPR |
|---|---:|---:|---:|---:|---:|
| Friday | 506 / 30,008 | 2.77 / 8.92 / 0.477% | 0.40 / 0.71 / 0.933% | 3.16 / 3.64 / 1.410% | 3.16 / 37.21 / 0.090% |
| Monday (benign-only) | 0 / 10,010 | N/A / 0.519% | N/A / 0.519% | N/A / 1.039% | N/A / 0.030% |
| Thursday (benign-only) | 0 / 10,547 | N/A / 0.664% | N/A / 2.892% | N/A / 3.556% | N/A / 0.076% |
| Tuesday | 834 / 11,958 | 100 / 95.86 / 0.301% | 0 / 0 / 0.861% | 100 / 85.71 / 1.162% | 100 / 99.64 / 0.025% |
| Wednesday | 14,646 / 8,069 | 98.85 / 99.83 / 0.310% | 57.93 / 98.05 / 2.094% | 98.85 / 98.68 / 2.404% | 98.46 / 99.60 / 0.719% |

Per-family B results for the test partition (ML-only):

| Day / family (support) | Recall | Precision | FPR |
|---|---:|---:|---:|
| Friday Botnet (506) | 2.77% | 21.88% | 0.167% |
| Tuesday BruteForce (834) | 99.88% | 99.88% | 0.008% |
| Wednesday DoS/DDoS (14,646) | 84.26% | 99.99% | 0.012% |

The stratified split fixed the earlier problem where Friday's test partition
contained only Botnet with no same-family training support; every test
family now has training bursts. Friday's low recall (2.77%) reflects Botnet
being genuinely hard even in-distribution at the 1% training-FPR threshold.

### Serving parity

Window-feature computation lives in one shared module,
`ai-service/detector/features.py` (`StreamingSourceWindowFeatures`), used by
both offline training (`compute_past_source_window_features`) and the
streaming serving entry `ai-service/detector_service.py`. Both implement the
same past-only 60-second per-source aggregation. Parity tests in
`ai-service/tests/test_flow_features_and_rules.py` assert identical feature
values on the same flow sequence, including interleaved multi-source flows
and window-expiry boundaries.

### Write-time correction, artifacts, and runtime

JSON contains summaries only and is written atomically; per-row
score/prediction data is in compressed `.npz` files under
`results/arrays/<run_key>/`. The full diagnostic run (diagnostic version 11,
run key `23743dd6…`, data cache `180b5b22ba46b2cbaf9c`) completed in
17,564 seconds (~4 h 53 min), including all five LODO days, both A1
directions, Protocol B, calibrated rule evaluation, and LOFO routing
calibration with model caching. Per-day checkpoints are
`results/diagnose_<Day>.json`, `results/diagnose_a1_*.json`,
`results/diagnose_protocol_b.json`, and the aggregate
`results/diagnose_summary.json`; LOFO models are cached under
`results/lofo_models/`.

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
```

`--resume` is the default. A day is skipped only when its result is complete
and its `run_id` matches the current config and data cache. Error or
interrupted days are rerun cleanly. `--force` reruns the requested days;
`--days` selects which days to run. The diagnostic runner checkpoints per
day and resumes the same way. The cleaned data cache is keyed by a
cleaning-config hash plus the capture file names, sizes, and modification
times. Full and smoke runs have distinct caches and result files.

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
configured. Tuesday's 1.10% cross-day recall and Thursday's 14.8%
ratios-only FPR are the weakest measured results; the window features help
everywhere but do not solve cross-day generalization.

## Rejected configurations and historical comparisons

| Configuration | Reported result | Decision |
|---|---|---|
| Validation configuration with 94% accuracy | 54.9% on held-out days | Rejected: severe capture-day overfit |
| Isolation Forest-only stage 1 | Previously selected at 2.88% recall and 0.995% FPR in grouped CV | Rejected as the primary detector: benign-only fit misses flood traffic; evaluated as an unknown-anomaly routing signal and not adopted (no gain over confidence-only) |
| Uncalibrated flow rules | ~40% outer-day FPR | Rejected: thresholds now calibrated to <=1% training-fold FPR per rule |
| Hybrid OR as headline | 63.30% recall but 7.68% mean FPR | Rejected from headline: FPR stays above the 5% ceiling; retained as diagnostic |
| Wednesday-only evaluation | 74.58% accuracy, 27.49% recall, 2.42% FPR | Historical, previously accessed development holdout; not the headline result |

## README-ready summary

The CICIDS2017 detector is evaluated with resumable nested leave-one-day-out
cross-day validation on TrafficLabelling data (50k/100k caps) using past-only
60-second per-source window features shared between training and serving.
Controlled ablation shows window features raise mean cross-day recall from
26.90% to 62.61% while cutting FPR from 4.39% to 0.22%; a ratios-only
variant bounds the absolute-count shortcut contribution at 55.85% recall.
Flow-rule thresholds are calibrated to <=1% training-fold FPR; hybrid OR is
excluded from the headline (7.68% mean FPR). Unseen-family routing uses a
LOFO-calibrated confidence threshold so flagged unknown families route to
`UNKNOWN_ANOMALY` rather than a known family. Results are development
estimates because these capture days were inspected during prior work.
