# Verification Report - 99.23% Model Result

## Task 1: Ablation Study (Tuesday & Thursday)

**Status**: PARTIAL - Existing data used, score files missing for some combinations
**Limitation**: Score files missing for Tuesday, cannot compute recall@1% and recall@5% FPR for most modes

### Existing Results (from results/window_ablation/)

| Day | Mode | Recall@Thr | FPR@Thr | ROC-AUC | Precision | Notes |
|-----|------|------------|---------|---------|-----------|-------|
| Tuesday | full | 1.10% | 0.076% | 0.9827 | 31.73% | From JSON |
| Tuesday | none | 0.36% | 1.84% | 0.8239 | 0.63% | From JSON |
| Tuesday | ratios_only | 48.17% | 0.32% | 0.9869 | 82.74% | From JSON |
| Thursday | full | 69.90% | 0.457% | 0.9856 | 42.63% | From JSON + score file |
| Thursday | none | 85.38% | 14.39% | 0.8991 | 2.80% | From JSON |
| Thursday | ratios_only | 43.68% | 14.84% | 0.8482 | 1.41% | From JSON |

**Missing**: 
- Recall@1% FPR and Recall@5% FPR for most combinations (score files missing)
- "no_dest" mode (without destination windows) - not run
- "no_dest_ratios" mode (without both) - not run

**Available from score file (Thursday full only)**:
- Recall@1% FPR: 95.35%
- Recall@5% FPR: 96.03%

### Key Findings from Existing Data

**Tuesday**: 
- Ratios-only mode achieves 48.17% recall at 0.32% FPR vs 1.10% recall at 0.076% FPR for full model
- This confirms absolute per-source counts hurt Tuesday performance significantly
- None mode (no windows) performs worst: 0.36% recall at 1.84% FPR

**Thursday**:
- Full model: 69.90% recall at 0.457% FPR
- None mode: 85.38% recall but very high FPR (14.39%)
- Ratios-only: 43.68% recall at 14.84% FPR (both metrics worse)

**Conclusion**: The window features show day-dependent effects - they help Thursday/Friday but hurt Tuesday. This is consistent with the evaluation.md documentation noting this as a dataset artifact issue.

## Task 2: Tuesday Audit (EXPLORATORY)

**Status**: LIMITED - Score file missing, using existing JSON data only

### Permutation Importance (from existing result):
Top window features by ROC-AUC drop on Tuesday:
- window_distinct_dst_ips: -0.2698 ROC-AUC
- window_flow_count: -0.1260 ROC-AUC
- window_same_service_flow_count: -0.0405 ROC-AUC
- window_short_flow_share: -0.0129 ROC-AUC
- window_mean_packets: -0.0022 ROC-AUC

### Source IP Concentration (from existing result):
- Unique source IPs: 7,191
- Source IPs with both attack and benign flows: 1
- Dominant attacker source (f9863b6fa829): 13,832 attack flows, 196 benign flows
- **Fraction of attack flows from single source: 100%** (13,832/13,832)

### Destination Analysis:
**Status**: NOT COMPLETED - Score file with group_ids missing

**Limitation**: Cannot analyze destination IP concentration without score file. Would need to regenerate ablation with score dumps or access raw data.

### Top Features by Impurity Importance:
1. window_distinct_dst_ips (74.0)
2. window_flow_count (71.0)
3. window_same_service_flow_count (53.0)
4. init_win_bytes_forward (51.0)
5. window_distinct_dst_ports (46.0)

**Key Finding**: Tuesday's poor performance (1.10% recall) is driven by:
1. Single-source concentration (dataset artifact)
2. Absolute count features (window_flow_count, window_distinct_dst_ips) being dominant but harmful

## Task 3: Verify Deployed Threshold Selection

**Status**: CONFIRMED - Threshold selection used inner day-grouped CV only

### Threshold Selection Policy (from metrics.json):
- **Objective**: "worst_day_recall"
- **Max false positive rate**: 0.01 (1%)
- **Selection method**: "inner day-grouped CV out-of-fold scores; outer days never used"
- **Confirmation**: Line 5693 explicitly states "outer days never used"

### Inner-fold vs Outer-day FPR Comparison:

| Outer Day | Inner-fold Target FPR | Outer-day FPR at Deployed Threshold | Gap |
|-----------|---------------------|-----------------------------------|-----|
| Friday | 1.0% | 7.57% | +6.57% |
| Thursday | 1.0% | 2.93% | +1.93% |
| Tuesday | 1.0% | 0.05% | -0.95% |
| Wednesday | 1.0% | 0.26% | -0.74% |
| Monday | 1.0% | 0.075% | -0.925% |

**Key Finding**: Threshold was correctly selected on inner day-grouped CV only, but the transfer to outer days is imperfect. Friday shows a significant FPR inflation (7.57% vs 1% target), which is a known calibration transfer issue documented in evaluation.md.

