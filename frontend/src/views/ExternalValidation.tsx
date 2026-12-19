import { useCallback, useEffect, useMemo, useState } from 'react';
import { Glass } from '../components/ui';
import type { AppCtx } from '../app-types';
import {
  clearEvalRun,
  fetchEvalRun,
  fetchEvalRuns,
  type EvalRunDetail,
  type EvalRunSummary,
} from '../api/endpoints';

// ---- loosely-typed shapes for comparison.json --------------------------------

interface EvalEvent {
  event_id: string;
  file: string;
  original_label: string;
  mapped_family: string;
  label_quality_risk: boolean;
  score: number | null;
  decision_high_precision: boolean | null;
  decision_high_recall: boolean | null;
  predicted_family: string | null;
  processing_time_ms: number | null;
  alert_link?: {
    alert_id?: number | null;
    incident_id?: number | null;
    attack_type?: string | null;
    incident_status?: string | null;
  } | null;
}

interface Comparison {
  demo_only?: boolean;
  demo_label?: string;
  mode?: string;
  mode_note?: string;
  sampling_note?: string;
  model?: { model_version?: string; note?: string };
  reconciliation?: {
    events_in_manifest?: number;
    events_sent?: number;
    scored?: number;
    by_status?: Record<string, number>;
    missing_from_eval_log?: number;
    consumer_caught_up?: boolean;
  };
  counts?: {
    sent?: number;
    scored?: number;
    alerts_hp?: number;
    alerts_hr?: number;
    dlq?: number | null;
    missed_attacks?: number;
    false_alarms?: number;
  };
  gate?: {
    rule?: string;
    result?: string;
    mean_recall_at_1pct_fpr?: number | null;
    worst_file_recall_at_1pct_fpr?: number | null;
    max_benign_fpr_high_precision?: number | null;
    eligible_files?: string[];
  };
  parity?: { decision_agreement?: number; disagreement_rate?: number; serving_bug?: boolean };
  application_metrics?: {
    replay_state?: string;
    events_per_second?: number | null;
    ai_service_health?: { status?: string; dlq_count?: number | null };
    latency_seconds?: { p50?: number; p95?: number; p99?: number; n?: number };
    processing_time_ms?: { p50?: number; p95?: number; p99?: number; n?: number };
  };
  family_results?: {
    seen_family_unknown_routing_rate?: number | null;
    unseen_family_unknown_routing_rate?: number | null;
    unseen_family_support?: number;
    alert_predictions_by_true_family?: Record<string, {
      alerts: number;
      predicted_family_counts: Record<string, number>;
    }>;
    seen?: Record<string, { support: number; recall_high_precision: number; family_agreement_share?: number | null; unknown_anomaly_share?: number }>;
    unseen?: Record<string, { support: number; recall_high_precision: number; family_agreement_share?: number | null; unknown_anomaly_share?: number }>;
  };
  events?: EvalEvent[];
}

type Op = 'high_precision' | 'high_recall';
type EventFilter = 'all' | 'missed' | 'false_alarm' | 'correct';

function wilson(k: number, n: number): [number, number] {
  if (n <= 0) return [0, 0];
  const z = 1.959964;
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = p + (z * z) / (2 * n);
  const m = z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n));
  return [Math.max(0, (c - m) / d), Math.min(1, (c + m) / d)];
}

function pct(v: number | null | undefined, digits = 1): string {
  return v == null ? '—' : `${(v * 100).toFixed(digits)}%`;
}

function num(v: number | null | undefined, digits = 2): string {
  return v == null ? '—' : v.toFixed(digits);
}

function isAttackLabel(e: EvalEvent): boolean {
  return e.mapped_family !== 'Benign';
}

function isFlagged(e: EvalEvent, op: Op): boolean {
  return op === 'high_precision'
    ? e.decision_high_precision === true
    : e.decision_high_recall === true;
}

export default function ExternalValidation({ ctx }: { ctx: AppCtx }) {
  const [runs, setRuns] = useState<EvalRunSummary[]>([]);
  const [runId, setRunId] = useState<string>('');
  const [detail, setDetail] = useState<EvalRunDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [op, setOp] = useState<Op>('high_precision');
  const [filter, setFilter] = useState<EventFilter>('all');
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [clearMsg, setClearMsg] = useState('');

  const isAdmin = ctx.side === 'admin';

  const loadRuns = useCallback(async () => {
    try {
      const list = await fetchEvalRuns();
      setRuns(list);
      setRunId((cur) => cur || (list[list.length - 1]?.run_id ?? ''));
      setError('');
    } catch (ex) {
      setError(ex instanceof Error ? ex.message : 'Failed to load runs');
      setRuns([]);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadDetail = useCallback(async (id: string) => {
    if (!id) return;
    try {
      const d = await fetchEvalRun(id);
      setDetail(d);
      setError('');
    } catch (ex) {
      setError(ex instanceof Error ? ex.message : 'Failed to load run');
      setDetail(null);
    }
  }, []);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  useEffect(() => {
    void loadDetail(runId);
  }, [runId, loadDetail]);

  const comparison = (detail?.comparison ?? null) as Comparison | null;
  const events = useMemo(() => comparison?.events ?? [], [comparison]);
  const firstAlertEvents = useMemo(
    () => events.filter((event) => event.decision_high_precision === true).slice(0, 20),
    [events],
  );
  const demoLabel = typeof detail?.manifest?.demo_label === 'string'
    ? detail.manifest.demo_label
    : comparison?.demo_label;
  const demoOnly = comparison?.demo_only === true;
  const replayRunning =
    detail?.status?.state === 'running' ||
    (detail?.status as { finished?: boolean } | null)?.finished === false;

  // Poll while a replay is in flight so progress shows live.
  useEffect(() => {
    if (!replayRunning || !runId) return;
    const t = setInterval(() => {
      void loadDetail(runId);
      void loadRuns();
    }, 4000);
    return () => clearInterval(t);
  }, [replayRunning, runId, loadDetail, loadRuns]);

  const filteredEvents = useMemo(() => {
    switch (filter) {
      case 'missed':
        return events.filter((e) => isAttackLabel(e) && !isFlagged(e, op));
      case 'false_alarm':
        return events.filter((e) => !isAttackLabel(e) && isFlagged(e, op));
      case 'correct':
        return events.filter((e) => isAttackLabel(e) === isFlagged(e, op));
      default:
        return events;
    }
  }, [events, op, filter]);

  const confusion = useMemo(() => {
    let tp = 0, fp = 0, fn = 0, tn = 0;
    for (const e of events) {
      const f = isFlagged(e, op);
      if (isAttackLabel(e) && f) tp++;
      else if (!isAttackLabel(e) && f) fp++;
      else if (isAttackLabel(e) && !f) fn++;
      else tn++;
    }
    return { tp, fp, fn, tn };
  }, [events, op]);

  const perLabel = useMemo(() => {
    const groups = new Map<string, EvalEvent[]>();
    for (const e of events) {
      if (!isAttackLabel(e)) continue;
      const list = groups.get(e.original_label) ?? [];
      list.push(e);
      groups.set(e.original_label, list);
    }
    return [...groups.entries()]
      .map(([label, rows]) => {
        const detected = rows.filter((r) => isFlagged(r, op)).length;
        const [lo, hi] = wilson(detected, rows.length);
        return {
          label,
          support: rows.length,
          detected,
          recall: rows.length ? detected / rows.length : 0,
          ci: `[${(lo * 100).toFixed(1)}–${(hi * 100).toFixed(1)}%]`,
          risk: rows.some((r) => r.label_quality_risk),
          family: rows[0]?.mapped_family ?? '',
        };
      })
      .sort((a, b) => a.recall - b.recall);
  }, [events, op]);

  const benignFpr = useMemo(() => {
    const benign = events.filter((e) => !isAttackLabel(e));
    if (!benign.length) return null;
    return benign.filter((e) => isFlagged(e, op)).length / benign.length;
  }, [events, op]);

  const missedCount = events.filter((e) => isAttackLabel(e) && !isFlagged(e, op)).length;
  const falseAlarmCount = events.filter((e) => !isAttackLabel(e) && isFlagged(e, op)).length;

  async function doClear() {
    if (!runId || clearing) return;
    setClearing(true);
    setClearMsg('');
    try {
      const res = await clearEvalRun(runId);
      setClearMsg(`Cleared: ${JSON.stringify(res)}`);
      setConfirmClear(false);
      ctx.showToast('Evaluation data cleared');
      void loadDetail(runId);
    } catch (ex) {
      setClearMsg(ex instanceof Error ? ex.message : 'Clear failed');
    } finally {
      setClearing(false);
    }
  }

  const gate = comparison?.gate;
  const status = (detail?.status ?? {}) as { state?: string; sent?: number; total_events?: number; finished?: boolean };
  const counts = comparison?.counts;

  return (
    <div>
      <h1>External Validation</h1>
      <div className="sub">
        Live flow replays compared against ground-truth labels. Ground truth is
        only visible here, never in detector events.
      </div>

      {error && <div className="glass" style={{ marginTop: 12, color: '#FF2D55' }}>{error}</div>}
      {demoLabel && (
        <div className="glass" style={{ marginTop: 12, padding: '10px 14px', borderLeft: '3px solid #F59E0B' }}>
          <strong>{demoLabel}</strong>
          <span className="sub"> · labeled training-data replay; not a performance evaluation.</span>
        </div>
      )}

      {loading && !runs.length ? (
        <div className="empty" style={{ marginTop: 24 }}>Loading evaluation runs…</div>
      ) : runs.length === 0 ? (
        <div className="empty" style={{ marginTop: 24 }}>
          No evaluation runs found. Build one with{' '}
          <span className="mono">scripts/build_eval_set.py</span> and replay it
          through the stack.
        </div>
      ) : (
        <>
          <div className="glass" style={{ marginTop: 14, padding: '12px 16px', display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
            <label className="sub">Run&nbsp;</label>
            <select value={runId} onChange={(e) => setRunId(e.target.value)}>
              {runs.map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {r.run_id} ({r.mode ?? 'unknown mode'})
                </option>
              ))}
            </select>
            {replayRunning && (
              <span className="pill on"><span className="dot"></span>REPLAY RUNNING</span>
            )}
            {status.state === 'complete' && <span className="pill on">REPLAY COMPLETE</span>}
            {status.state === 'failed' && <span className="pill off">REPLAY FAILED</span>}
            <span className="sub" style={{ marginLeft: 'auto' }}>
              {status.sent ?? 0}/{status.total_events ?? '—'} sent
            </span>
          </div>

          {comparison?.mode_note && (
            <div className="glass" style={{ marginTop: 12, padding: '10px 14px', borderLeft: '3px solid #F59E0B' }}>
              <strong>{comparison.mode ?? 'no-history mode'}:</strong> {comparison.mode_note}
              {comparison.sampling_note && (
                <div className="sub" style={{ marginTop: 4 }}>{comparison.sampling_note}</div>
              )}
            </div>
          )}

          {!comparison ? (
            <div className="empty" style={{ marginTop: 24 }}>
              {replayRunning
                ? `Replay in progress — ${status.sent ?? 0}/${status.total_events ?? '?'} events sent. Metrics appear after compare_external.py runs.`
                : 'No comparison yet. Run scripts/compare_external.py after the replay finishes.'}
            </div>
          ) : (
            <>
              <div className="grid4" style={{ marginTop: 14 }}>
                <Glass className="kpi">
                  <h2>Events scored</h2>
                  <div className="num">{counts?.scored ?? '—'}</div>
                  <div className="sub">{counts?.sent ?? 0} sent · {counts?.dlq ?? 0} DLQ</div>
                </Glass>
                <Glass className="kpi">
                  <h2>Alerts ({op === 'high_precision' ? 'high-precision' : 'high-recall'})</h2>
                  <div className="num">{op === 'high_precision' ? counts?.alerts_hp : counts?.alerts_hr}</div>
                  <div className="sub">{missedCount} missed attacks · {falseAlarmCount} false alarms</div>
                </Glass>
                <Glass className="kpi">
                  <h2>{demoOnly ? 'Performance interpretation' : 'Pass rule'}</h2>
                  <div className="num" style={{ color: gate?.result === 'PASS' ? '#34D399' : '#FF2D55', fontSize: 26 }}>
                    {demoOnly ? 'DEMO ONLY' : gate?.result ?? '—'}
                  </div>
                  <div className="sub">
                    {demoOnly
                      ? 'Counts describe this labeled replay only; do not infer performance.'
                      : <>recall@1%FPR {pct(gate?.mean_recall_at_1pct_fpr)} mean /{' '}
                        {pct(gate?.worst_file_recall_at_1pct_fpr)} worst · FPR {pct(gate?.max_benign_fpr_high_precision)}</>}
                  </div>
                </Glass>
                <Glass className="kpi">
                  <h2>Parity / latency</h2>
                  <div className="num" style={{ fontSize: 24 }}>
                    {pct(comparison.parity?.decision_agreement, 2)}
                  </div>
                  <div className="sub">
                    offline/online agreement · p95 send→alert{' '}
                    {num(comparison.application_metrics?.latency_seconds?.p95, 2)}s
                  </div>
                </Glass>
              </div>

              <div className="glass" style={{ marginTop: 12, padding: '10px 14px' }}>
                {demoOnly ? (
                  <div className="sub">
                    This stratified CICIDS2017 sample is training data. Its
                    per-label counts and confusion matrix are diagnostic only.
                  </div>
                ) : (
                  <>
                    <div className="sub" style={{ marginBottom: 8 }}>
                      Pass rule (pre-registered, unchanged): mean recall@1%FPR ≥ 70%,
                      worst-file ≥ 50%, benign FPR@high_precision ≤ 5% on every eligible file.
                    </div>
                    <div className="sub" style={{ fontSize: 11 }}>{gate?.rule}</div>
                  </>
                )}
              </div>

              <div className="row2" style={{ marginTop: 12 }}>
                <Glass>
                  <h2>
                    Confusion matrix{' '}
                    <span className="stat" style={{ marginLeft: 8 }}>
                      <button className={`btn ${op === 'high_precision' ? 'act' : ''}`} style={{ padding: '2px 10px', fontSize: 11 }} onClick={() => setOp('high_precision')}>high precision</button>{' '}
                      <button className={`btn ${op === 'high_recall' ? 'act' : ''}`} style={{ padding: '2px 10px', fontSize: 11 }} onClick={() => setOp('high_recall')}>high recall</button>
                    </span>
                  </h2>
                  <table style={{ marginTop: 8 }}>
                    <thead>
                      <tr><th></th><th>Flagged</th><th>Not flagged</th></tr>
                    </thead>
                    <tbody>
                      <tr><td>Actual attack</td><td>{confusion.tp}</td><td>{confusion.fn}</td></tr>
                      <tr><td>Actual benign</td><td>{confusion.fp}</td><td>{confusion.tn}</td></tr>
                    </tbody>
                  </table>
                  <div className="sub" style={{ marginTop: 8 }}>
                    Recall {pct(confusion.tp + confusion.fn ? confusion.tp / (confusion.tp + confusion.fn) : null)} ·
                    Precision {pct(confusion.tp + confusion.fp ? confusion.tp / (confusion.tp + confusion.fp) : null)} ·
                    Benign FPR {pct(benignFpr)}
                  </div>
                </Glass>

                <Glass>
                  <h2>Per-label results</h2>
                  <div style={{ maxHeight: 300, overflow: 'auto', marginTop: 8 }}>
                    <table>
                      <thead>
                        <tr><th>Label</th><th>Support</th><th>Detected</th><th>Missed</th><th>Recall (95% CI)</th><th>Risk</th></tr>
                      </thead>
                      <tbody>
                        {perLabel.map((r) => (
                          <tr key={r.label}>
                            <td className="mono">{r.label}</td>
                            <td>{r.support}</td>
                            <td>{r.detected}</td>
                            <td>{r.support - r.detected}</td>
                            <td>{pct(r.recall)} <span className="sub">{r.ci}</span></td>
                            <td>{r.risk ? <span className="pill off">risk</span> : '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Glass>
              </div>

              <div className="row2" style={{ marginTop: 12 }}>
                <Glass>
                  <h2>Family agreement & unknown routing</h2>
                  {comparison.family_results?.alert_predictions_by_true_family ? (
                    <table style={{ marginTop: 8 }}>
                      <thead><tr><th>True family</th><th>Alerts</th><th>Predicted families</th></tr></thead>
                      <tbody>
                        {Object.entries(comparison.family_results.alert_predictions_by_true_family).map(([family, result]) => (
                          <tr key={family}>
                            <td>{family}</td>
                            <td>{result.alerts}</td>
                            <td className="mono">{Object.entries(result.predicted_family_counts).map(([prediction, count]) => `${prediction}: ${count}`).join(' · ')}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  ) : (
                    <table style={{ marginTop: 8 }}>
                      <tbody>
                        <tr><td>Seen-family UNKNOWN_ANOMALY rate</td><td>{pct(comparison.family_results?.seen_family_unknown_routing_rate)}</td></tr>
                        <tr><td>Unseen-family UNKNOWN_ANOMALY rate</td><td>{pct(comparison.family_results?.unseen_family_unknown_routing_rate)}</td></tr>
                        <tr><td>Unseen-family attack support</td><td>{comparison.family_results?.unseen_family_support ?? 0}</td></tr>
                        <tr><td>Replay throughput</td><td>{num(comparison.application_metrics?.events_per_second)} ev/s</td></tr>
                        <tr><td>Detector p95 processing</td><td>{num(comparison.application_metrics?.processing_time_ms?.p95)} ms</td></tr>
                        <tr><td>Model version</td><td className="mono">{comparison.model?.model_version ?? '—'}</td></tr>
                      </tbody>
                    </table>
                  )}
                </Glass>
                <Glass>
                  <h2>Reconciliation</h2>
                  <table style={{ marginTop: 8 }}>
                    <tbody>
                      <tr><td>Manifest events</td><td>{comparison.reconciliation?.events_in_manifest ?? '—'}</td></tr>
                      <tr><td>Sent / scored</td><td>{comparison.reconciliation?.events_sent ?? '—'} / {comparison.reconciliation?.scored ?? '—'}</td></tr>
                      <tr><td>Missing from eval log</td><td>{comparison.reconciliation?.missing_from_eval_log ?? '—'}</td></tr>
                      <tr><td>Consumer caught up</td><td>{comparison.reconciliation?.consumer_caught_up ? 'yes' : 'no'}</td></tr>
                      <tr><td>By status</td><td className="mono" style={{ fontSize: 11 }}>{JSON.stringify(comparison.reconciliation?.by_status ?? {})}</td></tr>
                    </tbody>
                  </table>
                </Glass>
              </div>

              <Glass style={{ marginTop: 12 }}>
                <h2>First 20 detector alerts · true label vs predicted family</h2>
                <div className="sub">Model family output is shown verbatim; mismatches are not rewritten to match the ground truth.</div>
                {firstAlertEvents.length ? (
                  <div style={{ maxHeight: 360, overflow: 'auto', marginTop: 8 }}>
                    <table>
                      <thead>
                        <tr><th>Event</th><th>True label</th><th>True family</th><th>Predicted family</th><th>Probability</th></tr>
                      </thead>
                      <tbody>
                        {firstAlertEvents.map((event) => (
                          <tr key={event.event_id}>
                            <td className="mono" style={{ fontSize: 11 }}>{event.event_id}</td>
                            <td className="mono">{event.original_label}</td>
                            <td>{event.mapped_family}</td>
                            <td className="mono">{event.predicted_family ?? '—'}</td>
                            <td>{num(event.score, 4)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : <div className="empty">No high-precision detector alerts in this run.</div>}
              </Glass>

              <Glass style={{ marginTop: 12 }}>
                <h2>
                  Events{' '}
                  <span className="stat" style={{ marginLeft: 8 }}>
                    {(['all', 'missed', 'false_alarm', 'correct'] as EventFilter[]).map((f) => (
                      <button
                        key={f}
                        className={`btn ${filter === f ? 'act' : ''}`}
                        style={{ padding: '2px 10px', fontSize: 11, marginRight: 4 }}
                        onClick={() => setFilter(f)}
                      >
                        {f === 'false_alarm' ? 'false alarms' : f}
                      </button>
                    ))}
                  </span>
                </h2>
                <div style={{ maxHeight: 420, overflow: 'auto', marginTop: 8 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Event</th><th>File</th><th>Actual label</th><th>Family</th>
                        <th>Score</th><th>Decision ({op === 'high_precision' ? 'HP' : 'HR'})</th>
                        <th>Predicted family</th><th>Alert / Incident</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredEvents.slice(0, 1000).map((e) => (
                        <tr key={e.event_id}>
                          <td className="mono" style={{ fontSize: 11 }}>{e.event_id}</td>
                          <td className="mono" style={{ fontSize: 11 }}>{e.file}</td>
                          <td className="mono">{e.original_label}{e.label_quality_risk ? ' ⚠' : ''}</td>
                          <td>{e.mapped_family}</td>
                          <td>{num(e.score, 3)}</td>
                          <td>{isFlagged(e, op) ? <span style={{ color: '#FF2D55' }}>FLAGGED</span> : '—'}</td>
                          <td className="mono" style={{ fontSize: 11 }}>{e.predicted_family ?? '—'}</td>
                          <td>
                            {e.alert_link?.alert_id ? (
                              <span>
                                <span className="link" onClick={() => ctx.openAlert(e.alert_link!.alert_id!)}>alert</span>
                                {e.alert_link.incident_id != null && (
                                  <>{' · '}<span className="link" onClick={() => ctx.openIncident(e.alert_link!.incident_id!)}>incident</span></>
                                )}
                              </span>
                            ) : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {filteredEvents.length > 1000 && (
                    <div className="empty">Showing first 1000 of {filteredEvents.length} events.</div>
                  )}
                  {filteredEvents.length === 0 && <div className="empty">No events match this filter.</div>}
                </div>
              </Glass>

              {isAdmin && (
                <Glass style={{ marginTop: 12, borderColor: 'rgba(255,45,85,.4)' }}>
                  <h2>Admin</h2>
                  <div className="sub" style={{ marginBottom: 8 }}>
                    Deletes every alert and incident whose event id starts with{' '}
                    <span className="mono">eval-{runId}</span>, plus their Redis keys.
                    Other data is not touched. The run files are kept.
                  </div>
                  {!confirmClear ? (
                    <button className="btn red" onClick={() => setConfirmClear(true)}>Clear evaluation data</button>
                  ) : (
                    <div>
                      <div style={{ color: '#FF2D55', marginBottom: 8 }}>
                        Really delete all eval-prefixed alerts/incidents for {runId}?
                      </div>
                      <button className="btn red" disabled={clearing} onClick={() => void doClear()}>
                        {clearing ? 'Clearing…' : 'Yes, delete eval data'}
                      </button>{' '}
                      <button className="btn" onClick={() => setConfirmClear(false)}>Cancel</button>
                    </div>
                  )}
                  {clearMsg && <div className="sub mono" style={{ marginTop: 8 }}>{clearMsg}</div>}
                </Glass>
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
