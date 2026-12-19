import { useEffect, useMemo, useState } from 'react';
import { fetchAlerts } from '../api/endpoints';
import type { Alert } from '../api/types';
import { SevBadge, fmtTime } from '../components/ui';
import type { AppCtx } from '../app-types';
import type { Severity } from '../api/types';

const SEVS: (Severity | 'ALL')[] = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const STATUS_LABEL: Record<string, string> = {
  NEW: 'NEW',
  ACKNOWLEDGED: 'ACKNOWLEDGED',
  INVESTIGATING: 'INVESTIGATING',
  RESOLVED: 'RESOLVED',
  FALSE_POSITIVE: 'FALSE POSITIVE',
};

export default function AlertsView({ ctx }: { ctx: AppCtx }) {
  const [origin, setOrigin] = useState<'all' | 'model' | 'synthetic'>('all');
  const [originAlerts, setOriginAlerts] = useState<Alert[]>([]);
  const [originTotal, setOriginTotal] = useState(0);
  const [originLoadedFor, setOriginLoadedFor] = useState<string | null>(null);
  const [originError, setOriginError] = useState('');
  const originLoading = origin !== 'all' && originLoadedFor !== origin && !originError;

  function selectOrigin(value: 'all' | 'model' | 'synthetic') {
    setOrigin(value);
    setOriginAlerts([]);
    setOriginTotal(0);
    setOriginLoadedFor(null);
    setOriginError('');
  }

  useEffect(() => {
    if (origin === 'all') return;
    let active = true;
    fetchAlerts({ origin, page: 0, size: 200 })
      .then((page) => {
        if (!active) return;
        setOriginAlerts(page.content);
        setOriginTotal(page.totalElements);
        setOriginLoadedFor(origin);
      })
      .catch((ex: unknown) => {
        if (!active) return;
        setOriginError(ex instanceof Error ? ex.message : 'Failed to load tagged alerts');
        setOriginAlerts([]);
        setOriginTotal(0);
      });
    return () => {
      active = false;
    };
  }, [origin]);

  const sourceAlerts = origin === 'all' ? ctx.alerts : originAlerts;
  const types = [...new Set(sourceAlerts.map((a) => a.attackType))].sort();
  const f = useMemo(() => {
    const query = ctx.q.trim().toLowerCase();
    return sourceAlerts.filter((a) => (
      (ctx.sev === 'ALL' || a.severity === ctx.sev)
      && (ctx.type === 'ALL' || a.attackType === ctx.type)
      && (!query || `${a.srcIp} ${a.alertId} ${a.attackType} ${a.modelVersion ?? ''}`
        .toLowerCase().includes(query))
    ));
  }, [sourceAlerts, ctx.sev, ctx.type, ctx.q]);

  return (
    <div>
      <h1>Live Alerts</h1>
      <div className="sub">
        {origin === 'all'
          ? `${ctx.alerts.length} alerts loaded (latest 200)`
          : `${originTotal} ${origin === 'synthetic' ? 'tagged synthetic' : 'model-generated'} alerts`}
        {' · newest first'}
        {ctx.backendUp ? '' : ' · backend unreachable'}
      </div>
      <div className="glass" style={{ margin: '12px 0', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 6 }}>
        {SEVS.map((s) => (
          <span
            key={s}
            className={`chip ${ctx.sev === s ? 'act' : ''}`}
            onClick={() => ctx.setSev(s)}
          >
            {s === 'ALL' ? 'All' : s}
          </span>
        ))}
        <span
          className={`chip ${ctx.type !== 'ALL' ? 'act' : ''}`}
          onClick={() => {
            const order = ['ALL', ...types];
            const i = order.indexOf(ctx.type);
            ctx.setType(order[(i + 1) % order.length]);
          }}
        >
          {ctx.type === 'ALL' ? 'All attack types' : ctx.type} ▾
        </span>
        <label className="sub" htmlFor="alert-origin">Origin tag</label>
        <select
          id="alert-origin"
          value={origin}
          onChange={(e) => selectOrigin(e.target.value as 'all' | 'model' | 'synthetic')}
        >
          <option value="all">All origins</option>
          <option value="model">Model-generated</option>
          <option value="synthetic">Synthetic validation (tagged)</option>
        </select>
        <input
          className="search mono"
          style={{ maxWidth: 180 }}
          placeholder="Source IP / alert ID"
          value={ctx.q}
          onChange={(e) => ctx.setQ(e.target.value)}
        />
        <span
          className={`chip ${ctx.paused ? '' : 'act'}`}
          style={{ marginLeft: 'auto' }}
          onClick={() => ctx.setPaused(!ctx.paused)}
        >
          {ctx.paused ? '▶ Resume' : '❚❚ Pause'}
        </span>
      </div>
      <div className="glass" style={{ padding: 0, overflow: 'hidden' }}>
        {originError ? (
          <div className="empty" role="alert">Could not load tagged alerts: {originError}</div>
        ) : originLoading ? (
          <div className="empty">Loading tagged alerts…</div>
        ) : f.length ? (
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Attack type</th>
                <th>Source IP</th>
                <th>Destination</th>
                <th>Confidence</th>
                <th>Model tag</th>
                <th>Status</th>
                <th>Alert ID</th>
              </tr>
            </thead>
            <tbody>
              {f.map((a) => (
                <tr
                  key={a.id}
                  className={`r ${ctx.freshIds.has(a.id) ? 'new' : ''}`}
                  onClick={() => ctx.openAlert(a.id)}
                >
                  <td className="mono" data-label="Time">{fmtTime(a.timestamp)}</td>
                  <td data-label="Severity"><SevBadge sev={a.severity} /></td>
                  <td data-label="Attack type">{a.attackType}</td>
                  <td className="mono" data-label="Source">{a.srcIp}</td>
                  <td className="mono" data-label="Destination">{a.dstIp}</td>
                  <td data-label="Confidence">
                    <div className="bar" style={{ width: 70, display: 'inline-block', verticalAlign: 'middle' }}>
                      <i style={{ width: `${a.confidence * 100}%` }} />
                    </div>{' '}
                    <span className="mono">{a.confidence.toFixed(2)}</span>
                  </td>
                  <td className="mono" data-label="Model tag">{a.modelVersion ?? '—'}</td>
                  <td data-label="Status">{STATUS_LABEL[a.status] ?? a.status}</td>
                  <td className="mono" data-label="Alert ID">{a.alertId}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="empty">
            <b>No alerts match these filters</b>
            <div className="sub" style={{ margin: '6px 0 12px' }}>
              Severity {ctx.sev} · type {ctx.type} · origin {origin} · query "{ctx.q}"
            </div>
            <button
              className="btn ghost"
              onClick={() => {
                ctx.setSev('ALL');
                ctx.setType('ALL');
                ctx.setQ('');
                setOrigin('all');
              }}
            >
              Clear filters
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
