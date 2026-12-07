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
  const types = [...new Set(ctx.alerts.map((a) => a.attackType))].sort();
  const f = ctx.filteredAlerts;

  return (
    <div>
      <h1>Live Alerts</h1>
      <div className="sub">
        {ctx.alerts.length} alerts loaded (latest 200) · newest first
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
        {f.length ? (
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Attack type</th>
                <th>Source IP</th>
                <th>Destination</th>
                <th>Confidence</th>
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
              Severity {ctx.sev} · type {ctx.type} · query "{ctx.q}"
            </div>
            <button
              className="btn ghost"
              onClick={() => {
                ctx.setSev('ALL');
                ctx.setType('ALL');
                ctx.setQ('');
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
