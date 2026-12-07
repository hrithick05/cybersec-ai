import { Glass, SevBadge, fmtTime } from '../components/ui';
import type { AppCtx } from '../app-types';
import type { Alert } from '../api/types';
import { SEV_COLORS } from '../components/ui';

function pseudoPos(ip: string, i: number): [number, number] {
  // Deterministic scatter position derived from the source IP so each real
  // alert lands on a stable point of the globe visualisation.
  let h = 0;
  for (const c of ip) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  const angle = ((h % 360) * Math.PI) / 180 + i * 0.35;
  const r = 55 + ((h >> 8) % 90);
  return [200 + Math.cos(angle) * r * 0.9, 200 + Math.sin(angle) * r * 0.62];
}

function GlobeMap({ alerts, onOpen }: { alerts: Alert[]; onOpen: (id: number) => void }) {
  const top = alerts.slice(0, 8);
  return (
    <svg viewBox="0 0 400 400" style={{ width: '100%', height: 320 }}>
      <defs>
        <radialGradient id="gg">
          <stop offset="0" stopColor="#0e2238" />
          <stop offset="1" stopColor="#05080F" />
        </radialGradient>
        <pattern id="dots" width="8" height="8" patternUnits="userSpaceOnUse">
          <circle cx="4" cy="4" r="1.2" fill="#22D3EE" opacity=".55" />
        </pattern>
      </defs>
      <g className="spin" style={{ transformOrigin: '200px 200px' }}>
        <circle cx="200" cy="200" r="170" fill="url(#gg)" stroke="#22D3EE" strokeOpacity=".4" />
        <ellipse cx="200" cy="200" rx="170" ry="60" fill="none" stroke="#8B5CF6" strokeOpacity=".25" />
        <ellipse cx="200" cy="200" rx="70" ry="170" fill="none" stroke="#22D3EE" strokeOpacity=".18" />
        <ellipse cx="200" cy="200" rx="130" ry="170" fill="none" stroke="#22D3EE" strokeOpacity=".12" />
      </g>
      {top.map((a, i) => {
        const [x, y] = pseudoPos(a.srcIp, i);
        const mx = (x + 200) / 2;
        const my = Math.min(y, 200) - 55;
        const c = SEV_COLORS[a.severity] ?? '#60A5FA';
        return (
          <g key={a.id} style={{ cursor: 'pointer' }} onClick={() => onOpen(a.id)}>
            <title>{`${a.srcIp} → ${a.dstIp} · ${a.attackType} · ${a.severity} · conf ${a.confidence.toFixed(2)}`}</title>
            <path d={`M${x} ${y}Q${mx} ${my} 200 200`} fill="none" stroke={c} strokeOpacity=".25" />
            <path
              className="arc"
              style={{ animationDelay: `${i * 0.4}s` }}
              d={`M${x} ${y}Q${mx} ${my} 200 200`}
              fill="none"
              stroke={c}
              strokeWidth="2"
              strokeLinecap="round"
            />
            <circle cx={x} cy={y} r="5" fill={c} />
          </g>
        );
      })}
      <circle cx="200" cy="200" r="5" fill="#22D3EE" />
      <circle className="rip" cx="200" cy="200" r="6" fill="none" stroke="#22D3EE" />
      <text x="210" y="204" fill="#E6F7FB" fontSize="10">Detection core</text>
    </svg>
  );
}

function AlertsPerHour({ alerts }: { alerts: Alert[] }) {
  const buckets = new Array(12).fill(0);
  const now = Date.now();
  for (const a of alerts) {
    const t = new Date(a.timestamp ?? a.createdAt).getTime();
    const hrsAgo = Math.floor((now - t) / 3600000);
    if (hrsAgo >= 0 && hrsAgo < 12) buckets[11 - hrsAgo]++;
  }
  const max = Math.max(1, ...buckets);
  const pts = buckets
    .map((v, i) => `${i * 36},${96 - (v / max) * 80}`)
    .join(' ');
  const area = `M0 96 L${pts.replaceAll(' ', ' L')} L396 96 L0 96 Z`;
  const line = `M0 96 L${pts.replaceAll(' ', ' L')}`;
  return (
    <svg viewBox="0 0 400 100" style={{ width: '100%', height: 110 }}>
      <defs>
        <linearGradient id="ag" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#22D3EE" stopOpacity=".5" />
          <stop offset="1" stopColor="#22D3EE" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill="url(#ag)" />
      <path d={line} fill="none" stroke="#22D3EE" strokeWidth="2" />
    </svg>
  );
}

export default function Overview({ ctx }: { ctx: AppCtx }) {
  const { alerts, alertSummary, incSummary, actSummary, backendUp, wsLive, paused } = ctx;
  const openIncidents =
    (incSummary?.byStatus?.OPEN ?? 0) +
    (incSummary?.byStatus?.INVESTIGATING ?? 0) +
    (incSummary?.byStatus?.PENDING_APPROVAL ?? 0);
  const pending = actSummary?.pending ?? 0;
  const urgent = alerts.reduce<Alert | null>(
    (best, a) =>
      !best ||
      (a.severity === 'CRITICAL' && best.severity !== 'CRITICAL') ||
      (a.severity === best.severity && a.confidence > best.confidence)
        ? a
        : best,
    null
  );

  // Top talkers by alert count in the loaded window.
  const talkers = new Map<string, number>();
  for (const a of alerts) talkers.set(a.srcIp, (talkers.get(a.srcIp) ?? 0) + 1);
  const topTalkers = [...talkers.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const maxTalk = Math.max(1, ...topTalkers.map(([, n]) => n));

  const sevCounts = alertSummary?.bySeverity ?? {};

  return (
    <div>
      <h1>Command view</h1>
      <div className="sub">
        {!backendUp
          ? 'Backend unreachable — dashboard requests cannot reach the API'
          : ctx.health?.status !== 'UP'
            ? `Backend responds, but health is ${ctx.health?.status ?? 'unknown'}`
          : wsLive && !paused
            ? 'Live stream via WebSocket, updated in real time'
            : paused
              ? 'Stream paused — data below is static'
              : 'Polling backend REST API'}
      </div>
      <div className="grid4">
        <Glass className="kpi" onClick={() => ctx.go('alerts')}>
          <h2>Alerts (24h)</h2>
          <div className="num">{alertSummary?.last24h ?? '—'}</div>
          <div className="sub">{alertSummary?.total ?? 0} total stored</div>
        </Glass>
        <Glass className="kpi" onClick={() => ctx.go('incident')}>
          <h2>Open Incidents</h2>
          <div className="num">{incSummary?.total ?? '—'}</div>
          <div className="sub">{openIncidents} unresolved</div>
        </Glass>
        <Glass glow className="kpi" onClick={() => ctx.go('approvals')}>
          <h2>Pending Approvals</h2>
          <div className="num" style={{ color: '#c4b5fd' }}>{pending}</div>
          <div className="sub">bounded actions awaiting decision</div>
        </Glass>
        <Glass className="kpi" onClick={() => ctx.go('health')}>
          <h2>Backend health</h2>
          <div className="num" style={{ fontSize: 24 }}>
            {ctx.health?.status ?? (backendUp ? '…' : 'DOWN')}
          </div>
          <div className="sub">{backendUp ? 'REST + Kafka consumer' : 'unreachable'}</div>
        </Glass>
      </div>

      <div className="row2">
        <Glass style={{ position: 'relative' }}>
          <h2>
            Alert sources{' '}
            <span className="stat" style={{ color: '#34D399', marginLeft: 8 }}>
              <span className="dot"></span>
              {wsLive && !paused ? 'LIVE' : 'STATIC'}
            </span>
          </h2>
          <GlobeMap alerts={alerts} onOpen={ctx.openAlert} />
          <div style={{ position: 'absolute', left: 14, bottom: 14, fontSize: 11, display: 'flex', gap: 10 }}>
            {Object.keys(SEV_COLORS)
              .filter((s) => s !== 'INFO')
              .map((k) => (
                <span key={k}>
                  <span style={{ color: SEV_COLORS[k] }}>●</span> {k}
                </span>
              ))}
          </div>
        </Glass>
        <div style={{ display: 'grid', gap: 12, alignContent: 'start' }}>
          <Glass glow>
            <h2>Most urgent now</h2>
            {urgent ? (
              <>
                <SevBadge sev={urgent.severity} /> <b style={{ marginLeft: 6 }}>{urgent.attackType}</b>
                <div className="mono" style={{ margin: '8px 0', fontSize: 12 }}>
                  {urgent.srcIp} → {urgent.dstIp}
                </div>
                <div className="sub">
                  {urgent.alertId} · conf {urgent.confidence.toFixed(2)} ·{' '}
                  <span className="mono">{fmtTime(urgent.timestamp)}</span>
                </div>
              </>
            ) : (
              <div className="sub">No alerts stored yet — waiting for detector events</div>
            )}
          </Glass>
          <Glass>
            <h2>Severity mix (stored)</h2>
            <div style={{ display: 'grid', gap: 6 }}>
              {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => {
                const n = sevCounts[s] ?? 0;
                const total = Math.max(1, Object.values(sevCounts).reduce((a, b) => a + b, 0));
                return (
                  <div key={s} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="sub" style={{ width: 64 }}>{s}</span>
                    <div className="bar" style={{ flex: 1 }}>
                      <i style={{ width: `${(n / total) * 100}%`, background: SEV_COLORS[s] }} />
                    </div>
                    <span className="mono sub">{n}</span>
                  </div>
                );
              })}
            </div>
          </Glass>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 12, marginTop: 12 }}>
        <Glass>
          <h2>Alerts per hour (loaded window)</h2>
          <AlertsPerHour alerts={alerts} />
        </Glass>
        <Glass>
          <h2>Attack types</h2>
          <div style={{ display: 'grid', gap: 6 }}>
            {['DoS/DDoS', 'BruteForce', 'WebAttack', 'Recon', 'Botnet', 'Infiltration', 'Heartbleed', 'UNKNOWN_ANOMALY']
              .map((t) => {
                const n = alerts.filter((a) => a.attackType === t).length;
                if (!n) return null;
                return (
                  <div key={t} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="sub mono" style={{ width: 140, fontSize: 11 }}>{t}</span>
                    <div className="bar" style={{ flex: 1 }}>
                      <i style={{ width: `${Math.min(100, (n / Math.max(1, alerts.length)) * 300)}%` }} />
                    </div>
                    <span className="mono sub">{n}</span>
                  </div>
                );
              })}
            {!alerts.length && <div className="sub">No alerts in window</div>}
          </div>
        </Glass>
        <Glass>
          <h2>Top source IPs</h2>
          {topTalkers.map(([ip, n]) => (
            <div
              key={ip}
              style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6, cursor: 'pointer' }}
              onClick={() => ctx.setQ(ip)}
            >
              <span className="mono" style={{ width: 120 }}>{ip}</span>
              <div className="bar" style={{ flex: 1 }}>
                <i style={{ width: `${(n / maxTalk) * 100}%` }} />
              </div>
              <span className="mono sub">{n}</span>
            </div>
          ))}
          {!topTalkers.length && <div className="sub">No data</div>}
        </Glass>
      </div>

      <Glass style={{ marginTop: 12 }}>
        <h2>Live feed · newest {Math.min(6, alerts.length)}</h2>
        <div className="feed">
          {alerts.slice(0, 6).map((a) => (
            <div className="fi" key={a.id} onClick={() => ctx.openAlert(a.id)}>
              <SevBadge sev={a.severity} />
              <div style={{ marginTop: 6, fontWeight: 600, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {a.attackType}
              </div>
              <div className="mono sub">{a.srcIp}</div>
              <div className="mono sub">{fmtTime(a.timestamp)} UTC</div>
            </div>
          ))}
          {!alerts.length && <div className="sub">Waiting for alerts…</div>}
        </div>
      </Glass>
    </div>
  );
}
