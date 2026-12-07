import { Glass, fmtDateTime } from '../components/ui';
import type { AppCtx } from '../app-types';

function Unavailable({ title, what }: { title: string; what: string }) {
  return (
    <div>
      <h1>{title}</h1>
      <Glass>
        <div className="empty">
          <b>No data source configured</b>
          <div className="sub" style={{ margin: '8px auto', maxWidth: 520 }}>
            {what} The Spring backend does not expose this endpoint yet. It will
            appear here once the corresponding service is implemented.
          </div>
        </div>
      </Glass>
    </div>
  );
}

export function Coverage() {
  return (
    <Unavailable
      title="Detection Coverage"
      what="ATT&CK technique coverage and rule inventory live in the AI service's detector registry, which is not exposed over HTTP yet."
    />
  );
}

export function Models() {
  return (
    <Unavailable
      title="Models"
      what="Model versions, precision/recall and drift status are tracked by the detector pipeline (models/detector.joblib) but not served by an API."
    />
  );
}

export function HealthView({ ctx }: { ctx: AppCtx }) {
  const h = ctx.health;
  const groups = h
    ? Object.entries(h).filter(([k]) => k !== 'status' && typeof h[k] === 'object' && h[k] !== null)
    : [];
  return (
    <div>
      <h1>System Health</h1>
      <div className="sub">Spring Boot actuator + alert pipeline status</div>
      <div className="grid4" style={{ marginTop: 12 }}>
        <Glass>
          <h2>API status</h2>
          <div className="num" style={{ fontSize: 24, color: h?.status === 'UP' ? '#34D399' : '#FF2D55' }}>
            {h?.status ?? (ctx.backendUp ? '…' : 'DOWN')}
          </div>
        </Glass>
        <Glass>
          <h2>Alerts stored</h2>
          <div className="num" style={{ fontSize: 24 }}>{ctx.alertSummary?.total ?? '—'}</div>
        </Glass>
        <Glass>
          <h2>Last 24h</h2>
          <div className="num" style={{ fontSize: 24 }}>{ctx.alertSummary?.last24h ?? '—'}</div>
        </Glass>
        <Glass>
          <h2>Kafka → DB</h2>
          <div className="num" style={{ fontSize: 20 }}>
            {ctx.health?.status === 'UP' ? 'Healthy' : ctx.backendUp ? 'Degraded' : 'Offline'}
          </div>
          <div className="sub">consumer persists before broadcast</div>
        </Glass>
      </div>
      <div className="grid2">
        <Glass>
          <h2>Actuator detail</h2>
          <pre className="mono">{h ? JSON.stringify(h, null, 2) : 'No response from /actuator/health'}</pre>
        </Glass>
        <Glass>
          <h2>Pipeline notes</h2>
          <div className="sub" style={{ lineHeight: 1.7 }}>
            <div>· alerts.detected → AlertKafkaConsumer → MySQL → /topic/alerts</div>
            <div>· severity derived from calibrated confidence (≥0.90 CRITICAL …)</div>
            <div>· alert_id unique constraint makes ingest idempotent</div>
            <div>· dashboard polls REST every 5s and subscribes over STOMP</div>
            <div style={{ marginTop: 8 }}>Checked: <span className="mono">{fmtDateTime(new Date().toISOString())}</span></div>
          </div>
        </Glass>
      </div>
      {groups.length > 0 && (
        <Glass style={{ marginTop: 12 }}>
          <h2>Components</h2>
          <div className="kv">
            {groups.map(([k, v]) => (
              <span key={k} style={{ display: 'contents' }}>
                <span>{k}</span>
                <span className="mono">{JSON.stringify(v)}</span>
              </span>
            ))}
          </div>
        </Glass>
      )}
    </div>
  );
}
