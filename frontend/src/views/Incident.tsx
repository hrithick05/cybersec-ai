import { useEffect, useState } from 'react';
import { fetchActions, fetchIncident, fetchIncidentAlerts, proposeAction, retryIncidentAnalysis, retryPendingIncidents, updateIncidentStatus } from '../api/endpoints';
import { ApiError } from '../api/client';
import type { ActionItem, Incident, IncidentStatus } from '../api/types';
import { Glass, SevBadge, fmtDateTime, fmtTime } from '../components/ui';
import type { AppCtx } from '../app-types';

const INCIDENT_STATUSES: IncidentStatus[] = [
  'OPEN',
  'INVESTIGATING',
  'PENDING_APPROVAL',
  'ACTIONED',
  'CLOSED',
];

const ACTION_TYPES = [
  'BLOCK_IP',
  'DISABLE_ACCOUNT',
  'ISOLATE_HOST',
];

const PROVIDER_RETRY_COOLDOWN_SECONDS = 15 * 60;

function isProviderRateLimit(error: string | null): boolean {
  const normalized = (error ?? '').toLowerCase();
  return normalized.includes('429') &&
    (normalized.includes('rate limit') || normalized.includes('free-models-per-day'));
}

function investigationFailureMessage(error: string | null): {
  title: string;
  message: string;
} {
  const normalized = (error ?? '').toLowerCase();
  if (isProviderRateLimit(error)) {
    return {
      title: 'OpenRouter free-tier quota reached',
      message: 'OpenRouter rate-limited the configured model attempts. The investigation did not complete, so no analysis or response action was generated. Wait for the provider quota to reset or configure a provider with available quota.',
    };
  }
  if (normalized.includes('401') || normalized.includes('unauthorized')) {
    return {
      title: 'LLM provider authentication failed',
      message: 'The provider rejected its credentials. Check the provider configuration; no analysis or response action was generated.',
    };
  }
  if (normalized.includes('timeout') || normalized.includes('timed out')) {
    return {
      title: 'LLM provider timed out',
      message: 'The investigation could not finish because the provider did not respond in time. No response action was generated.',
    };
  }
  return {
    title: 'Investigation could not complete',
    message: 'The investigation failure was recorded. No response action was generated; see the technical details before retrying.',
  };
}

function formatRetryCountdown(totalSeconds: number): string {
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours) return `${hours}h ${minutes}m`;
  return `${minutes}m ${seconds}s`;
}

function IncidentList({ ctx }: { ctx: AppCtx }) {
  const [bulkRetryBusy, setBulkRetryBusy] = useState(false);
  const [bulkRetryError, setBulkRetryError] = useState('');

  async function retryPending() {
    setBulkRetryBusy(true);
    setBulkRetryError('');
    try {
      const result = await retryPendingIncidents();
      ctx.showToast(
        result.queued
          ? `Queued ${result.queued} pending incident${result.queued === 1 ? '' : 's'} for investigation.`
          : 'No pending investigations to retry.'
      );
      ctx.refresh();
    } catch (e) {
      setBulkRetryError(
        e instanceof Error ? e.message : 'Failed to queue pending investigations'
      );
    } finally {
      setBulkRetryBusy(false);
    }
  }

  if (!ctx.incidents.length) {
    return (
      <div className="glass empty">
        <b>No incidents yet</b>
        <div className="sub" style={{ margin: '6px 0 12px' }}>
          Incidents group correlated alerts. Create one from an alert's detail
          drawer, or via POST /api/incidents.
        </div>
        <button className="btn ghost" onClick={() => ctx.go('alerts')}>
          Browse alerts
        </button>
      </div>
    );
  }
  return (
    <>
      {(ctx.role === 'ADMIN' || ctx.role === 'PLATFORM_ADMIN') && (
        <div style={{ marginBottom: 10 }}>
          <button className="btn" disabled={bulkRetryBusy} onClick={retryPending}>
            {bulkRetryBusy ? 'Queueing…' : 'Retry pending investigations'}
          </button>
          {bulkRetryError && (
            <div role="alert" style={{ color: '#FF2D55', fontSize: 12, marginTop: 8 }}>
              {bulkRetryError}
            </div>
          )}
        </div>
      )}
      <div className="glass" style={{ padding: 0, overflow: 'hidden' }}>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Title</th>
              <th>Source IP</th>
              <th>Severity</th>
              <th>Status</th>
              <th>Alerts</th>
              <th>Confidence</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {ctx.incidents.map((i) => (
              <tr key={i.id} className="r" onClick={() => ctx.openIncident(i.id)}>
                <td className="mono" data-label="ID">{i.incidentId}</td>
                <td data-label="Title">{i.title}</td>
                <td className="mono" data-label="Source IP">{i.srcIp ?? '—'}</td>
                <td data-label="Severity"><SevBadge sev={i.severity} /></td>
                <td data-label="Status">{i.status}</td>
                <td className="mono" data-label="Alerts">{i.alertCount}</td>
                <td className="mono" data-label="Confidence">{i.confidence.toFixed(2)}</td>
                <td className="mono" data-label="Last seen">{fmtTime(i.lastSeen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function ProposeForm({ incident, onDone }: { incident: Incident; onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [actionType, setActionType] = useState('BLOCK_IP');
  const [target, setTarget] = useState('');
  const [tier, setTier] = useState('Tier 1 · High risk');
  const [blast, setBlast] = useState('');
  const [reason, setReason] = useState('');
  const [critic, setCritic] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  const srcIps = [...new Set(incident.alerts.map((a) => a.srcIp))];

  async function submit() {
    if (actionType === 'DISABLE_ACCOUNT' || actionType === 'ISOLATE_HOST') {
      setErr(`${actionType} is not enabled yet. This action was not proposed.`);
      return;
    }
    if (!target.trim()) {
      setErr('Target is required.');
      return;
    }
    setBusy(true);
    setErr('');
    try {
      await proposeAction({
        incidentId: incident.id,
        actionType,
        target: target.trim(),
        tier,
        blastRadius: blast || undefined,
        reason: reason || undefined,
        criticVerdict: critic || undefined,
      });
      setOpen(false);
      onDone();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to propose action');
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <button className="btn" onClick={() => setOpen(true)}>
        Propose response action
      </button>
    );
  }
  return (
    <div className="glass" style={{ marginTop: 12 }}>
      <h2>Propose bounded action</h2>
      <div className="grid2">
        <div className="field">
          <label>Action type</label>
          <select value={actionType} onChange={(e) => setActionType(e.target.value)} style={{ width: '100%' }}>
            {ACTION_TYPES.map((t) => (
              <option key={t} value={t}>{t.replaceAll('_', ' ')}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label>Target</label>
          <input
            type="text"
            style={{ width: '100%' }}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={srcIps[0] ?? 'IP or host'}
            list="incident-targets"
          />
          <datalist id="incident-targets">
            {srcIps.map((ip) => (
              <option key={ip} value={ip} />
            ))}
          </datalist>
        </div>
      </div>
      <div className="grid2">
        <div className="field">
          <label>Risk tier</label>
          <select value={tier} onChange={(e) => setTier(e.target.value)} style={{ width: '100%' }}>
            <option>Tier 1 · High risk</option>
            <option>Tier 2 · Medium risk</option>
            <option>Tier 3 · Low risk</option>
          </select>
        </div>
        <div className="field">
          <label>Blast radius</label>
          <input
            type="text"
            style={{ width: '100%' }}
            value={blast}
            onChange={(e) => setBlast(e.target.value)}
            placeholder="e.g. Limited to observed source"
          />
        </div>
      </div>
      <div className="field">
        <label>Reasoning</label>
        <textarea value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why this action is warranted…" />
      </div>
      <div className="field">
        <label>Critic verdict</label>
        <textarea value={critic} onChange={(e) => setCritic(e.target.value)} placeholder="Independent review opinion…" />
      </div>
      {err && <div style={{ color: '#FF2D55', fontSize: 12, marginBottom: 8 }}>{err}</div>}
      <div style={{ display: 'flex', gap: 8 }}>
        <button className="btn" disabled={busy} onClick={submit}>
          {busy ? 'Submitting…' : 'Submit for approval'}
        </button>
        <button className="btn ghost" onClick={() => setOpen(false)}>Cancel</button>
      </div>
    </div>
  );
}

interface AgentTraceEntry {
  agent: string;
  status: string;
  duration_ms?: number;
  attempts?: number;
  tokens?: number | null;
  error?: string | null;
}

function parseAgentTrace(raw: string | null): AgentTraceEntry[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function AgentTrace({ raw }: { raw: string | null }) {
  const trace = parseAgentTrace(raw);
  if (!trace.length) return null;
  return (
    <div style={{ marginTop: 12 }}>
      <div className="sub" style={{ marginBottom: 6 }}>Agent trace</div>
      <table>
        <thead>
          <tr><th>Agent</th><th>Status</th><th>Duration</th><th>Attempts</th><th>Tokens</th></tr>
        </thead>
        <tbody>
          {trace.map((entry, index) => (
            <tr key={`${entry.agent}-${index}`}>
              <td className="mono" data-label="Agent">{entry.agent}</td>
              <td data-label="Status">
                <span className={`sev ${entry.status === 'success' ? 'LOW' : entry.status === 'skipped' ? 'INFO' : 'HIGH'}`}>
                  {entry.status}
                </span>
                {entry.error ? <div className="sub" style={{ color: '#FF2D55', fontSize: 11 }}>{entry.error}</div> : null}
              </td>
              <td className="mono" data-label="Duration">{entry.duration_ms != null ? `${entry.duration_ms.toFixed(0)} ms` : '—'}</td>
              <td className="mono" data-label="Attempts">{entry.attempts ?? '—'}</td>
              <td className="mono" data-label="Tokens">{entry.tokens ?? '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function IncidentDetail({ ctx, incidentId }: { ctx: AppCtx; incidentId: number }) {
  const [incident, setIncident] = useState<Incident | null>(null);
  const [linkedAlerts, setLinkedAlerts] = useState<Incident['alerts']>([]);
  const [actions, setActions] = useState<ActionItem[]>([]);
  const [err, setErr] = useState('');
  const [retryErr, setRetryErr] = useState('');
  const [pollErr, setPollErr] = useState('');
  const [retryBusy, setRetryBusy] = useState(false);
  const [retryBlockedUntil, setRetryBlockedUntil] = useState(0);
  const [clockNow, setClockNow] = useState(Date.now());

  const load = () => {
    Promise.all([fetchIncident(incidentId), fetchIncidentAlerts(incidentId)])
      .then(([loadedIncident, alerts]) => {
        setIncident(loadedIncident);
        setLinkedAlerts(alerts);
      })
      .catch((e) => setErr(e instanceof Error ? e.message : 'Failed to load incident'));
    fetchActions({ size: 200 })
      .then((p) => setActions(p.content.filter((a) => a.incidentId === incidentId)))
      .catch(() => setActions([]));
  };

  async function retryAnalysis() {
    setRetryBusy(true);
    setRetryErr('');
    try {
      await retryIncidentAnalysis(incidentId);
      const updated = await fetchIncident(incidentId);
      setIncident(updated);
      setRetryBlockedUntil(0);
      ctx.refresh();
      ctx.showToast(updated.analysisPending
        ? `Investigation paused: ${investigationFailureMessage(updated.analysisError).title}.`
        : 'Investigation retry completed.');
    } catch (e) {
      setRetryErr(e instanceof Error ? e.message : 'Failed to retry investigation');
      if (e instanceof ApiError && e.retryAfterSeconds) {
        setRetryBlockedUntil(Date.now() + e.retryAfterSeconds * 1000);
      }
    } finally {
      setRetryBusy(false);
    }
  }

  useEffect(load, [incidentId]); // eslint-disable-line react-hooks/exhaustive-deps

  const updatedAtMs = incident ? Date.parse(incident.updatedAt) : NaN;
  const storedProviderCooldown = incident?.analysisPending &&
    isProviderRateLimit(incident.analysisError) &&
    Number.isFinite(updatedAtMs)
    ? updatedAtMs + PROVIDER_RETRY_COOLDOWN_SECONDS * 1000
    : 0;
  const retryAvailableAt = Math.max(retryBlockedUntil, storedProviderCooldown);
  const retryRemainingSeconds = Math.max(
    0,
    Math.ceil((retryAvailableAt - clockNow) / 1000)
  );

  useEffect(() => {
    if (retryAvailableAt <= Date.now()) return;
    const timer = window.setInterval(() => {
      const currentTime = Date.now();
      setClockNow(currentTime);
      if (currentTime >= retryAvailableAt) window.clearInterval(timer);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [retryAvailableAt]);

  useEffect(() => {
    let active = true;
    let pollCount = 0;
    let timer: ReturnType<typeof window.setTimeout>;

    const poll = async () => {
      try {
        const updated = await fetchIncident(incidentId);
        if (!active) return;
        setIncident(updated);
        setPollErr('');
        pollCount += 1;
        if (updated.status === 'PENDING_APPROVAL') {
          const page = await fetchActions({ size: 200 });
          if (active) {
            setActions(page.content.filter((action) => action.incidentId === incidentId));
            ctx.refresh();
          }
        } else if (
          !updated.analysisPending &&
          (updated.status === 'OPEN' || updated.status === 'INVESTIGATING') &&
          pollCount < 120
        ) {
          timer = window.setTimeout(poll, 3000);
        }
      } catch (e) {
        if (active) {
          setPollErr(e instanceof Error ? e.message : 'Could not refresh investigation status');
          timer = window.setTimeout(poll, 5000);
        }
      }
    };

    timer = window.setTimeout(poll, 3000);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [incidentId]); // eslint-disable-line react-hooks/exhaustive-deps

  if (err) return <div className="glass empty"><b>{err}</b></div>;
  if (!incident) return <div className="glass empty">Loading incident…</div>;

  return (
    <div>
      <div className="sub">
        <span className="link" onClick={() => ctx.go('incident')}>Incidents</span> › {incident.incidentId}
      </div>
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', margin: '8px 0 4px', flexWrap: 'wrap' }}>
        <SevBadge sev={incident.severity} />
        <h1 style={{ margin: 0 }}>{incident.title}</h1>
      </div>
      <div className="sub">
        {incident.status} · {incident.alertCount} alerts · first seen{' '}
        {fmtTime(incident.firstSeen)} UTC · last seen {fmtTime(incident.lastSeen)} UTC
      </div>
      <div style={{ display: 'flex', gap: 6, margin: '10px 0', flexWrap: 'wrap' }}>
        {ctx.incidents.map((i) => (
          <span
            key={i.id}
            className={`chip ${i.id === incident.id ? 'act' : ''}`}
            onClick={() => ctx.openIncident(i.id)}
          >
            {i.incidentId}
          </span>
        ))}
      </div>

      <div className="row2">
        <div style={{ display: 'grid', gap: 12 }}>
          <Glass>
            <h2>Entity relationships</h2>
            <svg viewBox="0 0 500 130" style={{ width: '100%', height: 130 }}>
              <circle cx="70" cy="65" r="26" fill="rgba(255,45,85,.15)" stroke="#FF2D55" />
              <text x="70" y="69" textAnchor="middle" fill="#E6F7FB" fontSize="10">sources</text>
              <text x="70" y="112" textAnchor="middle" fill="#9fb3c8" fontSize="10" className="mono">
                {[...new Set(linkedAlerts.map((a) => a.srcIp))].slice(0, 3).join(', ') || '—'}
              </text>
              <path d="M100 65H200" stroke="#FF2D55" strokeDasharray="4 3" />
              <text x="150" y="58" textAnchor="middle" fill="#c4b5fd" fontSize="10">
                {incident.alerts.map((a) => a.attackType).filter((v, i, s) => s.indexOf(v) === i).slice(0, 3).join(' · ') || 'alerts'}
              </text>
              <rect x="205" y="40" width="90" height="50" rx="10" fill="rgba(139,92,246,.15)" stroke="#8B5CF6" />
              <text x="250" y="69" textAnchor="middle" fill="#E6F7FB" fontSize="10">{incident.incidentId}</text>
              <path d="M300 65H390" stroke="#22D3EE" />
              <rect x="395" y="40" width="80" height="50" rx="8" fill="rgba(34,211,238,.1)" stroke="#22D3EE" />
              <text x="435" y="69" textAnchor="middle" fill="#E6F7FB" fontSize="10">targets</text>
              <text x="435" y="112" textAnchor="middle" fill="#9fb3c8" fontSize="10" className="mono">
                {[...new Set(linkedAlerts.map((a) => a.dstIp))].slice(0, 2).join(', ') || '—'}
              </text>
            </svg>
          </Glass>
          <Glass>
            <h2>Supporting alerts</h2>
            {linkedAlerts.length ? (
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Severity</th>
                    <th>Type</th>
                    <th>Source</th>
                    <th>Occurrences</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {linkedAlerts.map((a) => (
                    <tr key={a.id} className="r" onClick={() => ctx.openAlert(a.id)}>
                      <td className="mono" data-label="ID">{a.alertId}</td>
                      <td data-label="Severity"><SevBadge sev={a.severity} /></td>
                      <td data-label="Type">{a.attackType}</td>
                      <td className="mono" data-label="Source">{a.srcIp}</td>
                      <td className="mono" data-label="Occurrences">{a.occurrenceCount}</td>
                      <td className="mono" data-label="Last seen">{fmtTime(a.lastSeen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="sub">No alerts linked to this incident</div>
            )}
          </Glass>
          <Glass>
            <h2>Timeline</h2>
            <div className="tlx">
              {incident.firstSeen && (
                <div><span className="mono">{fmtTime(incident.firstSeen)}</span> First alert seen</div>
              )}
              {incident.lastSeen && (
                <div><span className="mono">{fmtTime(incident.lastSeen)}</span> Most recent correlated alert</div>
              )}
              {incident.createdAt && (
                <div><span className="mono">{fmtDateTime(incident.createdAt)}</span> Incident created</div>
              )}
              {linkedAlerts.slice(0, 5).map((a) => (
                <div key={a.id}>
                  <span className="mono">{fmtTime(a.timestamp)}</span> {a.attackType} from {a.srcIp} → {a.dstIp}
                </div>
              ))}
            </div>
          </Glass>
        </div>
        <div style={{ display: 'grid', gap: 12, alignContent: 'start' }}>
          <Glass glow>
            <h2>Summary</h2>
            <div style={{ lineHeight: 1.55 }}>{incident.summary ?? 'No analyst summary recorded.'}</div>
            <div className="sub" style={{ marginTop: 8 }}>
              Confidence <b className="mono" style={{ color: '#22D3EE' }}>{incident.confidence.toFixed(2)}</b>{' '}
              · {incident.alertCount} detection{incident.alertCount === 1 ? '' : 's'} grouped
            </div>
            <div style={{ marginTop: 10 }}>
              <label className="sub">Status</label>
              {ctx.role === 'VIEWER' ? (
                <div className="mono" style={{ marginTop: 4 }}>{incident.status.replaceAll('_', ' ')}</div>
              ) : (
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                {INCIDENT_STATUSES.map((s) => (
                  <span
                    key={s}
                    className={`chip ${incident.status === s ? 'act' : ''}`}
                    onClick={async () => {
                      await updateIncidentStatus(incident.id, s).catch(() => {});
                      load();
                      ctx.refresh();
                    }}
                  >
                    {s.replaceAll('_', ' ')}
                  </span>
                ))}
              </div>
              )}
            </div>
          </Glass>
          <Glass glow>
            <h2>AI Investigation</h2>
            {pollErr && (
              <div role="alert" style={{ color: '#FF2D55', fontSize: 12, marginBottom: 8 }}>
                Refresh failed: {pollErr}
              </div>
            )}
            {incident.analysisPending && (
              <div
                role="alert"
                style={{
                  marginBottom: 10,
                  padding: 10,
                  borderRadius: 10,
                  border: '1px solid rgba(255, 176, 32, .35)',
                  background: 'rgba(255, 176, 32, .08)',
                  overflowWrap: 'anywhere',
                }}
              >
                <b style={{ color: '#FFB020' }}>
                  {investigationFailureMessage(incident.analysisError).title}
                </b>
                <div className="sub" style={{ marginTop: 6 }}>
                  {investigationFailureMessage(incident.analysisError).message}
                </div>
                {incident.analysisError && (
                  <details style={{ marginTop: 8 }}>
                    <summary className="sub" style={{ cursor: 'pointer' }}>
                      Technical details
                    </summary>
                    <code
                      className="sub"
                      style={{
                        display: 'block',
                        marginTop: 6,
                        whiteSpace: 'pre-wrap',
                        overflowWrap: 'anywhere',
                      }}
                    >
                      {incident.analysisError}
                    </code>
                  </details>
                )}
                {ctx.role !== 'VIEWER' && (
                  <button
                    className="btn"
                    disabled={retryBusy || retryRemainingSeconds > 0}
                    onClick={retryAnalysis}
                    style={{ marginTop: 8 }}
                  >
                    {retryBusy
                      ? 'Retrying…'
                      : retryRemainingSeconds > 0
                        ? `Retry available in ${formatRetryCountdown(retryRemainingSeconds)}`
                        : 'Retry investigation'}
                  </button>
                )}
                {retryRemainingSeconds > 0 && (
                  <div className="sub" style={{ marginTop: 6 }}>
                    Retry is paused to avoid repeated requests to a rate-limited provider.
                  </div>
                )}
                {retryErr && (
                  <div role="alert" style={{ color: '#FF2D55', fontSize: 12, marginTop: 8 }}>
                    {retryErr}
                  </div>
                )}
              </div>
            )}
            {incident.analysis ? (
              <>
                <div style={{ lineHeight: 1.55 }}>{incident.analysis}</div>
                <div className="sub" style={{ marginTop: 8 }}>
                  MITRE ATT&CK{' '}
                  <b className="mono" style={{ color: '#c4b5fd' }}>
                    {incident.mitreTechnique ?? 'No technique mapped'}
                  </b>
                  {incident.tactic ? ` · ${incident.tactic}` : ''}
                </div>
                {incident.analysisConfidence != null && (
                  <div className="sub" style={{ marginTop: 6 }}>
                    Analysis confidence{' '}
                    <b className="mono" style={{ color: '#22D3EE' }}>
                      {incident.analysisConfidence.toFixed(2)}
                    </b>
                  </div>
                )}
                {incident.severityJustification && (
                  <div className="sub" style={{ marginTop: 6 }}>
                    Severity rationale: {incident.severityJustification}
                  </div>
                )}
                {incident.evidence.length > 0 && (
                  <ul style={{ paddingLeft: 18, lineHeight: 1.5, marginBottom: 0 }}>
                    {incident.evidence.map((item, index) => (
                      <li key={`${index}-${item}`}>{item}</li>
                    ))}
                  </ul>
                )}
                <AgentTrace raw={incident.agentTrace} />
              </>
            ) : !incident.analysisPending ? (
              <div className="sub">
                {incident.status === 'INVESTIGATING'
                  ? 'No investigation result is saved. The incident status alone does not confirm that analysis is still running.'
                  : incident.status === 'OPEN'
                    ? 'Waiting for an investigation worker. This view refreshes automatically.'
                    : 'No investigation analysis is recorded for this incident.'}
                {incident.status === 'INVESTIGATING' && ctx.role !== 'VIEWER' && (
                  <div>
                    <button
                      className="btn"
                      disabled={retryBusy || retryRemainingSeconds > 0}
                      onClick={retryAnalysis}
                      style={{ marginTop: 8 }}
                    >
                      {retryBusy
                        ? 'Retrying…'
                        : retryRemainingSeconds > 0
                          ? `Retry available in ${formatRetryCountdown(retryRemainingSeconds)}`
                          : 'Retry investigation'}
                    </button>
                    {retryErr && (
                      <div role="alert" style={{ color: '#FF2D55', fontSize: 12, marginTop: 8 }}>
                        {retryErr}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ) : null}
          </Glass>
          <Glass>
            <h2>Linked actions</h2>
            {actions.length ? (
              actions.map((a) => (
                <div key={a.id} style={{ marginBottom: 8, fontSize: 12 }}>
                  <span className="mono" style={{ color: '#22D3EE' }}>{a.actionId}</span>{' '}
                  <b>{a.actionType.replaceAll('_', ' ')}</b>{' '}
                  <span className="mono sub">{a.target}</span>{' '}
                  <span className={`sev ${a.status === 'APPROVED' ? 'LOW' : a.status === 'REJECTED' ? 'HIGH' : 'MEDIUM'}`}>
                    {a.status}
                  </span>
                  {a.status === 'PENDING' && ctx.role !== 'VIEWER' && (
                    <span className="link" style={{ marginLeft: 8 }} onClick={() => ctx.openDecide(a)}>
                      decide →
                    </span>
                  )}
                </div>
              ))
            ) : (
              <div className="sub">No response actions proposed yet</div>
            )}
          </Glass>
          {ctx.role !== 'VIEWER' && (
            <ProposeForm incident={incident} onDone={() => { load(); ctx.refresh(); ctx.showToast('Action proposed — awaiting approval'); }} />
          )}
        </div>
      </div>
    </div>
  );
}

export default function IncidentView({ ctx }: { ctx: AppCtx }) {
  if (ctx.selIncidentId != null) {
    return <IncidentDetail ctx={ctx} incidentId={ctx.selIncidentId} />;
  }
  return (
    <div>
      <h1>Incidents</h1>
      <div className="sub">
        {ctx.incSummary?.total ?? 0} incidents · {ctx.incSummary?.byStatus?.OPEN ?? 0} open
      </div>
      <div style={{ marginTop: 12 }}>
        <IncidentList ctx={ctx} />
      </div>
    </div>
  );
}
