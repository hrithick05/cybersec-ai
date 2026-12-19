import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ApiError,
  clearSession,
  getRole,
  getTenant,
  getTenantName,
  getToken,
  getUser,
  login as apiLogin,
  SESSION_EXPIRED_EVENT,
} from './api/client';
import {
  createIncident,
  decideAction,
  fetchApprovals,
  fetchActionHistory,
  fetchActionSummary,
  fetchAuditLogs,
  fetchAlert,
  fetchAlertSummary,
  fetchBlockedIps,
  fetchHealth,
  fetchIncident,
  fetchIncidents,
  fetchIncidentSummary,
  fetchRecentAlerts,
  updateAlertStatus,
} from './api/endpoints';
import type {
  ActionItem,
  ActionSummary,
  AuditLog,
  Alert,
  AlertStatus,
  AlertSummary,
  Health,
  Incident,
  IncidentSummary,
  BlockedIp,
} from './api/types';
import { useAlertStream } from './hooks/useAlertStream';
import { SevBadge, fmtDateTime, initials } from './components/ui';
import type { AppCtx, ViewId } from './app-types';
import Overview from './views/Overview';
import AlertsView from './views/Alerts';
import IncidentView from './views/Incident';
import Approvals from './views/Approvals';
import History from './views/History';
import Admin from './views/Admin';
import Reports from './views/Reports';
import { Coverage, HealthView, Models } from './views/Misc';
import ExternalValidation from './views/ExternalValidation';
import Orgs from './views/Orgs';

const NAV: [ViewId, string][] = [
  ['overview', 'Overview'],
  ['alerts', 'Live Alerts'],
  ['incident', 'Incidents'],
  ['approvals', 'Approvals'],
  ['history', 'Actions History'],
  ['reports', 'Reports'],
  ['coverage', 'Detection Coverage'],
  ['models', 'Models'],
  ['health', 'System Health'],
  ['eval', 'External Validation'],
  ['adminv', 'Admin'],
  ['orgs', 'Organizations'],
];

function Logo() {
  return (
    <div className="wm">
      <svg width="24" height="24" viewBox="0 0 24 24">
        <path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z" fill="none" stroke="#22D3EE" strokeWidth="1.8" />
        <circle cx="12" cy="11" r="3" fill="#8B5CF6" />
      </svg>
      Aegis<b>Mesh</b>
    </div>
  );
}

function LoginView({ onLogin }: { onLogin: (u: string, p: string) => Promise<void> }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr('');
    try {
      await onLogin(username, password);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : 'Login failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ display: 'grid', placeItems: 'center', height: '100%', position: 'relative', zIndex: 1 }}>
      <form className="glass glow" style={{ width: 380, padding: 28 }} onSubmit={submit}>
        <Logo />
        <div className="mono sub" style={{ marginBottom: 16 }}>
          Backend: Spring Boot · Kafka alerts.detected → REST + STOMP
        </div>
        <div className="field">
          <label>Username</label>
          <input
            type="text"
            style={{ width: '100%' }}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoFocus
          />
        </div>
        <div className="field">
          <label>Password</label>
          <input
            type="password"
            style={{ width: '100%' }}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
        {err && <div style={{ color: '#FF2D55', fontSize: 12, marginBottom: 8 }}>{err}</div>}
        <button className="btn" style={{ width: '100%' }} disabled={busy}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
        <div className="sub" style={{ marginTop: 10, fontSize: 11 }}>
          Credentials come from ADMIN_USERNAME / ADMIN_PASSWORD on the backend.
        </div>
      </form>
    </div>
  );
}

function AlertDrawer({
  alertId,
  ctx,
  onClose,
  onChanged,
}: {
  alertId: number;
  ctx: AppCtx;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [alert, setAlert] = useState<Alert | null>(null);
  const [err, setErr] = useState('');
  const [incTitle, setIncTitle] = useState('');
  const [showIncForm, setShowIncForm] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setAlert(null);
    setErr('');
    setShowIncForm(false);
    fetchAlert(alertId)
      .then((a) => {
        setAlert(a);
        setIncTitle(`${a.attackType} from ${a.srcIp}`);
      })
      .catch((e) => setErr(e instanceof Error ? e.message : 'Failed to load alert'));
  }, [alertId]);

  async function setStatus(status: AlertStatus) {
    if (!alert) return;
    try {
      await updateAlertStatus(alert.id, status);
      setAlert({ ...alert, status });
      onChanged();
      ctx.showToast(`Alert ${alert.alertId} → ${status}`);
    } catch (e) {
      ctx.showToast(e instanceof Error ? e.message : 'Status update failed');
    }
  }

  async function submitIncident() {
    if (!alert || !incTitle.trim()) return;
    setBusy(true);
    try {
      const inc = await createIncident({
        title: incTitle.trim(),
        alertIds: [alert.id],
      });
      ctx.showToast(`Created ${inc.incidentId}`);
      setShowIncForm(false);
      onChanged();
      ctx.openIncident(inc.id);
    } catch (e) {
      ctx.showToast(e instanceof Error ? e.message : 'Failed to create incident');
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="scrim show" onClick={onClose} />
      <div className="drawer show">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h1 className="mono">{alert?.alertId ?? `#${alertId}`}</h1>
          <button className="btn ghost" onClick={onClose}>Close</button>
        </div>
        {err && <div style={{ color: '#FF2D55', margin: '10px 0' }}>{err}</div>}
        {!alert && !err && <div className="sub">Loading…</div>}
        {alert && (
          <>
            <div style={{ margin: '8px 0 14px' }}>
              <SevBadge sev={alert.severity} /> <b>{alert.attackType}</b>
            </div>
            <div className="kv">
              <span>Alert time</span><span className="mono">{fmtDateTime(alert.timestamp)}</span>
              <span>Source</span><span className="mono">{alert.srcIp}</span>
              <span>Destination</span><span className="mono">{alert.dstIp}</span>
              <span>Confidence</span><span className="mono">{alert.confidence.toFixed(4)}</span>
              <span>Model</span><span className="mono">{alert.modelVersion ?? '—'}</span>
              <span>Status</span><span>{alert.status}</span>
              <span>Ingested</span><span className="mono">{fmtDateTime(alert.createdAt)}</span>
            </div>
            <h2 style={{ marginTop: 16 }}>Triage</h2>
            {ctx.role !== 'VIEWER' && (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {(['ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'] as AlertStatus[]).map((s) => (
                <span
                  key={s}
                  className={`chip ${alert.status === s ? 'act' : ''}`}
                  onClick={() => setStatus(s)}
                >
                  {s.replaceAll('_', ' ')}
                </span>
              ))}
            </div>
            )}
            <h2 style={{ marginTop: 16 }}>Correlate</h2>
            {ctx.role !== 'VIEWER' && (showIncForm ? (
              <div className="glass" style={{ padding: 12 }}>
                <div className="field">
                  <label>Incident title</label>
                  <input
                    type="text"
                    style={{ width: '100%' }}
                    value={incTitle}
                    onChange={(e) => setIncTitle(e.target.value)}
                  />
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button className="btn" disabled={busy} onClick={submitIncident}>
                    {busy ? 'Creating…' : 'Create incident'}
                  </button>
                  <button className="btn ghost" onClick={() => setShowIncForm(false)}>Cancel</button>
                </div>
              </div>
            ) : (
              <button className="btn ghost" onClick={() => setShowIncForm(true)}>
                Create incident from this alert
              </button>
            ))}
            <h2 style={{ marginTop: 16 }}>Raw event</h2>
            <pre className="mono">{
`{
  <span className="k">"alert_id"</span>: <span className="s">"${alert.alertId}"</span>,
  <span className="k">"event_id"</span>: <span className="s">"${alert.eventId}"</span>,
  <span className="k">"src_ip"</span>: <span className="s">"${alert.srcIp}"</span>,
  <span className="k">"dst_ip"</span>: <span className="s">"${alert.dstIp}"</span>,
  <span className="k">"attack_type"</span>: <span className="s">"${alert.attackType}"</span>,
  <span className="k">"confidence"</span>: <span className="n">${alert.confidence}</span>,
  <span className="k">"severity"</span>: <span className="s">"${alert.severity}"</span>,
  <span className="k">"model_version"</span>: <span className="s">${alert.modelVersion ? `"${alert.modelVersion}"` : 'null'}</span>
}`
            }</pre>
          </>
        )}
      </div>
    </>
  );
}

function DecideModal({
  action,
  onClose,
  onDone,
}: {
  action: ActionItem;
  onClose: () => void;
  onDone: (msg: string) => void;
}) {
  const [comment, setComment] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirmDecision, setConfirmDecision] = useState<
    'APPROVED' | 'REJECTED' | null
  >(null);

  async function finalize(decision: 'APPROVED' | 'REJECTED') {
    setBusy(true);
    try {
      await decideAction(action.id, decision, comment.trim());
      onDone(`${decision === 'APPROVED' ? 'Approved' : 'Rejected'} · ${action.actionId} recorded in Actions History`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Decision failed');
      setBusy(false);
    }
  }

  return (
    <>
      <div className="scrim show" onClick={onClose} />
      <div className="modal glass glow show">
        {confirmDecision ? (
          <div role="alertdialog" aria-modal="true" aria-labelledby="decision-confirm-title">
            <h1 id="decision-confirm-title">Confirm {confirmDecision.toLowerCase()}</h1>
            <div className="sub">
              {confirmDecision === 'APPROVED'
                ? `This records approval for a simulated block of ${action.target}. No firewall is modified.`
                : 'This records rejection; no simulated block will be created.'}
            </div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 18 }}>
              <button
                className="btn ghost"
                disabled={busy}
                onClick={() => setConfirmDecision(null)}
              >
                Back
              </button>
              <button
                className={confirmDecision === 'APPROVED' ? 'btn' : 'btn red'}
                disabled={busy}
                onClick={() => void finalize(confirmDecision)}
              >
                {busy ? 'Recording…' : `Confirm ${confirmDecision.toLowerCase()}`}
              </button>
            </div>
          </div>
        ) : (
          <>
            <h1>
              {action.actionType.replaceAll('_', ' ')}{' '}
              <span className="mono" style={{ fontSize: 14, color: '#22D3EE' }}>{action.target}</span>
            </h1>
            <div className="sub" style={{ marginBottom: 10 }}>
              {action.tier ?? 'Unrated'} · Risk: {action.risk ?? action.blastRadius ?? 'not assessed'}
            </div>
            {action.reason && <div className="sub" style={{ marginBottom: 8 }}>Reason: {action.reason}</div>}
            <div className="sub">Accountability comment (required)</div>
            <textarea
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder="Justify this decision for the audit trail…"
            />
            <div id="cerr" style={{ color: '#FF2D55', fontSize: 12, minHeight: 16, marginTop: 4 }}>{err}</div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 8 }}>
              <button className="btn ghost" onClick={onClose}>Cancel</button>
              <button
                className="btn red"
                disabled={busy}
                onClick={() => {
                  if (!comment.trim()) {
                    setErr('An accountability comment is required before deciding.');
                    return;
                  }
                  setErr('');
                  setConfirmDecision('REJECTED');
                }}
              >
                Reject
              </button>
              <button
                className="btn"
                disabled={busy}
                onClick={() => {
                  if (!comment.trim()) {
                    setErr('An accountability comment is required before deciding.');
                    return;
                  }
                  setErr('');
                  setConfirmDecision('APPROVED');
                }}
              >
                Approve
              </button>
            </div>
          </>
        )}
      </div>
    </>
  );
}

function CtaBar({ ctx }: { ctx: AppCtx }) {
  const pending = ctx.actSummary?.pending ?? ctx.pendingActions.length;
  let inner: React.ReactNode = null;
  switch (ctx.view) {
    case 'overview':
      inner = (
        <>
          <span className="note">
            {ctx.backendUp
              ? ctx.health?.status === 'UP'
                ? `${ctx.wsLive && !ctx.paused ? 'STREAMING' : 'POLLING'} · ${ctx.alerts.length} alerts loaded`
                : `BACKEND RESPONDS · HEALTH ${ctx.health?.status ?? 'UNKNOWN'}`
              : 'BACKEND UNREACHABLE'}
          </span>
          <button className="btn red" onClick={() => {
            const top = ctx.alerts.find((a) => a.severity === 'CRITICAL') ?? ctx.alerts[0];
            if (top) ctx.openAlert(top.id);
          }}>
            Open most urgent alert
          </button>
        </>
      );
      break;
    case 'alerts':
      inner = (
        <>
          <span className="note">{ctx.filteredAlerts.length} shown</span>
          <button className="btn" onClick={() => ctx.filteredAlerts[0] && ctx.openAlert(ctx.filteredAlerts[0].id)}>
            Open top alert
          </button>
        </>
      );
      break;
    case 'approvals':
      inner = pending ? (
        <>
          <span className="note">{pending} awaiting decision</span>
          <button className="btn" onClick={() => ctx.pendingActions[0] && ctx.openDecide(ctx.pendingActions[0])}>
            Review next action
          </button>
        </>
      ) : (
        <>
          <span className="note">Queue clear</span>
          <button className="btn" onClick={() => ctx.go('history')}>View history</button>
        </>
      );
      break;
    case 'incident':
      inner = ctx.selIncidentId != null ? (
        <>
          <span className="note">Incident detail</span>
          <button className="btn" onClick={() => ctx.go('approvals')}>Open approvals</button>
        </>
      ) : (
        <button className="btn" onClick={() => ctx.go('alerts')}>Browse alerts</button>
      );
      break;
    case 'history':
      inner = <button className="btn" onClick={() => ctx.go('overview')}>Back to command view</button>;
      break;
    default:
      inner = (
        <button className="btn" onClick={() => ctx.go(ctx.side === 'admin' ? 'adminv' : 'overview')}>
          {ctx.side === 'admin' ? 'Open admin console' : 'Back to command view'}
        </button>
      );
  }
  return <div className="cta">{inner}</div>;
}

export default function App() {
  const [user, setUser] = useState<string | null>(getToken() ? getUser() : null);
  const [role, setRole] = useState<string | null>(getToken() ? getRole() : null);
  const [tenant, setTenant] = useState<string>(getToken() ? (getTenant() ?? 'default') : 'default');
  const [tenantName, setTenantName] = useState<string>(
    getToken() ? (getTenantName() ?? getTenant() ?? 'default') : 'default'
  );
  const [view, setView] = useState<ViewId>('overview');
  const [side, setSide] = useState<'analyst' | 'admin'>('analyst');
  const [streamOn, setStreamOn] = useState(true);
  const [paused, setPaused] = useState(false);
  const [reduce, setReduce] = useState(false);
  const [q, setQ] = useState('');
  const [sev, setSev] = useState('ALL');
  const [type, setType] = useState('ALL');
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [freshIds, setFreshIds] = useState<Set<number>>(new Set());
  const [alertSummary, setAlertSummary] = useState<AlertSummary | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [incSummary, setIncSummary] = useState<IncidentSummary | null>(null);
  const [pendingActions, setPendingActions] = useState<ActionItem[]>([]);
  const [history, setHistory] = useState<ActionItem[]>([]);
  const [blockedIps, setBlockedIps] = useState<BlockedIp[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [actSummary, setActSummary] = useState<ActionSummary | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [backendUp, setBackendUp] = useState(false);
  const [wsLive, setWsLive] = useState(false);
  const [selAlertId, setSelAlertId] = useState<number | null>(null);
  const [selIncidentId, setSelIncidentId] = useState<number | null>(null);
  const [decideTarget, setDecideTarget] = useState<ActionItem | null>(null);
  const [toast, setToast] = useState<{ msg: string; n: number } | null>(null);
  const freshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const expireSession = () => {
      setUser(null);
      setRole(null);
      setTenant('default');
      setTenantName('default');
      setView('overview');
      setSelAlertId(null);
      setSelIncidentId(null);
      setDecideTarget(null);
    };
    window.addEventListener(SESSION_EXPIRED_EVENT, expireSession);
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, expireSession);
  }, []);

  const showToast = useCallback((msg: string) => {
    setToast({ msg, n: Date.now() });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 2600);
    return () => clearTimeout(t);
  }, [toast]);

  const refresh = useCallback(async () => {
    let up = true;
    const safe = <T,>(p: Promise<T>, fallback: T): Promise<T> =>
      p.catch((error: unknown) => {
        if (!(error instanceof ApiError)) up = false;
        return fallback;
      });
    const [recent, as, is, incSum, approvals, actSum, hist, blocks, audits, h] = await Promise.all([
      safe(fetchRecentAlerts(200), [] as Alert[]),
      safe(fetchAlertSummary(), null as AlertSummary | null),
      safe(fetchIncidents({ size: 100 }), { content: [] } as { content: Incident[] }),
      safe(fetchIncidentSummary(), null as IncidentSummary | null),
      safe(fetchApprovals(200), { content: [] } as { content: ActionItem[] }),
      safe(fetchActionSummary(), null as ActionSummary | null),
      safe(fetchActionHistory(100), [] as ActionItem[]),
      safe(fetchBlockedIps(), [] as BlockedIp[]),
      safe(fetchAuditLogs(200), [] as AuditLog[]),
      safe(fetchHealth(), null as Health | null),
    ]);
    setAlerts(recent);
    setAlertSummary(as);
    setIncidents(is.content);
    setIncSummary(incSum);
    setPendingActions(approvals.content);
    setActSummary(actSum);
    setHistory(hist);
    setBlockedIps(blocks);
    setAuditLogs(audits);
    setHealth(h);
    setBackendUp(up);
  }, []);

  useEffect(() => {
    if (!user) return;
    void refresh();
    const t = setInterval(() => void refresh(), 5000);
    return () => clearInterval(t);
  }, [user, refresh]);

  const onWsAlert = useCallback((a: Alert) => {
    setAlerts((prev) => {
      if (prev.some((x) => x.id === a.id)) return prev;
      return [a, ...prev].slice(0, 500);
    });
    setFreshIds((prev) => new Set(prev).add(a.id));
    if (freshTimer.current) clearTimeout(freshTimer.current);
    freshTimer.current = setTimeout(() => setFreshIds(new Set()), 4000);
    // keep aggregates fresh without a full reload storm
    void fetchAlertSummary().then(setAlertSummary).catch(() => {});
  }, []);

  useAlertStream(!!user && streamOn, onWsAlert);

  // Track WS connection state via a lightweight probe: the hook reconnects
  // internally; we approximate liveness by recent alert flow + backend reachability.
  useEffect(() => {
    setWsLive(streamOn && backendUp && health?.status === 'UP');
  }, [streamOn, backendUp, health?.status, alerts.length]);

  const filteredAlerts = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return alerts.filter((a) => {
      if (sev !== 'ALL' && a.severity !== sev) return false;
      if (type !== 'ALL' && a.attackType !== type) return false;
      if (!needle) return true;
      return [a.srcIp, a.dstIp, a.alertId, a.attackType, a.eventId]
        .some((v) => v.toLowerCase().includes(needle));
    });
  }, [alerts, sev, type, q]);

  const incidentPublicToId = useCallback(
    (publicId: string): number | null => {
      const inc = incidents.find((i) => i.incidentId === publicId);
      if (inc) return inc.id;
      const num = Number(publicId.replace(/\D/g, ''));
      return Number.isFinite(num) ? num : null;
    },
    [incidents]
  );

  const ctx: AppCtx = {
    user: user ?? '',
    role: role ?? '',
    tenant,
    view,
    go: (v) => {
      setView(v);
      if (v !== 'incident') setSelIncidentId(null);
      closePanels();
    },
    side,
    setSide: (s) => {
      setSide(s);
      setView(s === 'admin' ? 'adminv' : 'overview');
    },
    streamOn,
    setStreamOn,
    wsLive,
    paused,
    setPaused,
    reduce,
    setReduce,
    q,
    setQ,
    sev,
    setSev,
    type,
    setType,
    alerts,
    freshIds,
    alertSummary,
    incidents,
    incSummary,
    pendingActions,
    history,
    blockedIps,
    auditLogs,
    actSummary,
    health,
    backendUp,
    filteredAlerts,
    selAlertId,
    selIncidentId,
    openAlert: (id) => setSelAlertId(id),
    closePanels: () => {
      setSelAlertId(null);
      setDecideTarget(null);
    },
    openIncident: (id) => {
      setSelIncidentId(id);
      setView('incident');
      setSelAlertId(null);
      setDecideTarget(null);
    },
    openIncidentByPublicId: (publicId) => {
      const id = incidentPublicToId(publicId);
      if (id != null) {
        // fetch even if not in the current page of incidents
        fetchIncident(id)
          .then((inc) => {
            setIncidents((prev) => (prev.some((i) => i.id === inc.id) ? prev : [inc, ...prev]));
            setSelIncidentId(id);
            setView('incident');
          })
          .catch(() => showToast(`Incident ${publicId} not found`));
      } else {
        showToast(`Unknown incident ${publicId}`);
      }
    },
    openDecide: (a) => setDecideTarget(a),
    refresh,
    showToast,
    logout: () => {
      clearSession();
      setUser(null);
      setRole(null);
    },
  };

  function closePanels() {
    setSelAlertId(null);
    setDecideTarget(null);
  }

  async function handleLogin(u: string, p: string) {
    await apiLogin(u, p);
    setUser(getUser());
    setRole(getRole());
    setTenant(getTenant() ?? 'default');
    setTenantName(getTenantName() ?? getTenant() ?? 'default');
    setView('overview');
  }

  if (!user) {
    return (
      <div id="app" style={{ display: 'block' }}>
        <LoginView onLogin={handleLogin} />
      </div>
    );
  }

  const pendingCount = actSummary?.pending ?? pendingActions.length;
  const drawerOpen = selAlertId != null;
  const modalOpen = decideTarget != null;

  return (
    <div id="app" className={reduce ? 'reduce' : ''}>
      <header className="top">
        <Logo />
        <input
          className="search"
          placeholder="Search IP, alert, incident…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <span
          className={`pill ${streamOn && !paused ? 'on' : 'off'}`}
          onClick={() => setStreamOn(!streamOn)}
          title="Toggle live WebSocket stream"
        >
          <span className="dot"></span>
          <span>{!streamOn ? 'DISCONNECTED' : paused ? 'PAUSED' : 'STREAMING'}</span>
        </span>
        <span className="tech" title={`Tenant: ${tenant}`}>
          {tenantName}
        </span>
        <span className="tl">
          <svg width="34" height="18" viewBox="0 0 34 18">
            <path d="M3 16a14 14 0 0128 0" stroke="#1b2536" strokeWidth="4" fill="none" />
            <path d="M3 16a14 14 0 0122-11" stroke="#FF8A00" strokeWidth="4" fill="none" />
          </svg>
          {backendUp ? 'NOMINAL' : 'OFFLINE'}
        </span>
        <span className="tog" onClick={() => setReduce(!reduce)}>
          <span className={`sw ${reduce ? 'on' : ''}`}></span>Reduce effects
        </span>
        <div className="sides">
          <button className={side === 'analyst' ? 'act' : ''} onClick={() => setSide('analyst')}>Analyst</button>
          <button className={side === 'admin' ? 'act' : ''} onClick={() => setSide('admin')}>Admin</button>
        </div>
        <div className="av" title={`${user} · Sign out`} onClick={ctx.logout}>
          {initials(user)}
        </div>
      </header>

      <nav className="side">
        {NAV.filter(([id]) =>
          (id !== 'eval' || ['ANALYST', 'ADMIN', 'VIEWER', 'PLATFORM_ADMIN'].includes(role ?? ''))
          && (id !== 'adminv' || role !== 'VIEWER')
          && (id !== 'orgs' || role === 'PLATFORM_ADMIN')
        ).map(([id, label]) => (
          <div
            key={id}
            className={`nav ${view === id ? 'act' : ''}`}
            onClick={() => {
              setView(id);
              if (id !== 'incident') setSelIncidentId(null);
              closePanels();
            }}
          >
            {label}
            {id === 'approvals' && pendingCount > 0 && (
              <span className="badge">{pendingCount}</span>
            )}
          </div>
        ))}
      </nav>

      <main>
        {view === 'overview' && <Overview ctx={ctx} />}
        {view === 'alerts' && <AlertsView ctx={ctx} />}
        {view === 'incident' && <IncidentView ctx={ctx} />}
        {view === 'approvals' && <Approvals ctx={ctx} />}
        {view === 'history' && <History ctx={ctx} />}
        {view === 'reports' && <Reports />}
        {view === 'coverage' && <Coverage />}
        {view === 'models' && <Models />}
        {view === 'health' && <HealthView ctx={ctx} />}
        {view === 'eval' && <ExternalValidation ctx={ctx} />}
        {view === 'adminv' && <Admin ctx={ctx} />}
        {view === 'orgs' && <Orgs ctx={ctx} />}
      </main>

      <CtaBar ctx={ctx} />

      {drawerOpen && (
        <AlertDrawer
          alertId={selAlertId}
          ctx={ctx}
          onClose={closePanels}
          onChanged={() => void refresh()}
        />
      )}
      {modalOpen && decideTarget && (
        <DecideModal
          action={decideTarget}
          onClose={closePanels}
          onDone={(msg) => {
            closePanels();
            showToast(msg);
            void refresh();
          }}
        />
      )}
      {toast && <div className="toast show">{toast.msg}</div>}
    </div>
  );
}
