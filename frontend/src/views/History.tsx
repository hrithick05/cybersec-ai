import { SevBadge, fmtDateTime } from '../components/ui';
import type { AppCtx } from '../app-types';

export default function History({ ctx }: { ctx: AppCtx }) {
  return (
    <div>
      <h1>Actions History</h1>
      <div className="sub">Simulated blocks and the immutable decision audit trail</div>
      <h2 style={{ marginTop: 16 }}>Blocked IPs (simulated)</h2>
      <div className="glass" style={{ padding: 0, marginTop: 12, overflow: 'hidden' }}>
        {ctx.blockedIps.length ? (
          <table>
            <thead>
              <tr><th>Recorded</th><th>Target</th><th>Mode</th><th>Expires</th><th>Action</th><th>Incident</th></tr>
            </thead>
            <tbody>
              {ctx.blockedIps.map((item) => (
                <tr key={item.id}>
                  <td className="mono">{fmtDateTime(item.createdAt)}</td>
                  <td className="mono">{item.target}</td>
                  <td><span className="stat">{item.mode}</span></td>
                  <td className="mono">
                    {item.expiresAt
                      ? `${fmtDateTime(item.expiresAt)}${new Date(item.expiresAt).getTime() <= Date.now() ? ' (expired)' : ''}`
                      : 'No expiry'}
                  </td>
                  <td className="mono">{item.actionPublicId}</td>
                  <td>
                    {item.incidentPublicId ? (
                      <span className="link" onClick={() => ctx.openIncidentByPublicId(item.incidentPublicId!)}>
                        {item.incidentPublicId}
                      </span>
                    ) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <div className="empty">No simulated blocks recorded.</div>}
      </div>
      <h2 style={{ marginTop: 18 }}>Audit trail</h2>
      <div className="glass" style={{ padding: 0, marginTop: 12, overflow: 'hidden' }}>
        {ctx.auditLogs.length ? (
          <table>
            <thead>
              <tr>
                <th>Decided</th><th>Action</th><th>Target</th><th>Decision</th><th>Approver</th><th>Comment</th>
              </tr>
            </thead>
            <tbody>
              {ctx.auditLogs.map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">{fmtDateTime(entry.createdAt)}</td>
                  <td className="mono">{entry.actionType}</td>
                  <td className="mono">{entry.target}</td>
                  <td>{entry.decision}</td>
                  <td>{entry.actor}</td>
                  <td style={{ whiteSpace: 'normal' }}>{entry.comment}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <div className="empty">No approval decisions recorded.</div>}
      </div>
      <h2 style={{ marginTop: 18 }}>Decision summary</h2>
      <div className="glass" style={{ padding: 0, marginTop: 12, overflow: 'hidden' }}>
        {ctx.history.length ? (
          <table>
            <thead>
              <tr>
                <th>Decided</th>
                <th>Action</th>
                <th>Target</th>
                <th>Incident</th>
                <th>Outcome</th>
                <th>Approver</th>
                <th>Comment</th>
              </tr>
            </thead>
            <tbody>
              {ctx.history.map((h) => (
                <tr key={h.id}>
                  <td className="mono" data-label="Decided">{fmtDateTime(h.decidedAt)}</td>
                  <td className="mono" data-label="Action">{h.actionId} · {h.actionType.replaceAll('_', ' ')}</td>
                  <td className="mono" data-label="Target">{h.target}</td>
                  <td data-label="Incident">
                    {h.incidentPublicId ? (
                      <span className="link" onClick={() => ctx.openIncidentByPublicId(h.incidentPublicId!)}>
                        {h.incidentPublicId}
                      </span>
                    ) : '—'}
                  </td>
                  <td data-label="Outcome">
                    <SevBadge sev={h.status === 'APPROVED' ? 'LOW' : 'HIGH'} />{' '}
                    <span style={{ fontSize: 10, fontWeight: 800 }}>{h.status}</span>
                  </td>
                  <td data-label="Approver">{h.decidedBy ?? '—'}</td>
                  <td style={{ whiteSpace: 'normal' }} data-label="Comment">{h.decisionComment ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="empty">No decisions recorded yet.</div>
        )}
      </div>
    </div>
  );
}
