import { Glass, SevBadge } from '../components/ui';
import type { AppCtx } from '../app-types';
import type { ActionItem } from '../api/types';

function ActionCard({ a, ctx }: { a: ActionItem; ctx: AppCtx }) {
  return (
    <Glass glow={a.actionId === ctx.pendingActions[0]?.actionId}>
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <b className="mono" style={{ color: '#22D3EE' }}>{a.actionType.replaceAll('_', ' ')}</b>
        <span className="mono">{a.target}</span>
        {a.tier && <span className="tech">{a.tier}</span>}
        <span className="sub" style={{ marginLeft: 'auto', fontSize: 12 }}>
          {a.actionId}
          {a.incidentPublicId && (
            <>
              {' · '}
              <span className="link" onClick={() => ctx.openIncidentByPublicId(a.incidentPublicId!)}>
                {a.incidentPublicId}
              </span>
            </>
          )}
        </span>
      </div>
      {(a.incidentTitle || a.incidentSummary) && (
        <div style={{ marginTop: 12 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <b>{a.incidentTitle ?? a.incidentPublicId}</b>
            {a.tier && <SevBadge sev={a.tier} />}
            {a.mitreTechnique && (
              <span className="tech">{a.mitreTechnique}{a.tactic ? ` · ${a.tactic}` : ''}</span>
            )}
          </div>
          {a.incidentSummary && <div className="sub" style={{ marginTop: 5 }}>{a.incidentSummary}</div>}
        </div>
      )}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, marginTop: 10, fontSize: 12 }}>
        <div>
          <div className="sub">Reasoning</div>
          {a.reason ?? '—'}
        </div>
        <div>
          <div className="sub">Risk</div>
          {a.risk ?? a.blastRadius ?? '—'}
        </div>
      </div>
      {a.alternatives.length > 0 && (
        <div style={{ marginTop: 10, fontSize: 12 }}>
          <div className="sub">Alternatives considered</div>
          {a.alternatives.join(' · ')}
        </div>
      )}
      {a.evidence.length > 0 && (
        <div style={{ marginTop: 10, fontSize: 12 }}>
          <div className="sub">Evidence</div>
          <ul style={{ margin: '4px 0', paddingLeft: 18 }}>
            {a.evidence.slice(0, 5).map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}
          </ul>
        </div>
      )}
      <div style={{ display: 'flex', gap: 8, marginTop: 12, alignItems: 'center' }}>
        {a.status === 'PENDING' && ctx.role !== 'VIEWER' ? (
          <button className="btn" onClick={() => ctx.openDecide(a)}>Review & decide</button>
        ) : a.status === 'PENDING' ? (
          <span className="sub" style={{ fontSize: 12 }}>Read-only access</span>
        ) : (
          <span className="stat" style={{ color: '#FFD60A' }}>◌ {a.status}…</span>
        )}
        {a.decisionComment && (
          <span className="sub" style={{ fontSize: 11 }}>
            “{a.decisionComment}” — {a.decidedBy}
          </span>
        )}
      </div>
    </Glass>
  );
}

export default function Approvals({ ctx }: { ctx: AppCtx }) {
  const pending = ctx.pendingActions;
  return (
    <div>
      <h1>Approvals</h1>
      <div className="sub">
        Bounded actions awaiting an accountable decision · {ctx.actSummary?.pending ?? pending.length} pending
      </div>
      <div style={{ display: 'grid', gap: 12, marginTop: 12 }}>
        {pending.length ? (
          pending.map((a) => <ActionCard key={a.id} a={a} ctx={ctx} />)
        ) : (
          <Glass>
            <div className="empty">
              No actions are awaiting your decision.
              <div style={{ marginTop: 10 }}>
                <button className="btn ghost" onClick={() => ctx.go('incident')}>
                  Open incidents
                </button>
              </div>
            </div>
          </Glass>
        )}
      </div>
    </div>
  );
}
