import { useEffect, useState } from 'react';
import { fetchReport, fetchReportPdf, fetchReports } from '../api/endpoints';
import type { IncidentReport } from '../api/types';
import { Glass, SevBadge, fmtDateTime } from '../components/ui';

function ReportViewer({
  report,
  onBack,
}: {
  report: IncidentReport;
  onBack: () => void;
}) {
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState('');
  const content = report.report;

  async function downloadPdf() {
    setDownloading(true);
    setError('');
    try {
      const blob = await fetchReportPdf(report.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${report.incidentPublicId.toLowerCase()}-report.pdf`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'PDF download failed');
    } finally {
      setDownloading(false);
    }
  }

  return (
    <div>
      <button className="btn ghost" onClick={onBack}>← All reports</button>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', margin: '14px 0 4px' }}>
        <SevBadge sev={report.severity} />
        <h1 style={{ margin: 0 }}>{report.incidentPublicId} · {report.incidentTitle}</h1>
      </div>
      <div className="sub">
        {report.incidentStatus} · Generated {fmtDateTime(report.createdAt)}
      </div>
      <div style={{ margin: '12px 0' }}>
        <button className="btn" disabled={downloading} onClick={downloadPdf}>
          {downloading ? 'Preparing PDF…' : 'Download PDF'}
        </button>
      </div>
      {error && <div className="sub" style={{ color: '#FF2D55', marginBottom: 10 }}>{error}</div>}

      <Glass glow>
        <h2>Executive summary</h2>
        <p style={{ lineHeight: 1.6 }}>{content.executiveSummary}</p>
        <h2>Attack description</h2>
        <p style={{ lineHeight: 1.6 }}>{content.attackDescription}</p>
        <h2>MITRE ATT&CK mapping</h2>
        <div className="mono" style={{ color: '#c4b5fd' }}>
          {content.mitreMapping.techniqueId ?? 'No technique mapped'}
          {content.mitreMapping.tactic ? ` · ${content.mitreMapping.tactic}` : ''}
        </div>
        {content.mitreMapping.rationale && (
          <div className="sub" style={{ marginTop: 5 }}>{content.mitreMapping.rationale}</div>
        )}
        {content.threatIntelligence && (
          <>
            <h2>Threat intelligence</h2>
            <div style={{ lineHeight: 1.6, whiteSpace: 'pre-wrap' }}>{content.threatIntelligence}</div>
          </>
        )}
        {content.riskAssessment && (
          <>
            <h2>Risk assessment</h2>
            <div style={{ lineHeight: 1.6, whiteSpace: 'pre-wrap' }}>{content.riskAssessment}</div>
          </>
        )}
      </Glass>

      <div className="grid2" style={{ marginTop: 12 }}>
        <Glass>
          <h2>Timeline</h2>
          {content.timeline.length ? (
            <table>
              <thead><tr><th>Timestamp</th><th>Event</th></tr></thead>
              <tbody>
                {content.timeline.map((event, index) => (
                  <tr key={`${event.timestamp}-${index}`}>
                    <td className="mono" data-label="Timestamp">{fmtDateTime(event.timestamp)}</td>
                    <td data-label="Event">{event.event}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <div className="sub">No timestamped events are available.</div>}
        </Glass>
        <Glass>
          <h2>Affected assets</h2>
          <ul>{content.affectedAssets.map((asset) => <li className="mono" key={asset}>{asset}</li>)}</ul>
          {!content.affectedAssets.length && <div className="sub">No assets recorded.</div>}
          <h2>Actions taken</h2>
          <ul>{content.actionsTaken.map((action, index) => <li key={`${index}-${action}`}>{action}</li>)}</ul>
          {!content.actionsTaken.length && <div className="sub">No action outcome recorded.</div>}
        </Glass>
        <Glass>
          <h2>Prioritized recommendations</h2>
          {content.recommendations.map((item, index) => (
            <div key={`${index}-${item.recommendation}`} style={{ marginBottom: 12 }}>
              <span className={`sev ${item.priority}`}>{item.priority}</span>{' '}
              <b>{item.recommendation}</b>
              <div className="sub" style={{ marginTop: 4 }}>{item.rationale}</div>
            </div>
          ))}
          {!content.recommendations.length && <div className="sub">No recommendations recorded.</div>}
        </Glass>
        <Glass>
          <h2>Lessons learned</h2>
          <ul>{content.lessonsLearned.map((lesson, index) => <li key={`${index}-${lesson}`}>{lesson}</li>)}</ul>
          {!content.lessonsLearned.length && <div className="sub">No lessons recorded.</div>}
          <h2>Data gaps</h2>
          {content.dataGaps.length ? (
            <ul>{content.dataGaps.map((gap, index) => <li key={`${index}-${gap}`}>{gap}</li>)}</ul>
          ) : <div className="sub">No data gaps recorded.</div>}
        </Glass>
      </div>
    </div>
  );
}

export default function Reports() {
  const [reports, setReports] = useState<IncidentReport[]>([]);
  const [selected, setSelected] = useState<IncidentReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    fetchReports()
      .then(setReports)
      .catch((e) => setError(e instanceof Error ? e.message : 'Failed to load reports'))
      .finally(() => setLoading(false));
  }, []);

  async function openReport(id: number) {
    setError('');
    try {
      setSelected(await fetchReport(id));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load report');
    }
  }

  if (selected) {
    return <ReportViewer report={selected} onBack={() => setSelected(null)} />;
  }

  return (
    <div>
      <h1>Incident reports</h1>
      <div className="sub">Grounded summaries generated after response decisions are resolved.</div>
      {error && <div className="glass" style={{ marginTop: 12, color: '#FF2D55' }}>{error}</div>}
      <div style={{ marginTop: 12 }}>
        {loading ? (
          <div className="glass empty">Loading reports…</div>
        ) : reports.length ? (
          <div className="glass" style={{ padding: 0, overflow: 'hidden' }}>
            <table>
              <thead>
                <tr><th>Report</th><th>Incident</th><th>Severity</th><th>Status</th><th>Generated</th></tr>
              </thead>
              <tbody>
                {reports.map((report) => (
                  <tr key={report.id} className="r" onClick={() => void openReport(report.id)}>
                    <td className="mono" data-label="Report">{report.incidentPublicId}</td>
                    <td data-label="Incident">{report.incidentTitle}</td>
                    <td data-label="Severity"><SevBadge sev={report.severity} /></td>
                    <td data-label="Status">{report.incidentStatus}</td>
                    <td className="mono" data-label="Generated">{fmtDateTime(report.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="glass empty">
            <b>No incident reports yet</b>
            <div className="sub" style={{ margin: '8px auto', maxWidth: 520 }}>
              A report is stored when an investigation action is approved and simulated, or rejected.
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
