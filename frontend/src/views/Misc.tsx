import { useEffect, useState } from 'react';
import {
  fetchAgentStatus,
  fetchDetectionCoverage,
  fetchModelStatus,
} from '../api/endpoints';
import type {
  AgentStatus,
  CoverageRule,
  DetectionCoverage,
  ModelStatus,
} from '../api/types';
import { Glass, fmtDateTime } from '../components/ui';
import type { AppCtx } from '../app-types';

function LoadError({ message }: { message: string }) {
  return (
    <div className="glass empty" role="alert">
      <b>Could not load AI service data</b>
      <div className="sub" style={{ margin: '8px auto', maxWidth: 520 }}>
        {message}
      </div>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: number | null }) {
  return (
    <div>
      <div className="sub">{label}</div>
      <div className="num" style={{ fontSize: 22 }}>
        {value === null ? '—' : `${(value * 100).toFixed(1)}%`}
      </div>
    </div>
  );
}

function AgentStatusCard({ status }: { status: AgentStatus }) {
  const fallbackProviders = status.fallback_providers ?? [];

  return (
    <Glass>
      <h2>Investigation agent</h2>
      <div className="kv">
        <span>LLM provider</span>
        <span className="mono">{status.provider}</span>
        <span>Model</span>
        <span className="mono">{status.model ?? 'Not configured'}</span>
        <span>Provider configuration</span>
        <span>{status.provider_ready ? 'Yes' : 'No — check provider configuration'}</span>
        <span>Provider runtime</span>
        <span>
          {status.provider_state === 'fallback_configured'
            ? 'Primary provider unavailable or rate-limited; configured fallbacks will be tried'
            : status.provider_state === 'rate_limited'
              ? `Rate-limited — pending investigations need retry after ${Math.ceil(status.provider_retry_after_seconds / 60)} min`
            : status.provider_state === 'misconfigured'
              ? 'Unavailable — provider configuration is incomplete'
              : 'No active provider outage detected; connectivity is not live-checked'}
        </span>
        <span>Independent fallbacks</span>
        <span>
          {fallbackProviders.length
            ? fallbackProviders
              .map(({ name, configured }) => `${name}${configured ? '' : ' (configuration missing)'}`)
              .join(', ')
            : 'None configured'}
        </span>
        <span>Automatic investigations</span>
        <span>
          {status.investigation_consumer_enabled && status.investigation_consumer_running
            ? `Running (${status.investigation_topic})`
            : status.investigation_consumer_enabled
              ? 'Enabled but worker thread is not running — check AI service logs'
            : 'Disabled — restart with investigation consumer enabled'}
        </span>
        <span>Checkpoints</span>
        <span>{status.checkpoint_configured ? 'Configured' : 'Not configured'}</span>
      </div>
      {status.provider === 'mock' && (
        <div
          role="status"
          style={{
            marginTop: 10,
            padding: 10,
            borderRadius: 8,
            border: '1px solid rgba(255, 176, 32, .4)',
            background: 'rgba(255, 176, 32, .1)',
          }}
        >
          <strong>MOCK PROVIDER – demo mode</strong>
          <div className="sub" style={{ marginTop: 6 }}>
          Mock mode returns deterministic demo responses, not live LLM analysis.
          Set LLM_PROVIDER=openrouter and configure OPENROUTER_API_KEY to use OpenRouter,
          which defaults to nvidia/nemotron-3-ultra-550b-a55b:free with
          google/gemma-4-31b-it:free as fallback, or set LLM_PROVIDER=openai
          and configure OPENAI_API_KEY for OpenAI.
          </div>
        </div>
      )}
    </Glass>
  );
}

function ModelCard({ model }: { model: ModelStatus }) {
  return (
    <Glass>
      <h2>Detector model</h2>
      <div className="kv">
        <span>Version</span>
        <span className="mono">{model.model_version ?? 'Not loaded'}</span>
        <span>Status</span>
        <span>{model.degraded ? `Degraded${model.degraded_reason ? `: ${model.degraded_reason}` : ''}` : model.status}</span>
        <span>Artifact integrity</span>
        <span>{model.artifact_verified ? 'Verified' : 'Not verified'}</span>
        <span>Features</span>
        <span>{model.feature_count}</span>
        <span>Trained</span>
        <span>{fmtDateTime(model.trained_at)}</span>
        <span>Drift</span>
        <span>
          {model.drift.level ?? model.drift.status}
          {model.drift.window_size !== undefined &&
            model.drift.min_window !== undefined &&
            ` (${model.drift.window_size}/${model.drift.min_window} events)`}
        </span>
      </div>
      {model.metrics_match_active_model ? (
        <div className="grid3" style={{ marginTop: 16 }}>
          <Metric label="Precision" value={model.precision} />
          <Metric label="Recall" value={model.recall} />
          <Metric label="False-positive rate" value={model.false_positive_rate} />
        </div>
      ) : (
        <div className="sub" style={{ marginTop: 12 }}>
          No evaluation metrics are available for this active model version.
        </div>
      )}
    </Glass>
  );
}

export function Coverage() {
  const [data, setData] = useState<DetectionCoverage | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    fetchDetectionCoverage()
      .then(setData)
      .catch((e: unknown) =>
        setError(e instanceof Error ? e.message : 'Failed to load detection coverage')
      );
  }, []);

  return (
    <div>
      <h1>Detection Coverage</h1>
      {error ? (
        <LoadError message={error} />
      ) : !data ? (
        <div className="glass empty">Loading detector rules…</div>
      ) : (
        <>
          <div className="grid3">
            <Glass><h2>Enabled rules</h2><div className="num">{data.enabled_rule_count}</div></Glass>
            <Glass><h2>Configured rules</h2><div className="num">{data.rule_count}</div></Glass>
            <Glass><h2>ATT&amp;CK techniques</h2><div className="num">{data.technique_count}</div></Glass>
          </div>
          <Glass style={{ marginTop: 12 }}>
            <h2>Mapped ATT&amp;CK techniques</h2>
            {data.techniques.length ? (
              <div className="kv">
                {data.techniques.map((technique) => (
                  <span key={technique.technique_id} style={{ display: 'contents' }}>
                    <span className="mono">{technique.technique_id}</span>
                    <span>{technique.name} · {technique.tactic}</span>
                  </span>
                ))}
              </div>
            ) : <div className="sub">No techniques are mapped by the enabled rules.</div>}
          </Glass>
          <RulesTable rules={data.rules} />
        </>
      )}
    </div>
  );
}

export function Models() {
  const [agent, setAgent] = useState<AgentStatus | null>(null);
  const [model, setModel] = useState<ModelStatus | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    Promise.all([fetchAgentStatus(), fetchModelStatus()])
      .then(([agentStatus, modelStatus]) => {
        setAgent(agentStatus);
        setModel(modelStatus);
      })
      .catch((e: unknown) =>
        setError(e instanceof Error ? e.message : 'Failed to load model status')
      );
  }, []);

  return (
    <div>
      <h1>Models</h1>
      {error ? (
        <LoadError message={error} />
      ) : !agent || !model ? (
        <div className="glass empty">Loading AI service status…</div>
      ) : (
        <div className="grid2">
          <AgentStatusCard status={agent} />
          <ModelCard model={model} />
        </div>
      )}
    </div>
  );
}

function RulesTable({ rules }: { rules: CoverageRule[] }) {
  return (
    <Glass style={{ marginTop: 12, padding: 0, overflow: 'hidden' }}>
      <h2 style={{ padding: '16px 16px 0' }}>Rule inventory</h2>
      <table>
        <thead>
          <tr><th>Rule</th><th>Threat class</th><th>Engine</th><th>Source</th><th>Status</th><th>ATT&amp;CK IDs</th></tr>
        </thead>
        <tbody>
          {rules.map((rule) => (
            <tr key={rule.id}>
              <td><span className="mono">{rule.id}</span> · {rule.name}</td>
              <td>{rule.threat_class}</td>
              <td className="mono">{rule.engine ?? 'threshold'}</td>
              <td className="mono">{rule.event_class ?? '—'}</td>
              <td>{rule.enabled ? 'Enabled' : 'Disabled'}</td>
              <td className="mono">{rule.attack_ids.join(', ') || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Glass>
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
