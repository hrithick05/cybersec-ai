import { ApiError, api, apiBlob } from './client';
import type {
  ActionItem,
  AdminUser,
  AppRole,
  ActionStatus,
  ActionSummary,
  AuditLog,
  Alert,
  AlertStatus,
  AlertSummary,
  BulkIncidentRetryResult,
  Health,
  Incident,
  IncidentStatus,
  IncidentSummary,
  IncidentReport,
  Organization,
  Page,
  BlockedIp,
  Severity,
  AgentStatus,
  DetectionCoverage,
  ModelStatus,
} from './types';

export interface AlertQuery {
  status?: AlertStatus;
  severity?: Severity;
  attackType?: string;
  srcIp?: string;
  origin?: 'model' | 'synthetic';
  page?: number;
  size?: number;
  sort?: string;
}

export function fetchAlerts(q: AlertQuery = {}): Promise<Page<Alert>> {
  const params = new URLSearchParams();
  if (q.status) params.set('status', q.status);
  if (q.severity) params.set('severity', q.severity);
  if (q.attackType) params.set('attackType', q.attackType);
  if (q.srcIp) params.set('srcIp', q.srcIp);
  if (q.origin) params.set('origin', q.origin);
  params.set('page', String(q.page ?? 0));
  params.set('size', String(q.size ?? 100));
  params.set('sort', q.sort ?? 'createdAt,desc');
  return api<Page<Alert>>(`/api/alerts?${params}`);
}

export function fetchAlert(id: number): Promise<Alert> {
  return api<Alert>(`/api/alerts/${id}`);
}

export function updateAlertStatus(id: number, status: AlertStatus): Promise<Alert> {
  return api<Alert>(`/api/alerts/${id}/status`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
}

export function fetchAlertSummary(): Promise<AlertSummary> {
  return api<AlertSummary>('/api/alerts/summary');
}

export function fetchRecentAlerts(limit = 100): Promise<Alert[]> {
  return api<Alert[]>(`/api/alerts/recent?limit=${limit}`);
}

export interface IncidentQuery {
  status?: IncidentStatus;
  severity?: Severity;
  page?: number;
  size?: number;
}

export function fetchIncidents(q: IncidentQuery = {}): Promise<Page<Incident>> {
  const params = new URLSearchParams();
  if (q.status) params.set('status', q.status);
  if (q.severity) params.set('severity', q.severity);
  params.set('page', String(q.page ?? 0));
  params.set('size', String(q.size ?? 50));
  return api<Page<Incident>>(`/api/incidents?${params}`);
}

export function fetchIncident(id: number): Promise<Incident> {
  return api<Incident>(`/api/incidents/${id}`);
}

export function fetchIncidentAlerts(id: number): Promise<Alert[]> {
  return api<Alert[]>(`/api/incidents/${id}/alerts`);
}

export function createIncident(body: {
  title: string;
  summary?: string;
  severity?: Severity;
  alertIds?: number[];
}): Promise<Incident> {
  return api<Incident>('/api/incidents', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function updateIncidentStatus(
  id: number,
  status: IncidentStatus
): Promise<Incident> {
  return api<Incident>(`/api/incidents/${id}/status`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
}

export function retryIncidentAnalysis(id: number): Promise<Record<string, unknown>> {
  return api<Record<string, unknown>>(`/api/incidents/${id}/analysis/retry`, {
    method: 'POST',
  });
}

export function retryPendingIncidents(
  limit = 5
): Promise<BulkIncidentRetryResult> {
  return api<BulkIncidentRetryResult>(
    `/api/incidents/analysis/retry-pending?limit=${limit}`,
    { method: 'POST' }
  );
}

export function fetchAdminUsers(): Promise<AdminUser[]> {
  return api<AdminUser[]>('/api/admin/users');
}

export function createAdminUser(body: {
  username: string;
  password: string;
  role: AppRole;
  tenant?: string;
}): Promise<AdminUser> {
  return api<AdminUser>('/api/admin/users', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function updateAdminUser(
  id: number,
  body: { role?: AppRole; enabled?: boolean }
): Promise<AdminUser> {
  return api<AdminUser>(`/api/admin/users/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(body),
  });
}

export function fetchIncidentSummary(): Promise<IncidentSummary> {
  return api<IncidentSummary>('/api/incidents/summary');
}

export function fetchReports(): Promise<IncidentReport[]> {
  return api<IncidentReport[]>('/api/reports');
}

export function fetchReport(id: number): Promise<IncidentReport> {
  return api<IncidentReport>(`/api/reports/${id}`);
}

export function fetchReportPdf(id: number): Promise<Blob> {
  return apiBlob(`/api/reports/${id}/pdf`);
}

export interface ActionQuery {
  status?: ActionStatus;
  page?: number;
  size?: number;
}

export function fetchActions(q: ActionQuery = {}): Promise<Page<ActionItem>> {
  const params = new URLSearchParams();
  if (q.status) params.set('status', q.status);
  params.set('page', String(q.page ?? 0));
  params.set('size', String(q.size ?? 100));
  return api<Page<ActionItem>>(`/api/actions?${params}`);
}

export function fetchApprovals(size = 100): Promise<Page<ActionItem>> {
  return api<Page<ActionItem>>(
    `/api/approvals?status=PENDING&page=0&size=${size}`
  );
}

export function fetchActionHistory(limit = 100): Promise<ActionItem[]> {
  return api<ActionItem[]>(`/api/actions/history?limit=${limit}`);
}

export function fetchBlockedIps(): Promise<BlockedIp[]> {
  return api<BlockedIp[]>('/api/blocked-ips');
}

export function fetchAuditLogs(limit = 200): Promise<AuditLog[]> {
  return api<AuditLog[]>(`/api/audit-logs?limit=${limit}`);
}

export function proposeAction(body: {
  incidentId?: number | null;
  actionType: string;
  target: string;
  tier?: string;
  blastRadius?: string;
  reason?: string;
  criticVerdict?: string;
}): Promise<ActionItem> {
  return api<ActionItem>('/api/actions', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function decideAction(
  id: number,
  decision: 'APPROVED' | 'REJECTED',
  comment: string
): Promise<ActionItem> {
  return api<ActionItem>(`/api/approvals/${id}/decision`, {
    method: 'POST',
    body: JSON.stringify({ decision, comment }),
  });
}

export function fetchActionSummary(): Promise<ActionSummary> {
  return api<ActionSummary>('/api/actions/summary');
}

export function fetchHealth(): Promise<Health> {
  return fetch('/actuator/health').then(async (res) => {
    if (res.status === 503) return { status: 'DOWN' };
    if (!res.ok) throw new ApiError(res.status, `${res.status} ${res.statusText}`);
    return res.json() as Promise<Health>;
  });
}

export function fetchAgentStatus(): Promise<AgentStatus> {
  return api<AgentStatus>('/api/ai/status');
}

export function fetchModelStatus(): Promise<ModelStatus> {
  return api<ModelStatus>('/api/ai/models');
}

export function fetchDetectionCoverage(): Promise<DetectionCoverage> {
  return api<DetectionCoverage>('/api/ai/coverage');
}

// ---- Platform organization management (PLATFORM_ADMIN only) ---------------

export function fetchOrganizations(): Promise<Organization[]> {
  return api<Organization[]>('/api/platform/organizations');
}

export function createOrganization(body: {
  slug: string;
  name: string;
}): Promise<Organization> {
  return api<Organization>('/api/platform/organizations', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

// ---- External validation (CIC-IDS-2018 live replay) -----------------------

export interface EvalRunSummary {
  run_id: string;
  mode?: string;
  mode_note?: string;
  sampling_note?: string;
  totals?: { events?: number; benign?: number; attack?: number; smoke_events?: number };
  status?: { state?: string; sent?: number; total_events?: number; finished?: boolean };
  smoke_status?: { state?: string; sent?: number; total_events?: number };
  gate_result?: string;
  has_comparison?: boolean;
}

export interface EvalRunDetail {
  run_id: string;
  manifest: Record<string, unknown> | null;
  status: Record<string, unknown> | null;
  smoke_status: Record<string, unknown> | null;
  smoke_manifest_csv?: string | null;
  smoke: boolean;
  comparison: Record<string, unknown> | null;
}

export function fetchEvalRuns(): Promise<EvalRunSummary[]> {
  return api<EvalRunSummary[]>('/api/evaluation/runs');
}

export function fetchEvalRun(runId: string): Promise<EvalRunDetail> {
  return api<EvalRunDetail>(`/api/evaluation/runs/${encodeURIComponent(runId)}`);
}

export function clearEvalRun(runId: string): Promise<Record<string, unknown>> {
  return api<Record<string, unknown>>(
    `/api/evaluation/runs/${encodeURIComponent(runId)}/clear`,
    { method: 'POST' }
  );
}
