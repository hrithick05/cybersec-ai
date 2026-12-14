export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type AlertStatus =
  | 'NEW'
  | 'ACKNOWLEDGED'
  | 'INVESTIGATING'
  | 'RESOLVED'
  | 'FALSE_POSITIVE';

export interface Alert {
  id: number;
  alertId: string;
  eventId: string;
  timestamp: string;
  srcIp: string;
  dstIp: string;
  attackType: string;
  confidence: number;
  modelVersion: string | null;
  occurrenceCount: number;
  lastSeen: string;
  severity: Severity;
  status: AlertStatus;
  createdAt: string;
}

export interface Page<T> {
  content: T[];
  totalElements: number;
  totalPages: number;
  number: number;
  size: number;
}

export type IncidentStatus =
  | 'OPEN'
  | 'INVESTIGATING'
  | 'PENDING_APPROVAL'
  | 'ACTIONED'
  | 'CLOSED';

export interface Incident {
  id: number;
  incidentId: string;
  title: string;
  summary: string | null;
  severity: Severity;
  status: IncidentStatus;
  confidence: number;
  alertCount: number;
  srcIp: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
  createdAt: string;
  updatedAt: string;
  alerts: Alert[];
  analysis: string | null;
  mitreTechnique: string | null;
  tactic: string | null;
  analysisConfidence: number | null;
  analysisPending: boolean;
  analysisError: string | null;
  severityJustification: string | null;
  evidence: string[];
  agentTrace: string | null;
}

export interface BulkIncidentRetryResult {
  incidents: string[];
  queued: number;
}

export type AppRole = 'USER' | 'VIEWER' | 'ANALYST' | 'ADMIN' | 'PLATFORM_ADMIN';

export interface AdminUser {
  id: number;
  username: string;
  role: AppRole;
  tenantId?: string;
  enabled: boolean;
  failedLoginAttempts: number;
  lockedUntil: string | null;
  createdAt: string;
}

export interface Organization {
  id: number;
  slug: string;
  name: string;
  createdAt: string;
}

export type ActionStatus = 'PENDING' | 'PROCESSING' | 'APPROVED' | 'REJECTED';

export interface ActionItem {
  id: number;
  actionId: string;
  proposalId: string | null;
  incidentId: number | null;
  incidentPublicId: string | null;
  incidentTitle: string | null;
  incidentSummary: string | null;
  evidence: string[];
  mitreTechnique: string | null;
  tactic: string | null;
  actionType: string;
  target: string;
  tier: string | null;
  blastRadius: string | null;
  reason: string | null;
  risk: string | null;
  alternatives: string[];
  criticVerdict: string | null;
  status: ActionStatus;
  decisionComment: string | null;
  decidedBy: string | null;
  decidedAt: string | null;
  createdAt: string;
}

export interface BlockedIp {
  id: number;
  actionId: number;
  actionPublicId: string;
  incidentId: number | null;
  incidentPublicId: string | null;
  target: string;
  mode: 'SIMULATED';
  createdAt: string;
  adapterMode: string;
  beforeState: string | null;
  afterState: string | null;
  rollbackPayload: string | null;
  expiresAt: string | null;
}

export interface AuditLog {
  id: number;
  actionId: number;
  proposalId: string | null;
  incidentId: number | null;
  eventType: string;
  actionType: string;
  target: string;
  decision: string;
  actor: string;
  comment: string;
  createdAt: string;
}

export interface ReportTimelineEvent {
  timestamp: string;
  event: string;
}

export interface ReportRecommendation {
  priority: 'HIGH' | 'MEDIUM' | 'LOW';
  recommendation: string;
  rationale: string;
}

export interface ReportContent {
  executiveSummary: string;
  timeline: ReportTimelineEvent[];
  affectedAssets: string[];
  attackDescription: string;
  mitreMapping: {
    techniqueId: string | null;
    tactic: string | null;
    rationale: string | null;
  };
  actionsTaken: string[];
  recommendations: ReportRecommendation[];
  lessonsLearned: string[];
  dataGaps: string[];
  threatIntelligence?: string | null;
  riskAssessment?: string | null;
}

export interface IncidentReport {
  id: number;
  incidentId: number;
  incidentPublicId: string;
  incidentTitle: string;
  incidentStatus: IncidentStatus;
  severity: Severity;
  createdAt: string;
  report: ReportContent;
}

export interface AlertSummary {
  total: number;
  byStatus: Record<string, number>;
  bySeverity: Record<string, number>;
  last24h: number;
}

export interface IncidentSummary {
  total: number;
  byStatus: Record<string, number>;
}

export interface ActionSummary {
  total: number;
  byStatus: Record<string, number>;
  pending: number;
}

export interface Health {
  status: string;
  [key: string]: unknown;
}

export interface AgentStatus {
  provider: string;
  model: string | null;
  provider_ready: boolean;
  provider_state: 'configured' | 'misconfigured' | 'rate_limited' | 'fallback_configured';
  provider_retry_after_seconds: number;
  fallback_providers?: { name: string; configured: boolean }[];
  investigation_consumer_enabled: boolean;
  investigation_consumer_running: boolean;
  investigation_topic: string;
  checkpoint_configured: boolean;
}

export interface ModelStatus {
  model_version: string | null;
  status: string;
  artifact_verified: boolean;
  degraded: boolean;
  degraded_reason: string | null;
  trained_at: string | null;
  feature_count: number;
  evaluation_status: string | null;
  metrics_match_active_model: boolean;
  precision: number | null;
  recall: number | null;
  false_positive_rate: number | null;
  drift: {
    status: string;
    level?: string;
    window_size?: number;
    min_window?: number;
  };
}

export interface CoverageTechnique {
  technique_id: string;
  name: string;
  tactic: string;
}

export interface CoverageRule {
  id: string;
  name: string;
  threat_class: string;
  engine?: string;
  event_class?: string;
  enabled: boolean;
  attack_ids: string[];
}

export interface DetectionCoverage {
  rule_count: number;
  enabled_rule_count: number;
  technique_count: number;
  techniques: CoverageTechnique[];
  rules: CoverageRule[];
  tenant?: string | null;
}
