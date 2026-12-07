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
  severityJustification: string | null;
  evidence: string[];
}

export type AppRole = 'USER' | 'ANALYST' | 'ADMIN';

export interface AdminUser {
  id: number;
  username: string;
  role: AppRole;
  enabled: boolean;
  failedLoginAttempts: number;
  lockedUntil: string | null;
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
