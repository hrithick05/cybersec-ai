import type {
  ActionItem,
  ActionSummary,
  AuditLog,
  Alert,
  AlertSummary,
  BlockedIp,
  Health,
  Incident,
  IncidentSummary,
} from './api/types';

export type ViewId =
  | 'overview'
  | 'alerts'
  | 'incident'
  | 'approvals'
  | 'history'
  | 'reports'
  | 'coverage'
  | 'models'
  | 'health'
  | 'eval'
  | 'adminv'
  | 'orgs';

export interface AppCtx {
  user: string;
  role: string;
  tenant: string;
  view: ViewId;
  go: (v: ViewId) => void;
  side: 'analyst' | 'admin';
  setSide: (s: 'analyst' | 'admin') => void;
  streamOn: boolean;
  setStreamOn: (b: boolean) => void;
  wsLive: boolean;
  paused: boolean;
  setPaused: (b: boolean) => void;
  reduce: boolean;
  setReduce: (b: boolean) => void;
  q: string;
  setQ: (s: string) => void;
  sev: string;
  setSev: (s: string) => void;
  type: string;
  setType: (s: string) => void;
  alerts: Alert[];
  freshIds: Set<number>;
  alertSummary: AlertSummary | null;
  incidents: Incident[];
  incSummary: IncidentSummary | null;
  pendingActions: ActionItem[];
  history: ActionItem[];
  blockedIps: BlockedIp[];
  auditLogs: AuditLog[];
  actSummary: ActionSummary | null;
  health: Health | null;
  backendUp: boolean;
  filteredAlerts: Alert[];
  selAlertId: number | null;
  selIncidentId: number | null;
  openAlert: (id: number) => void;
  closePanels: () => void;
  openIncident: (id: number) => void;
  openIncidentByPublicId: (publicId: string) => void;
  openDecide: (a: ActionItem) => void;
  refresh: () => void;
  showToast: (msg: string) => void;
  logout: () => void;
}
