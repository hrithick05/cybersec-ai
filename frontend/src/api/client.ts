const TOKEN_KEY = 'aegismesh_token';
const USER_KEY = 'aegismesh_user';
const ROLE_KEY = 'aegismesh_role';
const TENANT_KEY = 'aegismesh_tenant';
const TENANT_NAME_KEY = 'aegismesh_tenant_name';
export const SESSION_EXPIRED_EVENT = 'aegismesh:session-expired';

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function getUser(): string | null {
  return localStorage.getItem(USER_KEY);
}

export function getRole(): string | null {
  return localStorage.getItem(ROLE_KEY);
}

export function getTenant(): string | null {
  return localStorage.getItem(TENANT_KEY);
}

export function getTenantName(): string | null {
  return localStorage.getItem(TENANT_NAME_KEY);
}

export function setSession(
  token: string,
  username: string,
  role?: string,
  tenantId?: string,
  tenantName?: string
) {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, username);
  if (role) localStorage.setItem(ROLE_KEY, role);
  if (tenantId) localStorage.setItem(TENANT_KEY, tenantId);
  if (tenantName) localStorage.setItem(TENANT_NAME_KEY, tenantName);
}

export function clearSession() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
  localStorage.removeItem(ROLE_KEY);
  localStorage.removeItem(TENANT_KEY);
  localStorage.removeItem(TENANT_NAME_KEY);
}

function expireSession() {
  const hadSession = Boolean(getToken());
  clearSession();
  if (hadSession) {
    window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
  }
}

export class ApiError extends Error {
  status: number;
  retryAfterSeconds: number | null;
  constructor(status: number, message: string, retryAfterSeconds: number | null = null) {
    super(message);
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getToken();
  const res = await fetch(path, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers ?? {}),
    },
  });
  if (res.status === 401 && !path.startsWith('/api/auth')) {
    expireSession();
    throw new ApiError(401, 'Session expired');
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    const retryAfterHeader = res.headers.get('Retry-After');
    const parsedRetryAfter = retryAfterHeader ? Number(retryAfterHeader) : NaN;
    const retryAfterSeconds = Number.isFinite(parsedRetryAfter) && parsedRetryAfter > 0
      ? Math.ceil(parsedRetryAfter)
      : null;
    try {
      const body = await res.json();
      if (body?.message) message = body.message;
      else if (body?.error) message = body.error;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, message, retryAfterSeconds);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export async function apiBlob(path: string): Promise<Blob> {
  const token = getToken();
  const res = await fetch(path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (res.status === 401) {
    expireSession();
    throw new ApiError(401, 'Session expired');
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body?.message) message = body.message;
      else if (body?.error) message = body.error;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, message);
  }
  return res.blob();
}

export async function login(username: string, password: string) {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new ApiError(res.status, body?.error ?? 'Login failed');
  }
  const data = await res.json();
  setSession(data.token, username, data.role, data.tenantId, data.tenantName);
}
