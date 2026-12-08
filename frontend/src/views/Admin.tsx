import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { createAdminUser, fetchAdminUsers, updateAdminUser } from '../api/endpoints';
import type { AdminUser, AppRole } from '../api/types';
import { Glass } from '../components/ui';
import type { AppCtx } from '../app-types';

export default function Admin({ ctx }: { ctx: AppCtx }) {
  const open = (ctx.incSummary?.byStatus?.OPEN ?? 0) + (ctx.incSummary?.byStatus?.INVESTIGATING ?? 0);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<AppRole>('ANALYST');
  const [userError, setUserError] = useState('');
  const [saving, setSaving] = useState(false);

  async function loadUsers() {
    try {
      setUsers(await fetchAdminUsers());
      setUserError('');
    } catch (e) {
      setUserError(e instanceof Error ? e.message : 'Failed to load users');
    }
  }

  useEffect(() => {
    void loadUsers();
  }, []);

  async function addUser(event: FormEvent) {
    event.preventDefault();
    setSaving(true);
    setUserError('');
    try {
      await createAdminUser({ username, password, role });
      setUsername('');
      setPassword('');
      await loadUsers();
    } catch (e) {
      setUserError(e instanceof Error ? e.message : 'Failed to create user');
    } finally {
      setSaving(false);
    }
  }

  async function changeUser(user: AdminUser, update: { role?: AppRole; enabled?: boolean }) {
    setUserError('');
    try {
      await updateAdminUser(user.id, update);
      await loadUsers();
    } catch (e) {
      setUserError(e instanceof Error ? e.message : 'Failed to update user');
    }
  }

  return (
    <div>
      <h1>Admin console</h1>
      <div className="sub">
        {ctx.user} · approves bounded actions via the approval gate
      </div>
      <div className="grid4">
        <Glass glow className="kpi" onClick={() => ctx.go('approvals')}>
          <h2>Awaiting decision</h2>
          <div className="num">{ctx.actSummary?.pending ?? 0}</div>
        </Glass>
        <Glass className="kpi" onClick={() => ctx.go('history')}>
          <h2>Decided actions</h2>
          <div className="num">{ctx.actSummary ? ctx.actSummary.total - ctx.actSummary.pending : '—'}</div>
        </Glass>
        <Glass>
          <h2>Open incidents</h2>
          <div className="num">{open}</div>
        </Glass>
        <Glass>
          <h2>Policy</h2>
          <div className="num" style={{ fontSize: 20 }}>Strict gate</div>
          <div className="sub">comment required to decide</div>
        </Glass>
      </div>
      <Glass>
        <h2>Approval queue</h2>
        {ctx.pendingActions.length ? (
          <table>
            <thead>
              <tr><th>ID</th><th>Type</th><th>Target</th><th>Tier</th><th>Status</th></tr>
            </thead>
            <tbody>
              {ctx.pendingActions.map((a) => (
                <tr key={a.id} className="r" onClick={() => ctx.openDecide(a)}>
                  <td className="mono" data-label="ID">{a.actionId}</td>
                  <td className="mono" data-label="Type">{a.actionType}</td>
                  <td className="mono" data-label="Target">{a.target}</td>
                  <td data-label="Tier">{a.tier ?? '—'}</td>
                  <td data-label="Status">{a.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="sub">Queue is empty.</div>
        )}
      </Glass>
      <Glass>
        <h2>User management</h2>
        <form onSubmit={addUser} className="grid2" style={{ alignItems: 'end' }}>
          <div className="field">
            <label htmlFor="new-username">Username</label>
            <input id="new-username" value={username} onChange={(e) => setUsername(e.target.value)} minLength={3} maxLength={64} required />
          </div>
          <div className="field">
            <label htmlFor="new-password">Temporary password (12+ characters)</label>
            <input id="new-password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} maxLength={72} required />
          </div>
          <div className="field">
            <label htmlFor="new-role">Role</label>
            <select id="new-role" value={role} onChange={(e) => setRole(e.target.value as AppRole)}>
              <option value="USER">User</option>
              <option value="VIEWER">Viewer</option>
              <option value="ANALYST">Analyst</option>
              <option value="ADMIN">Admin</option>
            </select>
          </div>
          <button className="btn" disabled={saving}>{saving ? 'Creating…' : 'Create user'}</button>
        </form>
        {userError && <div role="alert" style={{ color: '#FF2D55', fontSize: 12, marginBottom: 10 }}>{userError}</div>}
        {users.length ? (
          <table>
            <thead><tr><th>Username</th><th>Role</th><th>Status</th><th>Lockout</th><th>Manage</th></tr></thead>
            <tbody>
              {users.map((user) => (
                <tr key={user.id}>
                  <td className="mono" data-label="Username">{user.username}</td>
                  <td data-label="Role">
                    <select aria-label={`Role for ${user.username}`} value={user.role} onChange={(e) => void changeUser(user, { role: e.target.value as AppRole })}>
                      <option value="USER">User</option>
              <option value="VIEWER">Viewer</option>
                      <option value="ANALYST">Analyst</option>
                      <option value="ADMIN">Admin</option>
                    </select>
                  </td>
                  <td data-label="Status">{user.enabled ? 'Enabled' : 'Disabled'}</td>
                  <td className="mono" data-label="Lockout">{user.lockedUntil ?? '—'}</td>
                  <td data-label="Manage">
                    <button className="btn ghost" disabled={user.username.toLowerCase() === ctx.user.toLowerCase()} onClick={() => void changeUser(user, { enabled: !user.enabled })}>
                      {user.enabled ? 'Disable' : 'Enable'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : !userError ? <div className="sub">No users found.</div> : null}
      </Glass>
    </div>
  );
}
