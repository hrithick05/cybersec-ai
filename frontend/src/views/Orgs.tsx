import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { createOrganization, fetchOrganizations } from '../api/endpoints';
import type { Organization } from '../api/types';
import { Glass } from '../components/ui';
import type { AppCtx } from '../app-types';

export default function Orgs({ ctx }: { ctx: AppCtx }) {
  const [orgs, setOrgs] = useState<Organization[]>([]);
  const [slug, setSlug] = useState('');
  const [name, setName] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  async function load() {
    try {
      setOrgs(await fetchOrganizations());
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load organizations');
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function addOrg(event: FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError('');
    try {
      await createOrganization({ slug: slug.trim().toLowerCase(), name: name.trim() });
      setSlug('');
      setName('');
      await load();
      ctx.showToast('Organization created');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to create organization');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div>
      <h1>Organizations</h1>
      <div className="sub">
        Platform administration · {ctx.tenant} is your current tenant
      </div>
      <Glass>
        <h2>Create organization</h2>
        <form onSubmit={addOrg} className="grid2" style={{ alignItems: 'end' }}>
          <div className="field">
            <label htmlFor="org-slug">Slug</label>
            <input
              id="org-slug"
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
              placeholder="acme-corp"
              pattern="[a-z0-9][a-z0-9-]{0,62}"
              required
            />
          </div>
          <div className="field">
            <label htmlFor="org-name">Display name</label>
            <input
              id="org-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Acme Corporation"
              required
            />
          </div>
          <button className="btn" disabled={saving}>{saving ? 'Creating…' : 'Create organization'}</button>
        </form>
        {error && <div role="alert" style={{ color: '#FF2D55', fontSize: 12, marginTop: 10 }}>{error}</div>}
      </Glass>
      <Glass>
        <h2>All organizations</h2>
        {orgs.length ? (
          <table>
            <thead><tr><th>Slug</th><th>Name</th><th>Created</th></tr></thead>
            <tbody>
              {orgs.map((org) => (
                <tr key={org.id}>
                  <td className="mono" data-label="Slug">{org.slug}</td>
                  <td data-label="Name">{org.name}</td>
                  <td className="mono" data-label="Created">{org.createdAt?.slice(0, 10) ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : !error ? <div className="sub">No organizations found.</div> : null}
      </Glass>
    </div>
  );
}
