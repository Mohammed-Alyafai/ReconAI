import { apiFetch } from './session.js';

const message = document.getElementById('action-message');
function notify(text, error = false) {
    message.textContent = text; message.hidden = false; message.classList.toggle('error', error);
}
async function api(url, options) {
    const response = await apiFetch(url, options);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status}).`);
    return data;
}
const json = (method, body) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
const date = seconds => new Date(seconds * 1000).toLocaleString();
function cell(row, text) { const td = row.insertCell(); td.textContent = text; return td; }
function button(label, handler) {
    const node = document.createElement('button'); node.type = 'button'; node.className = 'quiet'; node.textContent = label;
    node.onclick = async () => { node.disabled = true; try { await handler(); } catch (error) { notify(error.message, true); } finally { node.disabled = false; } }; return node;
}
function empty(table, text) { const row = table.insertRow(); const td = cell(row, text); td.colSpan = 4; }
async function loadUsers() {
    const users = await api('/api/admin/users'); const body = document.getElementById('users-list'); body.replaceChildren();
    for (const user of users) {
        const row = body.insertRow(); cell(row, `${user.display_name} (#${user.id})`); const roleCell = row.insertCell();
        const select = document.createElement('select'); select.setAttribute('aria-label', `Role for ${user.display_name}`);
        for (const role of ['viewer', 'analyst', 'admin']) { const option = document.createElement('option'); option.value = role; option.textContent = role; option.selected = role === user.role; select.append(option); } roleCell.append(select);
        cell(row, user.active ? 'Active' : 'Disabled'); const actions = row.insertCell();
        const update = async active => { await api(`/api/admin/users/${user.id}`, json('PUT', { role: select.value, active })); notify('Access updated; account sessions ended.'); await loadUsers(); await loadAudit(); };
        actions.append(button('Save role', () => update(Boolean(user.active))), document.createTextNode(' '), button(user.active ? 'Disable' : 'Enable', () => update(!user.active)));
    }
    if (!users.length) empty(body, 'No accounts.');
}
async function loadScopes() {
    const scopes = await api('/api/scopes'); const body = document.getElementById('scopes-list'); body.replaceChildren();
    for (const scope of scopes) {
        const row = body.insertRow(); cell(row, scope.target); cell(row, `${scope.include_subdomains ? 'Host + subdomains' : 'Exact host'} · ${scope.reference}`);
        cell(row, `${date(scope.expires_at)}${!scope.active ? ' · Revoked' : scope.expires_at <= Date.now() / 1000 ? ' · Expired' : ''}`);
        const action = row.insertCell(); if (scope.active) action.append(button('Revoke', async () => { await api(`/api/admin/scopes/${scope.id}/revoke`, { method: 'POST' }); await loadScopes(); await loadAudit(); notify('Target approval revoked.'); }));
    }
    if (!scopes.length) empty(body, 'No targets approved yet. Add an approval before starting a scan.');
}
let nextBefore = null;
async function loadAudit(append = false) {
    const data = await api(`/api/admin/audit${append && nextBefore ? `?before=${nextBefore}` : ''}`);
    const body = document.getElementById('audit-list'); if (!append) body.replaceChildren();
    for (const event of data.events) {
        const row = body.insertRow(); cell(row, date(event.occurred_at)); cell(row, event.actor_id === null ? 'Unauthenticated' : `Account #${event.actor_id}`);
        const action = cell(row, event.action); const resource = document.createElement('small'); resource.textContent = event.resource; action.append(resource);
        try {
            const details = JSON.parse(event.details);
            const facts = document.createElement('small');
            facts.textContent = Object.entries(details).map(([key, value]) => `${key.replaceAll('_', ' ')}: ${key === 'expires_at' ? date(value) : value}`).join(' · ');
            action.append(facts);
        } catch { /* Historical events without structured details still show their resource. */ }
        const id = document.createElement('code'); id.textContent = event.request_id || '—'; row.insertCell().append(id);
    }
    if (!data.events.length && !append) empty(body, 'No audit events.');
    nextBefore = data.next_before; document.getElementById('older-audit').hidden = !nextBefore;
}
function form(id, handler) {
    const node = document.getElementById(id); if (!node) return;
    node.onsubmit = async event => { event.preventDefault(); const submit = node.querySelector('button[type="submit"]'); submit.disabled = true;
        try { await handler(Object.fromEntries(new FormData(node)), node); } catch (error) { notify(error.message, true); } finally { submit.disabled = false; } };
}
form('create-user', async (data, node) => { const oidc = node.dataset.authMode === 'oidc'; await api(oidc ? '/api/admin/oidc-users' : '/api/admin/users', json('POST', data)); node.reset(); notify('Account created. Share initial credentials through your secure channel.'); await loadUsers(); await loadAudit(); });
form('create-scope', async (data, node) => { await api('/api/admin/scopes', json('POST', { target: data.target, reference: data.reference, include_subdomains: data.include_subdomains === 'true', expires_at: Date.parse(`${data.expires}T23:59:59`) / 1000 })); node.reset(); notify('Target approved.'); await loadScopes(); await loadAudit(); });
form('change-password', async data => { await api('/api/auth/password', json('POST', data)); location.assign('/login'); });
if (document.getElementById('users-list')) {
    document.getElementById('refresh-audit').onclick = () => loadAudit().catch(error => notify(error.message, true));
    document.getElementById('older-audit').onclick = () => loadAudit(true).catch(error => notify(error.message, true));
    for (const load of [loadUsers, loadScopes, loadAudit]) load().catch(error => notify(error.message, true));
}
