// @ts-nocheck
// Verbatim inline script from templates/offboarding.html, wrapped so React
// renders the identical fragment first. Inline onclick handlers need
// the legacy functions on window, as the classic script provided.
export function initOffboarding() {
const API = '/admin/offboarding/api';
const esc = (v) => String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const when = (ts) => ts ? new Date(ts * 1000).toLocaleString() : '—';
let DATA = null;
let page = 1;

function showErr(msg) {
  const el = document.getElementById('err');
  el.textContent = msg || '';
  el.style.display = msg ? 'block' : 'none';
}

async function api(path, options) {
  const response = await fetch(API + path, Object.assign({ credentials: 'same-origin', headers: { 'Content-Type': 'application/json' } }, options || {}));
  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch (e) { data = { detail: text }; }
  if (!response.ok) throw new Error(data.detail || ('HTTP ' + response.status));
  return data;
}

async function load() {
  showErr('');
  DATA = await api('/state');
  render();
}

function switchView(v) {
  ['users', 'reconcile', 'audit'].forEach(k => {
    document.getElementById('view-' + k).style.display = (k === v) ? 'block' : 'none';
    const b = document.getElementById('tabBtn-' + k);
    if (b) b.classList.toggle('active', k === v);
  });
}

function quickFilter(kind, st) {
  switchView('users');
  document.getElementById('kindFilter').value = kind;
  document.getElementById('stateFilter').value = st;
  page = 1;
  renderUsers();
}

function render() {
  const users = DATA.users || [];
  const reconcile = DATA.reconcile || {};
  const counts = {
    total: users.length,
    active: users.filter((u) => u.state !== 'disabled').length,
    disabled: users.filter((u) => u.state === 'disabled').length,
    workspaces: users.filter((u) => u.has_session).length,
    orphans: Object.values(reconcile.orphans || {}).reduce((n, list) => n + list.length, 0)
  };
  document.getElementById('hdrSub').textContent = `${counts.total} LLDAP & workspace accounts · ${counts.workspaces} active sessions`;
  document.getElementById('summary').innerHTML = [
    ['Total Users', counts.total, 'LLDAP + Workspaces'],
    ['Active', counts.active, 'Permitted SSO'],
    ['Disabled', counts.disabled, 'Revoked / Quarantined'],
    ['Workspaces', counts.workspaces, 'Active Browser Sessions'],
    ['Orphans', counts.orphans, 'Unlinked Artifacts']
  ].map(([label, value, meta]) => `<div class="rui-kpi-card"><div class="rui-kpi-label">${label}</div><div class="rui-kpi-value">${value}</div><div class="rui-kpi-meta">${meta}</div></div>`).join('');

  const globalSafe = (DATA.filtering && DATA.filtering.safe_search) || {};
  const globalBox = document.getElementById('globalSafeSearch');
  if (globalBox) globalBox.checked = !!globalSafe.enabled;

  renderUsers();

  const orphans = reconcile.orphans || {};
  document.getElementById('reconcile').innerHTML = Object.keys(orphans).map((key) =>
    `<div class="rui-card" style="padding:12px;margin:0"><div class="rui-user-name">${esc(key)} (${orphans[key].length})</div>` +
    (orphans[key].length ? orphans[key].map((x) => `<div class="rui-mono" style="margin-top:4px">${esc(x)}</div>`).join('') : '<div class="rui-text-muted" style="margin-top:4px">none</div>') +
    '</div>'
  ).join('') +
  `<div class="rui-card" style="padding:12px;margin:0"><div class="rui-user-name">Without Browser Session (${(reconcile.without_session || []).length})</div>` +
  ((reconcile.without_session || []).length ? reconcile.without_session.map((x) => `<span class="rui-badge rui-badge-neutral" style="margin:3px 3px 0 0">${esc(x)}</span>`).join('') : '<div class="rui-text-muted">none</div>') + '</div>';

  document.getElementById('audit').innerHTML = (DATA.audit || []).slice(0, 60).map((a) =>
    `<tr><td class="rui-mono" style="white-space:nowrap">${esc(when(a.ts))}</td><td><b>${esc(a.actor)}</b></td><td><code>${esc(a.target)}</code></td><td><span class="rui-badge rui-badge-primary">${esc(a.action)}</span></td><td class="rui-text-muted">${esc((a.detail || '').slice(0, 220))}</td></tr>`
  ).join('') || '<tr><td colspan="5" class="rui-text-muted">No entries yet.</td></tr>';
}

function renderUsers() {
  const q = (document.getElementById('userSearch')?.value || '').trim().toLowerCase();
  const kf = document.getElementById('kindFilter')?.value || 'all';
  const sf = document.getElementById('stateFilter')?.value || 'all';
  const ps = Number(document.getElementById('pageSize')?.value || 25);

  const filtered = (DATA.users || []).filter((u) => {
    if (kf !== 'all' && u.kind !== kf) return false;
    if (sf === 'active' && u.state === 'disabled') return false;
    if (sf === 'disabled' && u.state !== 'disabled') return false;
    if (sf === 'workspace' && !u.has_session) return false;
    if (q) {
      const hay = `${u.username} ${u.full_name} ${u.email} ${u.role} ${u.ip} ${(u.groups||[]).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const meta = RunUI.paginate(filtered, page, ps);
  page = meta.page;

  document.getElementById('users').innerHTML = meta.items.map((u) => {
    const disabled = u.state === 'disabled';
    const cBadge = u.container === 'running' ? 'rui-badge-success' : 'rui-badge-neutral';
    const kindBadge = u.kind === 'agent' ? 'rui-badge-primary' : (u.kind === 'service' ? 'rui-badge-warning' : 'rui-badge-neutral');
    return `<tr>
      <td>
        <div class="ua-user-cell">
          <img class="ua-user-av" src="${esc(u.avatar_url)}" alt="${esc(u.username)}">
          <div style="min-width:0">
            <div style="font-weight:700">${esc(u.full_name || u.username)} <span class="rui-text-muted rui-mono" style="font-weight:400">@${esc(u.username)}</span></div>
            <div style="font-size:11.5px;color:#64748b">${esc(u.role || '—')} ${u.email ? '· ' + esc(u.email) : ''}</div>
          </div>
        </div>
      </td>
      <td class="hide-sm">
        <span class="rui-badge ${kindBadge}">${esc(u.kind)}</span>
        ${u.in_lldap ? '<span class="rui-badge rui-badge-success">LLDAP</span>' : '<span class="rui-badge rui-badge-danger">orphan</span>'}
      </td>
      <td>
        <span class="rui-badge ${disabled ? 'rui-badge-danger' : 'rui-badge-success'}">${esc(u.state)}</span>
        ${u.legal_hold ? '<div style="margin-top:3px"><span class="rui-badge rui-badge-warning">legal hold</span></div>' : ''}
      </td>
      <td class="hide-sm">
        ${u.has_session ? `<code>${esc(u.ip)}</code>` : '<span class="rui-text-muted">No session</span>'}
        <div style="margin-top:3px"><span class="rui-badge ${cBadge}">${esc(u.container)}</span></div>
      </td>
      <td class="hide-sm"><input type="checkbox" ${u.adult_exempt ? 'checked' : ''} onchange="setPolicy('${esc(u.username)}', this.checked, ${u.safe_search_exempt ? 'true' : 'false'})"></td>
      <td class="hide-sm"><input type="checkbox" ${u.safe_search_exempt ? 'checked' : ''} onchange="setPolicy('${esc(u.username)}', ${u.adult_exempt ? 'true' : 'false'}, this.checked)"></td>
      <td class="hide-sm">
        <div style="display:flex;align-items:center;gap:6px">
          <input class="ua-num" type="number" min="0" value="${esc(u.retention_days)}" onchange="setHold('${esc(u.username)}', this.value, ${u.legal_hold ? 'true' : 'false'})">
          <label style="font-size:11.5px;color:#64748b;display:inline-flex;align-items:center;gap:4px"><input type="checkbox" ${u.legal_hold ? 'checked' : ''} onchange="setHold('${esc(u.username)}', ${u.retention_days}, this.checked)"> hold</label>
        </div>
      </td>
      <td>
        <div class="rui-icon-actions">
          <button class="rui-icon-btn" title="Inspect Manifest" aria-label="Manifest" onclick="manifest('${esc(u.username)}')">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/></svg>
          </button>
          ${disabled
            ? `<button class="rui-btn rui-btn-success rui-btn-sm" onclick="act('${esc(u.username)}','enable')">Enable</button>`
            : `<button class="rui-btn rui-btn-danger rui-btn-sm" onclick="act('${esc(u.username)}','disable')">Disable</button>`}
        </div>
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="8" class="rui-text-muted" style="text-align:center;padding:24px">No users match current filter.</td></tr>';

  RunUI.renderPagination('#usersPager', meta, (np) => { page = np; renderUsers(); });
}

async function act(user, mode) {
  const reason = prompt((mode === 'disable' ? 'Disable ' : 'Enable ') + user + ' — reason (recorded in the audit log):', '');
  if (reason === null) return;
  if (!confirm(mode.toUpperCase() + ' ' + user + '? This is reversible for disable; data is retained.')) return;
  try { await api('/user/' + encodeURIComponent(user), { method: 'POST', body: JSON.stringify({ mode: mode, reason: reason }) }); RunUI.toast('Updated ' + user); await load(); }
  catch (e) { showErr(e.message); }
}

async function setGlobalSafeSearch(enabled) {
  try { await api('/filtering', { method: 'POST', body: JSON.stringify({ safe_search: enabled }) }); RunUI.toast('Global Safe Search updated'); await load(); }
  catch (e) { showErr(e.message); }
}

async function setPolicy(user, adult, safe) {
  try { await api('/user/' + encodeURIComponent(user) + '/policy', { method: 'POST', body: JSON.stringify({ adult_exempt: adult, safe_search_exempt: safe }) }); RunUI.toast('Policy saved for ' + user); await load(); }
  catch (e) { showErr(e.message); }
}

async function setHold(user, days, legal) {
  try { await api('/user/' + encodeURIComponent(user) + '/hold', { method: 'POST', body: JSON.stringify({ retention_days: Number(days), legal_hold: legal }) }); RunUI.toast('Retention updated for ' + user); await load(); }
  catch (e) { showErr(e.message); }
}

async function manifest(user) {
  try {
    const data = await api('/manifest/' + encodeURIComponent(user));
    const m = data.manifest || {};
    const ll = m.lldap || {};
    document.getElementById('mTitle').textContent = `${ll.display_name || user} (@${user})`;
    document.getElementById('mSub').textContent = `${ll.role || 'Account'} · State: ${m.state}`;
    document.getElementById('mBody').innerHTML = `
      <div class="ua-kv-grid">
        <div class="ua-kv"><div class="ua-kv-k">Account State</div><div class="ua-kv-v">${esc(m.state)} (retention ${m.retention_days}d · hold=${m.legal_hold})</div></div>
        <div class="ua-kv"><div class="ua-kv-k">LLDAP Email</div><div class="ua-kv-v">${esc(ll.email || '—')}</div></div>
        <div class="ua-kv"><div class="ua-kv-k">LLDAP Role</div><div class="ua-kv-v">${esc(ll.role || '—')}</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Container</div><div class="ua-kv-v">${esc((m.container||{}).name)} (${esc((m.container||{}).state)})</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Volume</div><div class="ua-kv-v">${esc((m.volume||{}).name)} (exists=${(m.volume||{}).exists})</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Session IP</div><div class="ua-kv-v">${esc((m.session||{}).ip || 'none')}</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Profile Dir</div><div class="ua-kv-v">${esc((m.profile||{}).path)} (${(m.profile||{}).exists})</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Squid ACL</div><div class="ua-kv-v">${esc((m.squid_acl||{}).path)} (${(m.squid_acl||{}).exists})</div></div>
      </div>
      <div style="margin-bottom:12px">
        <div class="ua-kv-k" style="margin-bottom:4px">LLDAP Groups (${(ll.groups||[]).length})</div>
        <div>${(ll.groups||[]).map(g=>`<span class="rui-badge rui-badge-primary" style="margin:2px">${esc(g)}</span>`).join('') || '<span class="rui-text-muted">None</span>'}</div>
      </div>
      <div class="ua-kv-k" style="margin-bottom:4px">Raw Manifest JSON</div>
      <pre style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px;font-size:12px;overflow:auto">${esc(JSON.stringify(m, null, 2))}</pre>
    `;
    RunUI.openModal('#manifestBackdrop');
  } catch (e) { showErr(e.message); }
}

window.addEventListener('keydown', e => { if (e.key === 'Escape') RunUI.closeModal('#manifestBackdrop'); });
window.addEventListener('DOMContentLoaded', () => load().catch((e) => showErr(e.message)));

  Object.assign(window, { showErr, api, load, switchView, quickFilter, render, renderUsers, act, setGlobalSafeSearch, setPolicy, setHold, manifest });
  // Legacy inline handlers assign `page=1`; keep it synced with the closure.
  Object.defineProperty(window, 'page', { configurable: true, get: () => page, set: (v) => { page = v; } });
}
