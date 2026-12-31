// @ts-nocheck
// Verbatim inline script from templates/portal.html, wrapped so React
// renders the identical fragment first. Inline onclick handlers need
// the legacy functions on window, as the classic script provided.
export function initPortal() {
// Silent SSO pre-auth handshake
['https://auth.rohan.run.place/portal-sso-init','https://user.rohan.run.place/auth/sso-login','https://portainer.rohan.run.place/auth/sso-login','https://firewall.rohan.run.place/auth/sso-login'].forEach(u => {
  fetch(u, { method: 'GET', credentials: 'include', mode: 'no-cors' }).catch(() => {});
});

let toastTimer = null;
function showToast(msg, kind) {
  const el = document.getElementById('pToast');
  el.textContent = msg;
  el.className = 'p-toast show' + (kind ? ' ' + kind : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'p-toast'; }, 2800);
}
function esc(v) { return String(v || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function launchGoto() {
  const v = document.getElementById('quickGoto').value.trim();
  if (v) window.location.href = '/resolve-goto?keyword=' + encodeURIComponent(v);
}

// ---- Sandboxes ----
async function load() {
  const el = document.getElementById('sandboxes');
  try {
    const res = await fetch('/api/sandboxes');
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    if (!data.sandboxes || !data.sandboxes.length) { el.textContent = 'No OpenHands sandboxes found.'; return; }
    el.innerHTML = data.sandboxes.map(s => {
      const ports = s.ports.length
        ? s.ports.map(p => `<button class="p-btn" style="height:24px;font-size:11px;" data-sandbox="${esc(s.name)}" data-port="${p.port}">Open ${p.port}</button>`).join('')
        : '<span style="color:var(--rui-text-muted);font-size:11px;">no listening ports</span>';
      return `<div class="sandbox">
        <div class="sandbox-head"><span>${esc(s.short)}</span><span class="state-pill state-busy">${esc(s.status)}</span></div>
        <div class="ports">${ports}</div>
        <div class="custom"><input class="p-input" style="height:26px;width:96px;" type="number" min="1024" max="65535" placeholder="port" data-sandbox="${esc(s.name)}"><button class="p-btn open-custom" style="height:26px;font-size:11px;" data-sandbox="${esc(s.name)}">Open</button></div>
      </div>`;
    }).join('');
    el.querySelectorAll('button[data-port]').forEach(b => { b.onclick = () => expose(b.dataset.sandbox, b.dataset.port); });
    el.querySelectorAll('.open-custom').forEach(b => {
      b.onclick = () => { const inp = b.parentElement.querySelector('input'); if (inp.value) expose(b.dataset.sandbox, inp.value); };
    });
  } catch (err) {
    el.textContent = 'Failed to load sandboxes: ' + err.message;
  }
}
async function expose(sandbox, port) {
  const res = await fetch(`/api/sandboxes/${encodeURIComponent(sandbox)}/expose/${port}`, { method: 'POST' });
  if (!res.ok) { showToast(await res.text(), 'err'); return; }
  const data = await res.json();
  window.open(data.url, '_blank', 'noopener');
}

// ---- OAuth callback forwarder ----
async function forwardOauth() {
  const input = document.getElementById('oauthUrl');
  const target = document.getElementById('oauthTarget').value;
  const status = document.getElementById('oauthStatus');
  const btn = document.getElementById('oauthBtn');
  const url = input.value.trim();
  if (!url) {
    status.style.display = 'block';
    status.style.color = 'var(--rui-danger)';
    status.textContent = 'Paste the http://127.0.0.1:<port>/... callback URL.';
    return;
  }
  btn.disabled = true; btn.textContent = 'Sending...';
  status.style.display = 'block'; status.style.color = 'var(--rui-text-muted)';
  status.textContent = 'Forwarding to ' + target + '...';
  try {
    const res = await fetch('/api/oauth-callback', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url, target })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.ok) {
      status.style.color = 'var(--rui-success)';
      status.textContent = 'OK · ' + (data.message || 'Authorized') + ' (' + data.target + ')';
      input.value = '';
    } else {
      status.style.color = 'var(--rui-danger)';
      status.textContent = 'Error · ' + (data.detail || data.error || data.message || ('HTTP ' + res.status));
    }
  } catch (err) {
    status.style.color = 'var(--rui-danger)';
    status.textContent = 'Error · ' + err.message;
  } finally {
    btn.disabled = false; btn.textContent = 'Complete';
  }
}

// ---- Site Access Control (Internal-Only / Public + Multi-Select + Select All + Bulk Actions) ----
let accessSites = [];
let accessQuery = '';
let accessStateFilter = 'all';
let selectedHosts = new Set();
let lastCheckedIndex = null;

function getVisibleAccessSites() {
  const q = accessQuery;
  return accessSites.filter(s => {
    if (accessStateFilter === 'internal' && !s.internal) return false;
    if (accessStateFilter === 'public' && s.internal) return false;
    if (!q) return true;
    return s.label.toLowerCase().includes(q) || s.host.toLowerCase().includes(q);
  });
}

async function loadAccess(showFeedback) {
  let data;
  try {
    const res = await fetch('/api/access', { credentials: 'include' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    data = await res.json();
  } catch (e) {
    if (showFeedback) showToast('Failed to load access config: ' + e.message, 'err');
    return;
  }
  const map = {};
  (data.sites || []).forEach(s => { map[s.host] = s; });
  const gi = document.getElementById('gridInternal');
  const gp = document.getElementById('gridPublic');
  const isec = document.getElementById('internalSection');

  document.querySelectorAll('.tile').forEach(tile => {
    let host = '';
    try { host = new URL(tile.href, location.href).hostname; } catch (e) { return; }
    const s = map[host];
    if (!s) return;
    const top = tile.querySelector('.tile-top');
    let badge = tile.querySelector('.tile-internal');
    if (s.internal) {
      if (!badge) {
        badge = document.createElement('span');
        badge.className = 'tile-internal';
        badge.textContent = 'Internal';
        top.appendChild(badge);
      }
      if (gi && tile.parentElement !== gi) gi.appendChild(tile);
    } else {
      if (badge) badge.remove();
      if (gp && tile.parentElement !== gp) gp.appendChild(tile);
    }
  });
  if (isec && gi) isec.style.display = gi.querySelectorAll('.tile').length ? '' : 'none';

  if (data.admin) {
    renderAccess(data.sites || []);
    if (showFeedback) showToast('Access status refreshed', 'ok');
  }
}

function renderAccess(sites) {
  accessSites = sites || [];
  // Prune removed hosts from selection
  const valid = new Set(accessSites.map(s => s.host));
  selectedHosts = new Set(Array.from(selectedHosts).filter(h => valid.has(h)));

  const panel = document.getElementById('accessPanel');
  const nav = document.getElementById('hdrAccess');
  if (panel) panel.style.display = '';
  if (nav) nav.style.display = '';

  const filter = document.getElementById('accessFilter');
  if (filter && !filter.dataset.wired) {
    filter.dataset.wired = '1';
    filter.oninput = () => { accessQuery = filter.value.trim().toLowerCase(); paintAccessRows(); };
  }
  document.querySelectorAll('[data-state-filter]').forEach(btn => {
    if (btn.dataset.wired) return;
    btn.dataset.wired = '1';
    btn.onclick = () => {
      accessStateFilter = btn.dataset.stateFilter;
      document.querySelectorAll('[data-state-filter]').forEach(b => b.classList.toggle('active', b === btn));
      paintAccessRows();
    };
  });
  const selAll = document.getElementById('selectAllChk');
  if (selAll && !selAll.dataset.wired) {
    selAll.dataset.wired = '1';
    selAll.onchange = () => {
      const visible = getVisibleAccessSites();
      if (selAll.checked) visible.forEach(s => selectedHosts.add(s.host));
      else visible.forEach(s => selectedHosts.delete(s.host));
      paintAccessRows();
    };
  }
  paintAccessRows();
}

function updateBulkUI(visible) {
  const bar = document.getElementById('bulkBar');
  const cnt = document.getElementById('bulkCount');
  const selAll = document.getElementById('selectAllChk');
  const n = selectedHosts.size;
  if (cnt) cnt.textContent = `${n} site${n === 1 ? '' : 's'} selected`;
  if (bar) bar.classList.toggle('show', n > 0);
  if (selAll) {
    const visSel = visible.filter(s => selectedHosts.has(s.host)).length;
    selAll.checked = visible.length > 0 && visSel === visible.length;
    selAll.indeterminate = visSel > 0 && visSel < visible.length;
  }
}

function clearSelection() {
  selectedHosts.clear();
  lastCheckedIndex = null;
  paintAccessRows();
}

function paintAccessRows() {
  const body = document.getElementById('accessRows');
  if (!body) return;
  const rows = getVisibleAccessSites();
  const internalCount = accessSites.filter(s => s.internal).length;
  const publicCount = accessSites.length - internalCount;
  const count = document.getElementById('accessCount');
  if (count) count.textContent = `${rows.length} of ${accessSites.length} · ${internalCount} internal · ${publicCount} public`;

  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="5" style="padding:18px;text-align:center;color:var(--rui-text-muted);">No site matches this filter.</td></tr>';
    updateBulkUI(rows);
    return;
  }
  body.innerHTML = rows.map((s, idx) => {
    const checked = selectedHosts.has(s.host);
    return `<tr class="${checked ? 'is-selected' : ''}" data-row-host="${esc(s.host)}">
      <td class="chk-cell"><input type="checkbox" class="row-chk" data-host="${esc(s.host)}" data-idx="${idx}" ${checked ? 'checked' : ''} aria-label="Select ${esc(s.host)}"></td>
      <td class="name-cell">${esc(s.label)}</td>
      <td><a class="target-link" href="https://${esc(s.host)}/" target="_blank" rel="noopener">${esc(s.host)}</a></td>
      <td class="switch-cell"><label class="switch"><input type="checkbox" data-toggle-host="${esc(s.host)}" ${s.internal ? 'checked' : ''} aria-label="Toggle ${esc(s.host)} internal only"><span class="slider"></span></label></td>
      <td class="state-cell" data-state="${esc(s.host)}"><span class="state-pill ${s.internal ? 'state-internal' : 'state-public'}">${s.internal ? 'Internal only' : 'Public'}</span></td>
    </tr>`;
  }).join('');

  body.querySelectorAll('.row-chk').forEach(chk => {
    chk.onclick = (e) => {
      const idx = parseInt(chk.dataset.idx, 10);
      const host = chk.dataset.host;
      if (e.shiftKey && lastCheckedIndex !== null) {
        const lo = Math.min(lastCheckedIndex, idx);
        const hi = Math.max(lastCheckedIndex, idx);
        for (let i = lo; i <= hi; i++) {
          if (chk.checked) selectedHosts.add(rows[i].host);
          else selectedHosts.delete(rows[i].host);
        }
        paintAccessRows();
      } else {
        if (chk.checked) selectedHosts.add(host);
        else selectedHosts.delete(host);
        chk.closest('tr').classList.toggle('is-selected', chk.checked);
        updateBulkUI(rows);
      }
      lastCheckedIndex = idx;
    };
  });

  body.querySelectorAll('input[data-toggle-host]').forEach(inp => {
    inp.onchange = () => toggleAccess(inp);
  });
  updateBulkUI(rows);
}

async function toggleAccess(input) {
  const host = input.dataset.toggleHost;
  const want = input.checked;
  const cell = document.querySelector('[data-state="' + host + '"]');
  input.disabled = true;
  if (cell) cell.innerHTML = '<span class="state-pill state-busy">Saving...</span>';
  try {
    const res = await fetch('/api/access', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host, internal: want })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    showToast(`${host} -> ${want ? 'Internal only' : 'Public'}`, 'ok');
    await loadAccess(false);
  } catch (err) {
    input.checked = !want;
    if (cell) cell.innerHTML = `<span class="state-pill state-fail" title="${esc(err.message)}">Failed</span>`;
    showToast(`Failed to update ${host}: ${err.message}`, 'err');
  } finally {
    input.disabled = false;
  }
}

async function bulkSetAccess(internal) {
  const hosts = Array.from(selectedHosts);
  if (!hosts.length) return;
  const bi = document.getElementById('bulkInternalBtn');
  const bp = document.getElementById('bulkPublicBtn');
  if (bi) bi.disabled = true;
  if (bp) bp.disabled = true;
  hosts.forEach(h => {
    const cell = document.querySelector('[data-state="' + h + '"]');
    if (cell) cell.innerHTML = '<span class="state-pill state-busy">Applying...</span>';
  });
  try {
    const res = await fetch('/api/access/bulk', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hosts, internal })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    const n = (data.changed || []).length;
    showToast(`Updated ${n} site${n === 1 ? '' : 's'} -> ${internal ? 'Internal only' : 'Public'}`, 'ok');
    selectedHosts.clear();
    lastCheckedIndex = null;
    await loadAccess(false);
  } catch (err) {
    showToast('Bulk update failed: ' + err.message, 'err');
    await loadAccess(false);
  } finally {
    if (bi) bi.disabled = false;
    if (bp) bp.disabled = false;
  }
}

document.addEventListener('keydown', (e) => {
  if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes((document.activeElement || {}).tagName)) {
    const f = document.getElementById('accessFilter');
    if (f && document.getElementById('accessPanel').style.display !== 'none') {
      e.preventDefault();
      f.focus();
    }
  }
});

load();
loadAccess(false);

  Object.assign(window, { showToast, esc, launchGoto, load, expose, forwardOauth, getVisibleAccessSites, loadAccess, renderAccess, updateBulkUI, clearSelection, paintAccessRows, toggleAccess, bulkSetAccess });
}
