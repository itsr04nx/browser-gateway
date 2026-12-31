// @ts-nocheck
// Verbatim inline script from templates/gotos.html, wrapped so React
// renders the identical fragment first. Inline onclick handlers need
// the legacy functions on window, as the classic script provided.
export function initGotos() {
let allGotos = [];
let activeCat = 'ALL';
let toastTimer = null;

const ICON_COPY = '<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>';
const ICON_CHECK = '<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.4" viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></svg>';
const ICON_OPEN = '<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>';
const ICON_DEL = '<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>';

function esc(v) {
  return String(v || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showToast(msg, kind) {
  const el = document.getElementById('gotoToast');
  el.textContent = msg;
  el.className = 'goto-toast show' + (kind ? ' ' + kind : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'goto-toast'; }, 2200);
}

function renderCatPills() {
  const cats = Array.from(new Set(allGotos.map(g => g.category || 'Other'))).sort();
  const box = document.getElementById('catPills');
  box.innerHTML = '';
  const items = [['ALL', `All ${allGotos.length}`]];
  for (const c of cats) {
    const cnt = allGotos.filter(g => (g.category || 'Other') === c).length;
    items.push([c, `${c} ${cnt}`]);
  }
  for (const [val, label] of items) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'cat-pill' + (activeCat === val ? ' active' : '');
    btn.textContent = label;
    btn.addEventListener('click', () => setCat(val));
    box.appendChild(btn);
  }
}

function setCat(cat) {
  activeCat = cat;
  renderCatPills();
  applyFilters();
}

async function fetchGotos() {
  try {
    const res = await fetch('/api/gotos');
    if (!res.ok) throw new Error(await res.text());
    allGotos = await res.json();
    renderCatPills();
    applyFilters();
  } catch (err) {
    document.getElementById('gotoCount').textContent = 'Error loading';
    document.getElementById('gotosBody').innerHTML = `<tr><td colspan="5" style="color:var(--rui-danger);text-align:center;padding:24px;">Failed to load gotos: ${esc(err.message)}</td></tr>`;
  }
}

function applyFilters() {
  const q = document.getElementById('searchInput').value.trim().toLowerCase();
  const filtered = allGotos.filter(g => {
    const catOk = activeCat === 'ALL' || (g.category || 'Other') === activeCat;
    if (!catOk) return false;
    if (!q) return true;
    return (
      g.keyword.toLowerCase().includes(q) ||
      (g.title || '').toLowerCase().includes(q) ||
      (g.description || '').toLowerCase().includes(q) ||
      (g.target_url || '').toLowerCase().includes(q) ||
      (g.category || '').toLowerCase().includes(q)
    );
  });
  document.getElementById('gotoCount').textContent = `Showing ${filtered.length} of ${allGotos.length} goto${allGotos.length === 1 ? '' : 's'}`;
  renderTable(filtered);
}

function renderTable(list) {
  const tbody = document.getElementById('gotosBody');
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--rui-text-muted);padding:28px;">No matching gotos found.</td></tr>';
    return;
  }
  tbody.innerHTML = list.map(g => {
    const kw = esc(g.keyword);
    const desc = g.description ? `<span class="svc-desc" title="${esc(g.description)}">${esc(g.description)}</span>` : '';
    const delBtn = g.is_system ? '' : `<button type="button" class="ico-btn del" title="Delete ${kw}/" aria-label="Delete ${kw}" onclick="deleteGoto('${kw}')">${ICON_DEL}</button>`;
    return `<tr>
      <td><a class="goto-chip" href="/resolve-goto?keyword=${encodeURIComponent(g.keyword)}" target="_blank" rel="noopener">${kw}/</a></td>
      <td class="svc-cell"><div class="svc-line"><span class="svc-title">${esc(g.title)}</span>${desc}</div></td>
      <td><a class="target-link" href="${esc(g.target_url)}" target="_blank" rel="noopener" title="${esc(g.target_url)}">${esc(g.target_url)}</a></td>
      <td><span class="cat-badge">${esc(g.category || 'Other')}</span></td>
      <td class="actions-cell"><div class="icon-actions">
        <button type="button" class="ico-btn" title="Copy http://${kw}" aria-label="Copy ${kw}" onclick="copyGoto('http://${kw}', this)">${ICON_COPY}</button>
        <a class="ico-btn" href="/resolve-goto?keyword=${encodeURIComponent(g.keyword)}" target="_blank" rel="noopener" title="Open ${kw}/" aria-label="Open ${kw}">${ICON_OPEN}</a>
        ${delBtn}
      </div></td>
    </tr>`;
  }).join('');
}

async function copyGoto(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      btn.innerHTML = ICON_CHECK;
      btn.classList.add('copied');
      setTimeout(() => { btn.innerHTML = ICON_COPY; btn.classList.remove('copied'); }, 1300);
    }
    showToast('Copied ' + text, 'ok');
  } catch (e) {
    showToast('Copy failed', 'err');
  }
}

function openModal() {
  document.getElementById('addModal').classList.add('active');
  setTimeout(() => document.getElementById('mKeyword').focus(), 40);
}
function closeModal() { document.getElementById('addModal').classList.remove('active'); }

async function saveGoto(e) {
  e.preventDefault();
  const payload = {
    keyword: document.getElementById('mKeyword').value.trim().toLowerCase(),
    target_url: document.getElementById('mTarget').value.trim(),
    title: document.getElementById('mTitle').value.trim(),
    description: document.getElementById('mDesc').value.trim(),
    category: document.getElementById('mCat').value,
  };
  try {
    const res = await fetch('/api/gotos', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    if (!res.ok) throw new Error(await res.text());
    closeModal();
    document.getElementById('gotoForm').reset();
    showToast('Saved goto "' + payload.keyword + '/"', 'ok');
    fetchGotos();
  } catch (err) {
    showToast('Error saving goto: ' + err.message, 'err');
  }
}

async function deleteGoto(kw) {
  if (!confirm(`Delete goto '${kw}/'?`)) return;
  try {
    const res = await fetch('/api/gotos/' + encodeURIComponent(kw), {method: 'DELETE'});
    if (!res.ok) throw new Error(await res.text());
    showToast('Deleted goto "' + kw + '/"', 'ok');
    fetchGotos();
  } catch (err) {
    showToast('Delete error: ' + err.message, 'err');
  }
}

async function testDns() {
  const host = document.getElementById('testHost').value.trim();
  const out = document.getElementById('testResult');
  if (!host) return;
  out.classList.add('show');
  out.textContent = 'Resolving via 172.30.0.4:53...';
  try {
    const res = await fetch('/api/dns/test?name=' + encodeURIComponent(host));
    const data = await res.json();
    const ipColor = data.ip ? 'var(--rui-success)' : 'var(--rui-danger)';
    out.innerHTML = `<span>Query: <strong>${esc(data.name)}</strong> &rarr; <strong style="color:${ipColor};">${esc(data.ip || 'NXDOMAIN')}</strong> <span style="color:var(--rui-text-muted);">(${esc(data.type)} · ${esc(data.time_ms)}ms)</span></span><button type="button" class="ico-btn" onclick="document.getElementById('testResult').classList.remove('show')" title="Dismiss" aria-label="Dismiss">&times;</button>`;
  } catch (err) {
    out.innerHTML = `<span style="color:var(--rui-danger);">Error: ${esc(err.message)}</span>`;
  }
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeModal();
  if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes((document.activeElement || {}).tagName)) {
    e.preventDefault();
    document.getElementById('searchInput').focus();
  }
});

fetchGotos();

  Object.assign(window, { esc, showToast, renderCatPills, setCat, fetchGotos, applyFilters, renderTable, copyGoto, openModal, closeModal, saveGoto, deleteGoto, testDns });
}
