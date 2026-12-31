// @ts-nocheck
// Verbatim inline script from templates/status.html, wrapped so React
// renders the identical fragment first. Inline onclick handlers need
// the legacy functions on window, as the classic script provided.
export function initStatus() {
let currentFilter = 'all';
let allServices = [];

function esc(v) { return String(v||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

async function fetchStatus() {
  const btn = document.getElementById('refreshBtn');
  btn.classList.add('spinning');
  try {
    const res = await fetch('/api/status-data');
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    renderData(data);
  } catch (err) {
    console.error("Failed to load status:", err);
  } finally {
    setTimeout(() => btn.classList.remove('spinning'), 500);
  }
}

function manualRefresh() {
  fetchStatus();
}

function setFilter(cat, btn) {
  currentFilter = cat;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderServices();
}

function renderData(data) {
  // Hero banner
  const isAllGood = data.overall_status === 'operational';
  const pulse = document.getElementById('pulseCircle');
  pulse.className = 'status-pulse-circle ' + (isAllGood ? 'pulse-operational' : (data.overall_status === 'degraded' ? 'pulse-degraded' : 'pulse-down'));
  
  document.getElementById('heroTitle').textContent = isAllGood ? 'All Systems Operational' : (data.overall_status === 'degraded' ? 'Partial System Degradation' : 'System Outage Detected');
  document.getElementById('heroDesc').textContent = `Checked ${data.total_services} services and ${data.containers.length} containers at ${data.time_str}.`;

  // Metrics
  document.getElementById('metricServices').innerHTML = `${data.operational_services}/${data.total_services} <span class="metric-unit">Operational</span>`;
  document.getElementById('metricLatency').innerHTML = `${data.avg_latency_ms} <span class="metric-unit">ms avg</span>`;
  document.getElementById('metricContainers').innerHTML = `${data.containers.length} <span class="metric-unit">Running</span>`;
  document.getElementById('containerCount').textContent = data.containers.length;

  allServices = data.services || [];
  renderServices();
  renderContainers(data.containers || []);
}

function renderServices() {
  const grid = document.getElementById('servicesGrid');
  const filtered = currentFilter === 'all' ? allServices : allServices.filter(s => (s.category||'').toLowerCase().includes(currentFilter.toLowerCase()));
  
  if (!filtered.length) {
    grid.innerHTML = '<div style="grid-column:1/-1; text-align:center; padding:2rem; color:var(--muted);">No matching services found.</div>';
    return;
  }

  grid.innerHTML = filtered.map(s => {
    const isOp = s.status === 'operational';
    const isDeg = s.status === 'degraded';
    const pillClass = isOp ? 'pill-operational' : (isDeg ? 'pill-degraded' : 'pill-down');
    const pillText = isOp ? 'Operational' : (isDeg ? 'Degraded' : 'Offline');
    
    let latClass = 'latency-fast';
    if (s.latency_ms > 250) latClass = 'latency-slow';
    else if (s.latency_ms > 100) latClass = 'latency-med';

    const cState = s.container ? `<span style="font-size:0.7rem; color:var(--muted);">• ${esc(s.container.name)}</span>` : '';

    return `
      <a class="service-card" href="${esc(s.target_url)}" target="_blank">
        <div>
          <div class="card-top">
            <div class="card-identity">
              <div class="service-icon">🌐</div>
              <div>
                <div class="service-title">${esc(s.title)}</div>
                <div class="service-cat">${esc(s.category)} ${cState}</div>
              </div>
            </div>
            <span class="status-pill ${pillClass}">
              <span class="dot-indicator"></span>
              ${pillText}
            </span>
          </div>
          <div class="service-desc">${esc(s.description || 'Core homelab service')}</div>
        </div>
        <div class="card-footer">
          <span class="goto-badge">${esc(s.keyword)}/</span>
          <span class="latency-badge ${latClass}">${s.latency_ms}ms</span>
        </div>
      </a>
    `;
  }).join('');
}

function renderContainers(containers) {
  const tbody = document.getElementById('containersBody');
  if (!containers.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; color:var(--muted);">No containers found.</td></tr>';
    return;
  }

  tbody.innerHTML = containers.map(c => {
    const isRunning = c.status === 'running';
    const stateBadge = isRunning 
      ? '<span style="color:#34d399; font-weight:600;">● running</span>' 
      : '<span style="color:#94a3b8;">○ ' + esc(c.status) + '</span>';
    
    let healthBadge = '<span style="color:var(--muted); font-size:0.75rem;">none</span>';
    if (c.health === 'healthy') healthBadge = '<span style="color:#34d399; font-size:0.75rem; font-weight:600;">✓ healthy</span>';
    else if (c.health === 'unhealthy') healthBadge = '<span style="color:#f87171; font-size:0.75rem; font-weight:600;">✗ unhealthy</span>';

    return `
      <tr>
        <td class="c-name">${esc(c.name)}</td>
        <td class="c-image">${esc(c.image)}</td>
        <td>${stateBadge}</td>
        <td>${healthBadge}</td>
        <td style="font-family:'JetBrains Mono',monospace; font-size:0.75rem; color:var(--muted);">${esc(c.id)}</td>
      </tr>
    `;
  }).join('');
}

// Initial fetch & loop every 20 seconds
fetchStatus();
setInterval(fetchStatus, 20000);

  Object.assign(window, { esc, fetchStatus, manualRefresh, setFilter, renderData, renderServices, renderContainers });
}
