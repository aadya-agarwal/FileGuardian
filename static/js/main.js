/**
 * FileGuardian 2.0 – main.js
 * Shared JS: clock, monitor status, alert badge, desktop notifications, sidebar state
 */

// ─── HTML escaping ───────────────────────────────────────────────────────────
// Everything FileGuardian displays ultimately comes from the filesystem (file names,
// owners, groups) or the server, so it is untrusted. Any value placed into HTML via
// innerHTML or a template literal MUST go through esc(), otherwise a file named
// "<img src=x onerror=...>" in a watched folder would run script in the dashboard.
function esc(v){
  return String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// ─── Live Clock ──────────────────────────────────────────────────────────────
function updateClock() {
  const el = document.getElementById('topbar-clock');
  if (el) el.textContent = new Date().toLocaleTimeString();
}
updateClock();
setInterval(updateClock, 1000);

// ─── Monitor status indicator ─────────────────────────────────────────────────
function refreshMonitorIndicator() {
  fetch('/api/monitor/status')
    .then(r => r.json())
    .then(d => {
      const dot   = document.getElementById('status-dot');
      const label = document.getElementById('status-label');
      const wdl   = document.getElementById('watch-dir-label');
      if (dot)   dot.style.background   = d.running ? '#22c55e' : '#ef4444';
      if (label) label.textContent = d.running ? 'Monitoring' : 'Stopped';
      if (wdl)   wdl.textContent   = d.watch_dir ? shortenPath(d.watch_dir) : '—';
    })
    .catch(() => {});
}

function shortenPath(p) {
  const parts = p.replace(/\\/g, '/').split('/');
  if (parts.length <= 3) return p;
  return '…/' + parts.slice(-2).join('/');
}

refreshMonitorIndicator();
setInterval(refreshMonitorIndicator, 10000);

// ─── Alert & Incident badge counters ──────────────────────────────────────────
function refreshAlertBadge() {
  fetch('/api/stats')
    .then(r => r.json())
    .then(d => {
      const el = document.getElementById('alert-count');
      if (el) {
        el.textContent = d.suspicious || 0;
        el.style.display = d.suspicious > 0 ? 'inline' : 'none';
      }
      const incEl = document.getElementById('nav-incident-count');
      if (incEl && d.open_incidents_count !== undefined) {
        incEl.textContent = d.open_incidents_count;
        incEl.style.display = d.open_incidents_count > 0 ? 'inline' : 'none';
      }
    })
    .catch(() => {});
}
refreshAlertBadge();
setInterval(refreshAlertBadge, 10000);

// ─── Real-Time SSE Alerts & Notifications ─────────────────────────────────────
(function() {
  if (typeof EventSource !== "undefined") {
    const sse = new EventSource('/api/stream');
    sse.onmessage = function(e) {
      try {
        const ev = JSON.parse(e.data);
        if (ev && ev.status === "SUSPICIOUS") {
          refreshAlertBadge();
          if ("Notification" in window && Notification.permission === "granted") {
            new Notification(`🚨 FileGuardian Alert: ${ev.rule_id || 'SUSPICIOUS'}`, {
              body: `${ev.reason || 'Anomaly detected'}\nPath: ${ev.file_path}`,
            });
          }
        }
      } catch (err) {}
    };
  }
})();

// ─── Sidebar persist state ────────────────────────────────────────────────────
(function() {
  const sidebar = document.getElementById('sidebar');
  if (!sidebar) return;
  const stored = localStorage.getItem('fg-sidebar-collapsed');
  if (stored === '1') sidebar.classList.add('collapsed');
  sidebar.querySelector && document.querySelector('.sidebar-toggle') &&
    document.querySelector('.sidebar-toggle').addEventListener('click', function() {
      const collapsed = sidebar.classList.contains('collapsed');
      localStorage.setItem('fg-sidebar-collapsed', collapsed ? '0' : '1');
    });
})();
