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

// ─── Shared live event feed ───────────────────────────────────────────────────
// One Server-Sent Events connection per tab, shared by every page script.
// Pages call fgFeed.subscribe(handler) and receive each new event exactly once.
// If the stream cannot be used (server cap reached, proxy closes it), the feed
// falls back to polling and retries the stream later. After every (re)connect it
// fetches recent events once, so nothing is missed while disconnected.
const fgFeed = (function () {
  const POLL_MS = 3000, RETRY_STREAM_MS = 10000;
  const handlers = [], statusHandlers = [];
  let lastId = 0, mode = 'connecting', source = null, pollTimer = null;

  function setMode(m) { mode = m; statusHandlers.forEach(h => { try { h(m); } catch (e) {} }); }

  function deliver(ev) {
    if (!ev || (ev.id && ev.id <= lastId)) return;   // de-duplicate (stream + catch-up can overlap)
    if (ev.id) lastId = ev.id;
    handlers.forEach(h => { try { h(ev); } catch (e) {} });
  }

  function catchUp() {
    return fetch('/api/events?limit=50')
      .then(r => r.json())
      .then(evs => { if (Array.isArray(evs)) evs.slice().reverse().forEach(deliver); })
      .catch(() => {});
  }

  function startPolling() {
    if (pollTimer) return;
    setMode('polling');
    pollTimer = setInterval(catchUp, POLL_MS);
    setTimeout(() => { stopPolling(); connect(); }, RETRY_STREAM_MS);
  }

  function stopPolling() { clearInterval(pollTimer); pollTimer = null; }

  function connect() {
    if (typeof EventSource === 'undefined') { startPolling(); return; }
    source = new EventSource('/api/stream');
    source.onopen = function () { stopPolling(); setMode('streaming'); catchUp(); };
    source.onmessage = function (e) {
      try { deliver(JSON.parse(e.data)); } catch (err) {}
    };
    source.onerror = function () {
      // CONNECTING: the browser retries by itself (e.g. demo streams are recycled).
      // CLOSED: the server refused the stream (e.g. HTTP 503 at the viewer cap) -> poll.
      if (source.readyState === EventSource.CLOSED) { source = null; startPolling(); }
      else setMode('reconnecting');
    };
  }

  return {
    subscribe(handler) { handlers.push(handler); },
    onStatus(handler) { statusHandlers.push(handler); handler(mode); },
    catchUp,
    start() { if (!source && !pollTimer) { connect(); } },
  };
})();

// Alert badge + desktop notifications for suspicious events, on every page
fgFeed.subscribe(function (ev) {
  if (ev.status !== 'SUSPICIOUS') return;
  refreshAlertBadge();
  if ('Notification' in window && Notification.permission === 'granted') {
    new Notification(`🚨 FileGuardian Alert: ${ev.rule_id || 'SUSPICIOUS'}`, {
      body: `${ev.reason || 'Anomaly detected'}\nPath: ${ev.file_path}`,   // plain text, not HTML
    });
  }
});
fgFeed.start();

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
