/**
 * FileGuardian – main.js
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

// ─── Times ───────────────────────────────────────────────────────────────────
// The only place that formats times, so every page shows the same one for an event: in the
// visitor's timezone, with the date unless it is today, and in full on hover.
const FG_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone || 'local time';
function fgTimeText(date) {
  const time = date.toLocaleTimeString();
  if (date.toDateString() === new Date().toDateString()) return time;
  const sameYear = date.getFullYear() === new Date().getFullYear();
  return date.toLocaleDateString(undefined, {day: 'numeric', month: 'short', year: sameYear ? undefined : 'numeric'}) + ', ' + time;
}
/** HTML for a moment given in seconds since 1970; safe to place in innerHTML. */
function fgTime(epoch) {
  const date = new Date(Number(epoch) * 1000);
  if (isNaN(date)) return '—';
  return `<time datetime="${esc(date.toISOString())}" title="${esc(fgTimeTitle(date))}">${esc(fgTimeText(date))}</time>`;
}
function fgTimeTitle(date) { return date.toLocaleString() + ' (' + FG_ZONE + ')'; }
/** Turn the UTC times the server wrote into local ones. */
function showLocalTimes() {
  document.querySelectorAll('time[datetime]').forEach(function(el) {
    const date = new Date(el.dateTime);
    if (isNaN(date)) return;
    el.textContent = fgTimeText(date);
    el.title = fgTimeTitle(date);
  });
}
showLocalTimes();

// ─── Live Clock ──────────────────────────────────────────────────────────────
let clockDay = new Date().toDateString();
function updateClock() {
  const now = new Date();
  const el = document.getElementById('topbar-clock');
  if (el) { el.textContent = now.toLocaleTimeString(); el.title = 'Times are shown in your timezone: ' + FG_ZONE; }
  if (now.toDateString() !== clockDay) {          // a page left open overnight: "today" is now yesterday
    clockDay = now.toDateString();
    showLocalTimes();
  }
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
      const banner = document.getElementById('lock-banner');
      if (banner && banner.hidden !== !d.locked_folders) banner.hidden = !d.locked_folders;
      if (banner && d.locked_folders) {
        document.getElementById('lock-banner-text').textContent =
          d.locked_folders === 1 ? 'A folder is locked and read-only.' : d.locked_folders + ' folders are locked and read-only.';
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
let badgeTimer = null;
/** For events, which can arrive by the dozen: one request for all of them. */
function refreshAlertBadgeSoon() {
  clearTimeout(badgeTimer);
  badgeTimer = setTimeout(refreshAlertBadge, 200);
}

// ─── Shared live event feed ───────────────────────────────────────────────────
// One Server-Sent Events connection per tab, shared by every page script.
// Pages call fgFeed.subscribe(handler) and receive each new event exactly once.
// If the stream cannot be used (server cap reached, proxy closes it), the feed
// falls back to polling and retries the stream later. After every (re)connect it
// fetches recent events once, so nothing is missed while disconnected.
//
// A browser opens at most 6 connections to one site, and a stream occupies one for as long as
// it lives. So only the page in front may hold one: a tab in the background asks now and then
// instead, and a page that is left lets go at once (the browser keeps it, stream included,
// for the Back button: after six clicks every request used to hang).
const fgFeed = (function () {
  const POLL_MS = 3000, BACKGROUND_POLL_MS = 15000, RETRY_STREAM_MS = 10000;
  const handlers = [], statusHandlers = [];
  const seen = new Set();
  let mode = 'connecting', source = null, pollTimer = null, retryTimer = null, knowsThePast = false;

  function setMode(m) { mode = m; statusHandlers.forEach(h => { try { h(m); } catch (e) {} }); }

  function deliver(ev) {
    // De-duplicate (stream + catch-up can overlap). Not by "newer than the last id": ids follow
    // the order of saving, so an alert saved during a burst has a lower id than older changes.
    if (!ev || (ev.id && seen.has(ev.id))) return;
    if (ev.id) seen.add(ev.id);
    if (seen.size > 5000) seen.delete(seen.values().next().value);
    handlers.forEach(h => { try { h(ev, knowsThePast); } catch (e) {} });     // 2nd: did it just happen?
  }

  function catchUp() {
    return fetch('/api/events?limit=50')
      .then(r => r.json())
      .then(evs => { if (Array.isArray(evs)) { evs.slice().reverse().forEach(deliver); knowsThePast = true; } })
      .catch(() => {});
  }

  function startPolling() {
    if (pollTimer) return;
    setMode('polling');
    pollTimer = setInterval(catchUp, document.hidden ? BACKGROUND_POLL_MS : POLL_MS);
    if (!document.hidden) retryTimer = setTimeout(() => { stopPolling(); connect(); }, RETRY_STREAM_MS);
  }

  function stopPolling() { clearInterval(pollTimer); clearTimeout(retryTimer); pollTimer = null; }

  function disconnect() { stopPolling(); if (source) { source.close(); source = null; } }

  function resume() { disconnect(); if (document.hidden) startPolling(); else connect(); }

  document.addEventListener('visibilitychange', resume);
  window.addEventListener('pagehide', disconnect);
  window.addEventListener('pageshow', e => { if (e.persisted) resume(); });      // back through the Back button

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
    start() { if (!source && !pollTimer) { resume(); } },
  };
})();

// Alert badge + desktop notifications for suspicious events, on every page
fgFeed.subscribe(function (ev, justHappened) {
  if (!justHappened) return;                                  // the page was just loaded with these
  if (ev.rule_id === 'FOLDER_LOCK') refreshAlertBadgeSoon();  // also for an unlock, which is no alert
  if (ev.status !== 'SUSPICIOUS') return;
  refreshAlertBadgeSoon();
  if ('Notification' in window && Notification.permission === 'granted') {
    new Notification(`🚨 FileGuardian Alert: ${ev.rule_id || 'SUSPICIOUS'}`, {
      body: `${ev.reason || 'Anomaly detected'}\nPath: ${ev.file_path}`,   // plain text, not HTML
    });
  }
});
fgFeed.start();

// ─── Menu: collapses to icons on wide screens, slides over the page on narrow ones ───
(function() {
  const sidebar = document.getElementById('sidebar');
  const toggle = document.querySelector('.sidebar-toggle');
  if (!sidebar || !toggle) return;
  const MENU_DRAWER = window.matchMedia('(max-width: 900px)');   // same width as in style.css
  const KEY = 'fg-sidebar-collapsed';
  if (localStorage.getItem(KEY) === '1') sidebar.classList.add('collapsed');

  function setOpen(open) {
    sidebar.classList.toggle('open', open);
    showState();
    if (open) sidebar.querySelector('.nav-link').focus();
  }
  function showState() {
    const expanded = MENU_DRAWER.matches ? sidebar.classList.contains('open') : !sidebar.classList.contains('collapsed');
    toggle.setAttribute('aria-expanded', String(expanded));
  }
  toggle.addEventListener('click', function() {
    if (MENU_DRAWER.matches) return setOpen(!sidebar.classList.contains('open'));
    localStorage.setItem(KEY, sidebar.classList.toggle('collapsed') ? '1' : '0');
    showState();
  });
  document.getElementById('sidebar-backdrop').addEventListener('click', () => setOpen(false));
  document.addEventListener('keydown', function(e) {
    if (e.key === 'Escape' && sidebar.classList.contains('open')) { setOpen(false); toggle.focus(); }
  });
  MENU_DRAWER.addEventListener('change', () => setOpen(false));
  // Coming back with the browser's Back button must not show the menu still open
  window.addEventListener('pageshow', () => setOpen(false));
})();

// ─── Tables as cards on phones (see style.css) ───────────────────────────────
// Each cell needs its column's name, also in rows that arrive later (live feed, refreshes).
(function() {
  function label(table) {
    const names = Array.from(table.querySelectorAll('thead th'), th => th.textContent.trim());
    table.querySelectorAll('tbody tr:not([data-labelled])').forEach(function(row) {
      row.dataset.labelled = '1';
      Array.from(row.cells).forEach(function(cell, i) {
        if (cell.colSpan > 1) return;                       // "nothing here yet" messages
        if (names[i]) cell.dataset.label = names[i];
        if (/^[—-]?$/.test(cell.textContent.trim()) && !cell.querySelector('input')) cell.classList.add('cell-blank');
      });
    });
    table.classList.add('cards');
  }
  function labelAll() { document.querySelectorAll('.data-table').forEach(label); }
  labelAll();
  new MutationObserver(labelAll).observe(document.querySelector('.page-body') || document.body, {childList: true, subtree: true});
})();
