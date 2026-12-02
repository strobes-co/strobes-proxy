'use strict';
// Wiring: top-level tabs, live updates, global actions and hotkeys.

MAIN_TABS.push(
  { id: 'dashboard', label: 'Dashboard', key: 'D' }, { id: 'target', label: 'Target', key: 'T' }, { id: 'proxy', label: 'Proxy', key: 'P' },
  { id: 'fuzzer', label: 'Fuzzer', key: 'I' }, { id: 'replay', label: 'Replay', key: 'R' }, { id: 'oob', label: 'OOB Server' }, { id: 'tokens', label: 'Token Analyzer' }, { id: 'decoder', label: 'Decoder' },
  { id: 'comparer', label: 'Comparer' }, { id: 'logger', label: 'Logger' }, { id: 'organizer', label: 'Organizer' }, { id: 'extensions', label: 'Extensions' },
);
for (const t of MAIN_TABS) {
  const b = el('button', null, t.label); b.dataset.main = t.id; b.onclick = () => showMain(t.id); $('#mainTabs').append(b);
}
// Main tabs that don't fit go into a "»" menu instead of being clipped.
(() => {
  const bar = $('#mainTabs');
  const more = el('button', 'more', '»'); more.title = 'More tools'; bar.append(more);
  const tabsOf = () => $$('#mainTabs button:not(.more)').filter((b) => !b.dataset.soloHidden);
  function layout() {
    if (bar.lastElementChild !== more) bar.append(more);
    const tabs = tabsOf();
    tabs.forEach((b) => (b.style.display = '')); more.style.display = 'none';
    if (bar.scrollWidth <= bar.clientWidth) return;
    more.style.display = '';
    const limit = bar.getBoundingClientRect().right;
    for (let i = tabs.length - 1; i >= 0 && more.getBoundingClientRect().right > limit; i--) tabs[i].style.display = 'none';
    more.classList.toggle('on', tabs.some((b) => b.style.display === 'none' && b.classList.contains('on')));
  }
  more.onclick = (e) => { const r = more.getBoundingClientRect(); showMenu(r.left, r.bottom, tabsOf().filter((b) => b.style.display === 'none').map((b) => ({ label: b.textContent, fn: () => b.click() }))); e.stopPropagation(); };
  new ResizeObserver(layout).observe(bar);
  new MutationObserver((m) => { if (m.some((x) => [...x.addedNodes].some((n) => n !== more))) layout(); }).observe(bar, { childList: true });
  bus.on('main-shown', () => more.classList.toggle('on', tabsOf().some((b) => b.style.display === 'none' && b.classList.contains('on'))));
  setTimeout(layout, 0);
})();
$('#themeBtn').onclick = () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
$('#settingsBtn').onclick = () => openSettings();
$('#paletteBtn').onclick = openPalette;
$('#openBrowser').onclick = openBrowser;
showMain(store.get('main', 'proxy'));

// ---------------------------------------------------------------- data loading
function setProject(path) {
  INFO.cur.project = path;
  const name = path ? path.split('/').pop().replace(/\.json$/, '') : 'Temporary project';
  $('#project').textContent = name; $('#project').title = path || 'Temporary project (memory only)';
  document.title = `${name} - Strobes Proxy`;
}
async function loadFlows() {
  try { const list = await api('/api/flows'); FLOWS.clear(); for (const f of list) FLOWS.set(f.id, f); detailCache.clear(); bus.emit('flows'); } catch (e) {}
}
async function loadSettings() { try { const s = await api('/api/settings'); if (!settingsSaving) { SETTINGS.cur = s; bus.emit('settings', s); } } catch (e) {} }
let firstLoad = true;
async function loadAll() {
  try {
    const prev = INFO.cur && INFO.cur.instance;
    INFO.cur = await api('/api/info');
    if (prev && prev !== INFO.cur.instance) restartedBanner();
    $('#addr').textContent = 'proxy ' + INFO.cur.proxy_addr; setProject(INFO.cur.project); $('#openBrowser').disabled = !INFO.cur.browser; } catch (e) {}
  await loadSettings();
  await Promise.all([loadFlows(), Proxy_.load(), Proxy_.loadWs(), Target.loadDiscovered(), Target.loadIssues(), Scans.load(), OOB.load(), DomTest.load(), AI.load(), Organizer.load(), Dashboard.loadLog()]);
  if (firstLoad) { firstLoad = false; await Promise.all([Replay.loadFromProject(), Fuzzer.loadFromProject()]); projectPicker(); }
}
// The server restarted (or was updated) under this page: flow numbers start
// again, so cached state no longer matches. Offer a reload.
function restartedBanner() {
  if ($('#restarted')) return;
  bus.emit('server-restarted');
  const b = el('div'); b.id = 'restarted';
  b.style.cssText = 'position:fixed;left:50%;top:10px;transform:translateX(-50%);z-index:9999;background:var(--accent,#e8603c);color:#fff;padding:8px 14px;border-radius:6px;box-shadow:0 4px 14px rgba(0,0,0,.25);display:flex;gap:12px;align-items:center;font-size:13px';
  b.append(el('span', null, 'Strobes Proxy was restarted. Reload this page so the history and Replay match the server.'));
  const r = el('button', 'btn small', 'Reload'); r.onclick = () => location.reload(); b.append(r);
  document.body.append(b);
}
function connect() {
  const es = new EventSource('/api/events');
  es.onopen = () => { $('#live').classList.add('ok'); loadAll(); };
  es.onerror = () => $('#live').classList.remove('ok');
  es.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    switch (m.type) {
      case 'flow': FLOWS.set(m.flow.id, m.flow); bus.emit('flow', m.flow); break;
      case 'deleted': for (const id of m.ids) { FLOWS.delete(id); detailCache.delete(id); } bus.emit('flows'); break;
      case 'clear': FLOWS.clear(); detailCache.clear(); bus.emit('flows'); Proxy_.resetHistoryView(); break;
      case 'pending': bus.emit('pending'); break;
      case 'settings': if (!settingsSaving) { SETTINGS.cur = m.settings; bus.emit('settings', m.settings); } break;
      case 'resync': loadFlows(); loadSettings(); break;
      case 'ws': bus.emit('ws', m.msg); break;
      case 'ws_clear': bus.emit('ws_clear'); break;
      case 'log': bus.emit('log', m.entry); break;
      case 'discovered': bus.emit('discovered', m.urls); break;
      case 'organizer': bus.emit('organizer', m.item); break;
      case 'organizer_deleted': bus.emit('organizer_deleted', m.ids); break;
      case 'attack': bus.emit('attack', m.attack); break;
      case 'attack_result': bus.emit('attack_result', m); break;
      case 'attack_deleted': bus.emit('attack_deleted', m.id); break;
      case 'project': setProject(m.path); break;
      case 'issue': bus.emit('issue', m.issue); break;
      case 'issues_deleted': bus.emit('issues_deleted', m.ids); break;
      case 'tokens': bus.emit('tokens', m.capture); break;
      case 'jar': bus.emit('jar'); break;
      case 'scan': bus.emit('scan', m.scan); break;
      case 'wsr': bus.emit('wsr', m); break;
      case 'dom': bus.emit('dom', m.event); break;
      case 'ai': bus.emit('ai', m); break;
      case 'wsr_closed': bus.emit('wsr_closed', m.session); break;
      case 'scan_deleted': bus.emit('scan_deleted', m.id); break;
      case 'oob': bus.emit('oob', m.interaction); break;
      case 'oob_status': bus.emit('oob_status', m.status); break;
      case 'reload': location.reload(); break;
    }
  };
}

// ---------------------------------------------------------------- global actions
// The request the user is looking at: the focused editor first, then the
// selected item of the visible tool.
async function currentRequest() {
  const ed = ACTIVE_ED;
  if (ed && ed.root.contains(document.activeElement) && ed.isMsg) {
    if (ed.o.request) { const r = ed.o.request(); if (r) return r; }
    if (ed.kind === 'request') try { return ed.parse(ed.o.base ? ed.o.base() : undefined); } catch (e) { toast(e.message); return null; }
  }
  if (isMain('proxy')) return Proxy_.currentRequest();
  if (isMain('target')) return Target.currentRequest();
  if (isMain('replay')) return Replay.currentRequest();
  if (isMain('logger')) { const f = Logger.grid.focused(); return f ? (await flowDetail(f.id)).request : null; }
  return null;
}
function currentFlowIds() {
  if (isMain('proxy')) return Proxy_.currentFlowIds();
  if (isMain('target')) return Target.currentFlowIds();
  if (isMain('logger')) return Logger.grid.selected().map((f) => f.id);
  return [];
}
window.ACTIVE_GRID = () => (window.ACTIVE_GRID_TARGET && window.ACTIVE_GRID_TARGET()) || (window.ACTIVE_GRID_FUZZ && window.ACTIVE_GRID_FUZZ()) || (isMain('logger') ? Logger.grid : isMain('organizer') ? Organizer.grid : null);
const edFocused = () => ACTIVE_ED && ACTIVE_ED.root.contains(document.activeElement) ? ACTIVE_ED : null;
const edEditable = () => { const e = edFocused(); return e && e.editable && e.ta === document.activeElement; };

action('palette', 'Command palette', 'Ctrl+Shift+K', openPalette, { group: 'Suite' });
action('settings', 'Open settings', 'Ctrl+,', () => openSettings(), { group: 'Suite' });
action('browser', 'Open browser', '', openBrowser, { group: 'Suite' });
action('theme', 'Toggle light / dark theme', '', () => $('#themeBtn').click(), { group: 'Suite' });
action('send.replay', 'Send to Replay', 'Ctrl+R', async () => { const r = await currentRequest(); if (r) SEND.replay(r); else toast('Select a request first', true); }, { group: 'Send to', paletteAlways: true });
action('send.fuzzer', 'Send to Fuzzer', 'Ctrl+I', async () => { const r = await currentRequest(); if (r) SEND.fuzzer(r); else toast('Select a request first', true); }, { group: 'Send to', paletteAlways: true });
action('send.organizer', 'Send to Organizer', 'Ctrl+O', () => { const ids = currentFlowIds(); if (ids.length) SEND.organizer(ids); else toast('Select an item first', true); }, { group: 'Send to', paletteAlways: true });
for (const t of MAIN_TABS) action('goto.' + t.id, `Switch to ${t.label}`, t.key ? 'Ctrl+Shift+' + t.key : '', () => showMain(t.id), { group: 'Go to', hidden: false });
const cycle = (d) => { const i = MAIN_TABS.findIndex((t) => isMain(t.id)); showMain(MAIN_TABS[(i + d + MAIN_TABS.length) % MAIN_TABS.length].id); };
action('tab.next', 'Next tab', 'Ctrl+Alt+ArrowRight', () => cycle(1), { group: 'Go to' });
action('tab.prev', 'Previous tab', 'Ctrl+Alt+ArrowLeft', () => cycle(-1), { group: 'Go to' });
action('editor.find', 'Find in message editor', 'Ctrl+F', () => edFocused().focusSearch(), { when: () => !!edFocused(), group: 'Editor' });
action('editor.urlenc', 'URL-encode key characters', 'Ctrl+U', () => ACTIVE_ED.replaceSelection(CODEC.urlKey), { when: edEditable, group: 'Editor' });
action('editor.urldec', 'URL-decode', 'Ctrl+Shift+U', () => ACTIVE_ED.replaceSelection(CODEC.urlDec), { when: edEditable, group: 'Editor' });
action('editor.htmlenc', 'HTML-encode key characters', 'Ctrl+H', () => ACTIVE_ED.replaceSelection(CODEC.htmlKey), { when: edEditable, group: 'Editor' });
action('editor.htmldec', 'HTML-decode', 'Ctrl+Shift+H', () => ACTIVE_ED.replaceSelection(CODEC.htmlDec), { when: edEditable, group: 'Editor' });
action('editor.b64enc', 'Base64-encode', 'Ctrl+B', () => ACTIVE_ED.replaceSelection(CODEC.b64Enc), { when: edEditable, group: 'Editor' });
action('editor.b64dec', 'Base64-decode', 'Ctrl+Shift+B', () => ACTIVE_ED.replaceSelection(CODEC.b64Dec), { when: edEditable, group: 'Editor' });
action('decoder.smart', 'Smart decode (Decoder)', '', () => { showMain('decoder'); Decoder.smart(); }, { group: 'Decoder' });
action('comparer.words', 'Compare words (Comparer)', '', () => { showMain('comparer'); Comparer.compare('words'); }, { group: 'Comparer' });
action('engage.search', 'Search all traffic…', 'Ctrl+Shift+F', () => ENGAGE.search(), { group: 'Engagement tools' });
action('engage.csrf', 'Generate CSRF PoC for the current request', '', async () => ENGAGE.csrf(await currentRequest()), { group: 'Engagement tools', paletteAlways: true });
action('engage.discover', 'Discover content from the current request', '', async () => ENGAGE.discover(await currentRequest()), { group: 'Engagement tools', paletteAlways: true });
action('send.tokens', 'Send to Token Analyzer', '', async () => { const r = await currentRequest(); if (r) SEND.tokens(r); }, { group: 'Send to', paletteAlways: true });
action('scan.new', 'New scan (crawl and audit)…', '', () => Scans.newScan(), { group: 'Scanner' });
action('scan.active', 'Do active scan of the selected items', '', () => { const ids = currentFlowIds(); if (ids.length) Scans.audit(ids); else toast('Select items first', true); }, { group: 'Scanner', paletteAlways: true });
action('oob.copy', 'Copy OOB payload to clipboard', '', async () => copyText(await OOB.newPayload(true), 'OOB payload'), { group: 'OOB', paletteAlways: true });
action('issues.report', 'Report issues…', '', () => Target.report(null), { group: 'Scanner' });
action('project.picker', 'Switch project…', '', () => projectPicker(true), { group: 'Project' });
action('engage.clickjack', 'Clickjacking PoC builder', '', async () => ENGAGE.clickjack((await currentRequest())?.url || ''), { group: 'Engagement tools', paletteAlways: true });
action('scan.api', 'API scan (OpenAPI)…', '', () => ENGAGE.apiScan(), { group: 'Scanner' });
action('ai.explain', 'Explain this (AI)', 'Ctrl+Shift+E', () => { const ed = ACTIVE_ED; if (!ed) return toast('Select text in a message editor first', true); AI.explain(ed.selection() || ed.current().slice(0, 4000), ed.current()); }, { group: 'AI', paletteAlways: true });
action('ai.task', 'AI task from the current request…', '', async () => AI.task(await currentRequest()), { group: 'AI', paletteAlways: true });
action('app.quit', 'Quit Strobes Proxy', '', async () => { if (!confirm('Quit Strobes Proxy? The proxy stops; an open project is saved first.')) return; try { await postJson('/api/quit', {}); } catch (e) {} document.body.innerHTML = '<div style="font:15px system-ui;margin:20vh auto;max-width:420px;text-align:center;color:#888">Strobes Proxy has quit. You can close this tab.</div>'; }, { group: 'Suite', paletteAlways: true });
action('help.keys', 'Keyboard shortcuts', '', () => openSettings('hotkeys'), { group: 'Help' });

connect();
window.app = { Extensions, Scripts, Notify, Scans, OOB, Tokens, ENGAGE, FLOWS, SETTINGS, INFO, SEND, showMain, Proxy_, Target, Replay, Fuzzer, Decoder, Comparer, Logger, Organizer, Dashboard, ACTIONS, currentRequest };
