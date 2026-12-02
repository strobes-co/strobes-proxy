'use strict';
// Proxy: Intercept, HTTP history, WebSockets history, Match and replace.

const Proxy_ = (() => {
  const section = $('#proxy');
  const tabs = subTabs(section, [
    { id: 'intercept', label: 'Intercept', badge: 'qcount' },
    { id: 'history', label: 'HTTP history' },
    { id: 'wshistory', label: 'WebSockets history' },
    { id: 'matchreplace', label: 'Match and replace' },
    { id: 'domtest', label: 'DOM testing' },
    { id: 'proxysettings', label: 'Proxy settings', action: () => openSettings('proxy-listeners') },
  ], 'proxy');

  // ============================ Intercept ============================
  const ic = tabs.panes.intercept;
  ic.append(h(`<div class="bar">
      <button class="btn primary" data-a="fwd" disabled title="Forward (Ctrl+F)">Forward</button>
      <button class="btn" data-a="drop" disabled>Drop</button>
      <button class="btn" data-a="toggle" title="Toggle interception (Ctrl+T)">Intercept is off</button>
      <button class="btn" data-a="action" disabled>Action ▾</button>
      <button class="btn" data-a="fwdall" disabled>Forward all</button>
      <button class="btn" data-a="browser">Open browser</button>
      <span class="hint" data-target></span>
      <div class="spacer"></div>
      <label class="chk"><input type="checkbox" data-a="resp"> Intercept responses</label>
      <label class="chk" title="WebSocket messages to the server"><input type="checkbox" data-a="wsout"> WS →</label>
      <label class="chk" title="WebSocket messages to the client"><input type="checkbox" data-a="wsin"> WS ←</label>
    </div>`));
  const q = (a) => $(`[data-a=${a}]`, ic);
  const qwrap = el('div', 'col'); qwrap.style.height = '150px'; qwrap.style.flex = 'none';
  const qsplit = el('div', 'hsplit');
  const icRow = el('div', 'row'); const icEdHost = el('div', 'row'); const icInspHost = el('div', 'insp'); icRow.append(icEdHost, icInspHost);
  ic.append(qwrap, qsplit, icRow);
  splitter(qsplit, qwrap, 'h', 'intercept-q');
  let pending = [], selPid = null, loadedPid = null;
  const qgrid = new Grid(qwrap, {
    id: 'intercept-q', key: (p) => p.pid, sortKey: 'pid', stickBottom: false,
    empty: 'Intercept is off. Turn it on, then browse through the proxy to hold messages here.',
    columns: [
      { k: 'pid', t: '#', w: '54px', get: (p) => p.flow_id, cls: () => 'dimc' },
      { k: 'dir', t: 'Direction', w: '120px', get: (p) => p.kind === 'request' ? '→ Request' : p.kind === 'response' ? '← Response' : p.message.method === 'to_server' ? '→ WS message' : '← WS message', cls: (p) => p.kind === 'request' || p.message.method === 'to_server' ? 's3' : 's4' },
      { k: 'host', t: 'Host', w: '22%', get: (p) => splitUrl(urlOf(p)).origin },
      { k: 'method', t: 'Method', w: '72px', get: (p) => p.kind === 'ws' ? 'WS' : p.context.split(' ')[0] },
      { k: 'url', t: 'URL', w: '', get: (p) => splitUrl(urlOf(p)).path },
      { k: 'status', t: 'Status code', w: '90px', get: (p) => p.kind === 'response' ? String(p.message.status) : '', cls: (p) => p.kind === 'response' ? 's' + String(p.message.status)[0] : '' },
      { k: 'held', t: 'Time held', w: '82px', get: (p) => Math.max(0, Math.round((Date.now() - p.since) / 1000)) + ' s', sort: (p) => p.since },
    ],
    rowClass: (p) => flowRowClass(FLOWS.get(p.flow_id) || {}),
    onSelect: (p) => { selPid = p.pid; render(); },
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, actionMenu(rows)),
  });
  const ED_IC = new MessageEditor(icEdHost, {
    title: 'Message', id: 'intercept', editable: true,
    base: () => cur() ? baseOf(cur()) : undefined,
    flowId: () => cur()?.flow_id,
    request: () => heldRequest(),
  });
  const INSP_IC = new Inspector(icInspHost, { editor: ED_IC });
  ED_IC.onselect = (s) => { if (s !== INSP_IC.selection) INSP_IC.update({ selection: s }); };
  const urlOf = (p) => p.kind === 'ws' ? p.message.url : p.context.slice(p.context.indexOf(' ') + 1);
  const baseOf = (p) => splitUrl(urlOf(p)).origin;
  const cur = () => pending.find((p) => p.pid === selPid);
  let inspTimer; ED_IC.onchange = () => { clearTimeout(inspTimer); inspTimer = setTimeout(inspectHeld, 200); };
  function inspectHeld() {
    const c = cur(); if (!c) return INSP_IC.update({ req: null, resp: null, selection: '' });
    if (c.kind === 'ws') return INSP_IC.update({ req: null, resp: null });
    let m; try { m = ED_IC.parse(baseOf(c)); } catch (e) { return; }
    INSP_IC.update(c.kind === 'request' ? { req: m, resp: null } : { req: null, resp: m });
  }
  function heldRequest() {
    const c = cur(); if (!c) return null;
    if (c.kind !== 'request') return null;
    try { return ED_IC.parse(baseOf(c)); } catch (e) { return c.message; }
  }
  // Queue events arrive in bursts; apply only the newest reply so an older
  // one can't briefly bring back items that were already handled.
  let loadSeq = 0;
  async function load() {
    const my = ++loadSeq;
    let list; try { list = await api('/api/pending'); } catch (e) { return; }
    if (my !== loadSeq) return;
    pending = list;
    if (!cur()) selPid = pending.length ? pending[0].pid : null;
    render();
  }
  function render() {
    $('#qcount').textContent = pending.length || '';
    const s = SETTINGS.cur || {};
    qgrid.emptyEl.textContent = s.intercept_requests || s.intercept_responses ? 'Intercept is on. Waiting for messages…' : 'Intercept is off. Turn it on, then browse through the proxy to hold messages here.';
    qgrid.setRows(pending);
    if (selPid != null && qgrid.focusKey !== selPid) { qgrid.sel = new Set([selPid]); qgrid.focusKey = selPid; qgrid.paint(); }
    const c = cur();
    q('fwd').disabled = q('drop').disabled = q('action').disabled = !c; q('fwdall').disabled = !pending.length;
    $('[data-target]', ic).textContent = c ? `${c.kind === 'request' ? 'Request to' : 'Response from'} ${baseOf(c)}` : '';
    if (!c) { if (loadedPid !== null || !ED_IC.text) { loadedPid = null; ED_IC.set(null, 'No message is being held.'); inspectHeld(); } return; }
    if (loadedPid !== c.pid) { loadedPid = c.pid; ED_IC.set(c.message); inspectHeld(); }
  }
  async function forward(alsoResponse) {
    const c = cur(); if (!c) return;
    const qs = alsoResponse ? '?intercept_response=1' : '';
    try {
      // Untouched messages are forwarded byte-for-byte by sending no body.
      if (!ED_IC.dirty) await api(`/api/pending/${c.pid}/forward${qs}`, { method: 'POST' });
      else await postJson(`/api/pending/${c.pid}/forward${qs}`, ED_IC.parse(baseOf(c)));
    } catch (e) { toast(e.message); }
  }
  const drop = () => { const c = cur(); if (c) api(`/api/pending/${c.pid}/drop`, { method: 'POST' }).catch((e) => toast(e.message)); };
  const toggle = () => saveSettings({ intercept_requests: !SETTINGS.cur.intercept_requests });
  function actionMenu() {
    const c = cur(); if (!c) return [];
    const host = new URL(urlOf(c)).hostname;
    const ext = (splitUrl(urlOf(c)).path.split('?')[0].match(/\.([a-z0-9]{1,8})$/i) || [])[1];
    return [
      { label: 'Forward', hint: 'Ctrl+F', fn: () => forward(false) },
      c.kind === 'request' ? { label: 'Forward and intercept the response', fn: () => forward(true) } : null,
      { label: 'Drop', fn: drop },
      { sep: 1 },
      { header: "Don't intercept" },
      { label: `Requests to ${host}`, fn: () => saveSettings({ intercept_exclude_hosts: [...SETTINGS.cur.intercept_exclude_hosts, host] }).then(() => toast(`Won't intercept ${host}`, true)) },
      ext ? { label: `Requests with extension .${ext}`, fn: () => saveSettings({ intercept_skip_static: true, static_extensions: SETTINGS.cur.static_extensions + ',' + ext }).then(() => toast(`Won't intercept .${ext}`, true)) } : null,
      { sep: 1 },
      { label: 'Send to Replay', hint: 'Ctrl+R', disabled: c.kind !== 'request', fn: () => SEND.replay(heldRequest()) },
      { label: 'Send to Fuzzer', hint: 'Ctrl+I', disabled: c.kind !== 'request', fn: () => SEND.fuzzer(heldRequest()) },
      { label: 'Send to Comparer', fn: () => SEND.comparer(ED_IC.current(), `#${c.flow_id} ${c.kind}`) },
      { label: 'Add to scope', fn: () => addToScope([urlOf(c)]) },
      { sep: 1 },
      { header: 'Highlight' },
      { swatches: [...HL_COLORS, ''], fn: (col) => annotate([c.flow_id], { highlight: col }) },
      { label: 'Add note…', fn: () => editNote([c.flow_id]) },
      { label: 'Copy URL', fn: () => copyText(urlOf(c), 'URL') },
      c.kind === 'request' ? { label: 'Copy as curl command', fn: () => copyText(curlFor(heldRequest()), 'curl command') } : null,
    ];
  }
  q('fwd').onclick = () => forward(false); q('drop').onclick = drop; q('toggle').onclick = toggle;
  q('fwdall').onclick = () => api('/api/pending/forward_all', { method: 'POST' }).catch((e) => toast(e.message));
  q('action').onclick = (e) => menuAt(e.target, actionMenu());
  q('resp').onchange = (e) => saveSettings({ intercept_responses: e.target.checked });
  q('wsout').onchange = (e) => saveSettings({ intercept_ws_to_server: e.target.checked });
  q('wsin').onchange = (e) => saveSettings({ intercept_ws_to_client: e.target.checked });
  q('browser').onclick = () => openBrowser();
  bus.on('settings', (s) => {
    q('toggle').textContent = s.intercept_requests ? 'Intercept is on' : 'Intercept is off';
    q('toggle').classList.toggle('toggled', !!s.intercept_requests); q('resp').checked = s.intercept_responses;
    q('wsout').checked = !!s.intercept_ws_to_server; q('wsin').checked = !!s.intercept_ws_to_client; render();
  });
  bus.on('pending', load);
  setInterval(() => { if (pending.length && isSub('intercept')) qgrid.paint(); }, 1000);

  // ============================ HTTP history ============================
  const hp = tabs.panes.history;
  const hTools = [el('span', 'spacer')];
  const hImport = el('button', 'btn', 'Import HAR…'); const hExport = el('button', 'btn', 'Export HAR'); const hClear = el('button', 'btn', 'Clear history');
  hTools.push(hImport, hExport, hClear);
  const hFilter = new FilterBar(hp, 'history', () => refreshHistory(), hTools);
  const htw = el('div', 'col'); htw.style.height = '45%'; htw.style.flex = 'none';
  const hsplit = el('div', 'hsplit');
  const hRow = el('div', 'row'); const hReqHost = el('div', 'row'), hRespHost = el('div', 'row'), hInspHost = el('div', 'insp');
  hRow.append(hReqHost, hRespHost, hInspHost); hp.append(htw, hsplit, hRow);
  splitter(hsplit, htw, 'h', 'history');
  const C = FLOW_COLS;
  const hgrid = new Grid(htw, {
    id: 'history', sortKey: 'id',
    columns: [C.id, C.host, C.method, C.url, C.params, C.edited, C.status, C.length, C.mime, C.ext, C.title, C.notes, C.tls, Object.assign({}, C.protocol, { hidden: true }),
      Object.assign({}, C.ip, { hidden: true }), Object.assign({}, C.cookies, { hidden: true }), C.time, Object.assign({}, C.rtt, { hidden: true }), Object.assign({}, C.scope, { hidden: true })],
    rowClass: flowRowClass, empty: 'No requests yet. Browse through the proxy, or click "Open browser".',
    onSelect: (f) => showDetail(f.id),
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, flowMenu(rows.map((r) => r.id), { extra: [
      { sep: 1 },
      { label: rows.length > 1 ? `Delete ${rows.length} items` : 'Delete item', fn: () => postJson('/api/flows/delete', { ids: rows.map((r) => r.id) }) },
      { label: 'Clear history', fn: clearHistory },
    ] })),
    onDelete: (rows) => postJson('/api/flows/delete', { ids: rows.map((r) => r.id) }),
    copyText: (f) => f.url,
  });
  const ED_HREQ = new MessageEditor(hReqHost, { title: 'Request', id: 'h-req', flowId: () => selFlow });
  const ED_HRESP = new MessageEditor(hRespHost, { title: 'Response', id: 'h-resp', flowId: () => selFlow, request: () => selDetail?.request });
  const INSP_H = new Inspector(hInspHost);
  for (const ed of [ED_HREQ, ED_HRESP]) ed.onselect = (s) => { if (s !== INSP_H.selection) INSP_H.update({ selection: s }); };
  let selFlow = null, selDetail = null;
  const inHistory = (f) => f.tag === 'proxy' || f.tag === 'websocket' || f.tag === 'import';
  const refreshHistory = throttle(() => {
    const all = [...FLOWS.values()].filter(inHistory);
    const shown = all.filter(hFilter.fn);
    hFilter.setCount(shown.length, all.length);
    hgrid.setRows(shown);
  }, 200);
  const metaOf = (d) => d.response ? `${d.response.body_size.toLocaleString()} bytes | ${(d.summary.duration_ms ?? 0).toLocaleString()} millis` : '';
  async function showDetail(id) {
    selFlow = id;
    try {
      const d = await flowDetail(id); if (selFlow !== id) return;
      selDetail = d;
      if (d.original_request) ED_HREQ.setVersions(d.original_request, d.request); else ED_HREQ.set(d.request);
      ED_HREQ.info.textContent = d.summary.edited_req ? 'edited' : '';
      if (d.response) { if (d.original_response) ED_HRESP.setVersions(d.original_response, d.response); else ED_HRESP.set(d.response); }
      else ED_HRESP.set(null, d.summary.error ? 'Error: ' + d.summary.error : d.summary.state === 'dropped' ? 'Dropped by the interceptor.' : 'No response yet.');
      ED_HRESP.info.textContent = (d.summary.edited_resp ? 'edited · ' : '') + metaOf(d);
      INSP_H.update({ req: d.request, resp: d.response, selection: '' });
    } catch (e) { toast(e.message); }
  }
  function clearHistory() { if (confirm('Clear all HTTP history? This cannot be undone.')) api('/api/flows', { method: 'DELETE' }).catch((e) => toast(e.message)); }
  hClear.onclick = clearHistory;
  hExport.onclick = () => download('/api/export/har?ids=' + hgrid.view.map((f) => f.id).join(','));
  hImport.onclick = () => {
    const inp = el('input'); inp.type = 'file'; inp.accept = '.har,application/json';
    inp.onchange = async () => { const f = inp.files[0]; if (!f) return; try { const r = await api('/api/import/har', { method: 'POST', headers: { 'content-type': 'application/json' }, body: await f.text() }); toast(`Imported ${r.imported} items`, true); } catch (e) { toast(e.message); } };
    inp.click();
  };
  function resetHistoryView() {
    selFlow = null; selDetail = null; ED_HREQ.set(null, 'Select a request in the table above.'); ED_HRESP.set(null, '');
    ED_HREQ.info.textContent = ED_HRESP.info.textContent = ''; INSP_H.update({ req: null, resp: null, selection: '' });
  }
  bus.on('flows', refreshHistory);
  bus.on('flow', (f) => { if (inHistory(f)) { refreshHistory(); if (f.id === selFlow && ['done', 'error', 'held-response', 'dropped'].includes(f.state)) showDetail(f.id); } });
  bus.on('goto-flow', (id) => { showMain('proxy'); tabs.show('history'); refreshHistory(); setTimeout(() => { if (!hgrid.select(id)) toast(`#${id} is not in the current view`); }, 250); });
  resetHistoryView();

  // ============================ WebSockets history ============================
  const wp = tabs.panes.wshistory;
  const WS = new Map();
  const wsBar = h(`<div class="bar"><input type="search" placeholder="Filter by URL…" style="width:280px">
      <select><option value="">Both directions</option><option value="1">→ To server</option><option value="0">← To client</option></select>
      <span class="hint"></span><div class="spacer"></div><button class="btn">Clear</button></div>`);
  wp.append(wsBar);
  const [wsQ, wsDir, wsCount, wsClear] = [$('input', wsBar), $('select', wsBar), $('.hint', wsBar), $('button', wsBar)];
  const wtw = el('div', 'col'); wtw.style.height = '45%'; wtw.style.flex = 'none';
  const wsplit = el('div', 'hsplit'); const wView = el('div', 'me'); wp.append(wtw, wsplit, wView);
  splitter(wsplit, wtw, 'h', 'ws');
  wView.append(h(`<div class="mebar"><span class="metitle">Message</span><div class="tabs modes"><button class="on" data-m="text">Text</button><button data-m="hex">Hex</button></div><span class="spacer"></span><span class="meinfo"></span></div>`));
  const wPre = el('pre'); wPre.style.cssText = 'flex:1;margin:0;overflow:auto;padding:8px 10px;font:var(--edfont)/1.5 var(--mono);white-space:pre-wrap;word-break:break-all';
  wView.append(wPre);
  let wsMode = 'text', wsSel = null, wsDetail = null;
  $$('[data-m]', wView).forEach((b) => b.onclick = () => { wsMode = b.dataset.m; $$('[data-m]', wView).forEach((x) => x.classList.toggle('on', x === b)); paintWs(); });
  const wgrid = new Grid(wtw, {
    id: 'ws', sortKey: 'id', empty: 'WebSocket messages passing through the proxy appear here.',
    columns: [
      { k: 'id', t: '#', w: '58px', get: (m) => m.id, cls: () => 'dimc' },
      { k: 'url', t: 'URL', w: '', get: (m) => m.url },
      { k: 'dir', t: 'Direction', w: '110px', get: (m) => m.to_server ? '→ To server' : '← To client', cls: (m) => m.to_server ? 's3' : 's4' },
      { k: 'kind', t: 'Type', w: '70px', get: (m) => m.kind },
      { k: 'length', t: 'Length', w: '76px', get: (m) => m.length, cls: () => 'r' },
      { k: 'tls', t: 'TLS', w: '42px', get: (m) => tick(/^(https|wss)/.test(m.url)), cls: () => 'c' },
      { k: 'time', t: 'Time', w: '72px', get: (m) => clock(m.ts), sort: (m) => m.ts },
    ],
    onSelect: async (m) => { wsSel = m.id; try { wsDetail = await api('/api/ws/' + m.id); if (wsSel === m.id) paintWs(); } catch (e) { toast(e.message); } },
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, [
      { label: 'Copy message', disabled: rows.length !== 1, fn: async () => { const d = await api('/api/ws/' + rows[0].id); copyText(d.text ?? d.b64, 'Message'); } },
      { label: 'Send to Decoder', disabled: rows.length !== 1, fn: async () => { const d = await api('/api/ws/' + rows[0].id); SEND.decoder(d.text ?? d.b64); } },
      { label: 'Send to Comparer', fn: async () => { for (const r of rows.slice(0, 20)) { const d = await api('/api/ws/' + r.id); SEND.comparer(d.text ?? d.b64, `WS #${r.id}`); } } },
      { label: 'Show handshake in HTTP history', disabled: rows.length !== 1, fn: () => bus.emit('goto-flow', rows[0].flow_id) },
      { label: 'Send to Replay (WebSocket)', disabled: rows.length !== 1, fn: async () => { const d = await flowDetail(rows[0].flow_id); SEND.wsReplay(rows[0].url, d.request.headers); } },
    ]),
  });
  function paintWs() {
    const d = wsDetail; $('.meinfo', wView).textContent = d ? `${d.length} bytes${d.truncated ? ' (truncated)' : ''}` : '';
    if (!d) { wPre.textContent = ''; return; }
    const bytes = d.text != null ? TE.encode(d.text) : b64ToBytes(d.b64);
    if (wsMode === 'hex' || d.text == null) wPre.textContent = hexdump(bytes);
    else { const t = d.text.trim(); wPre.textContent = (t[0] === '{' || t[0] === '[') ? (() => { try { JSON.parse(t); return formatJson(t); } catch (e) { return d.text; } })() : d.text; }
  }
  const refreshWs = throttle(() => {
    const qv = wsQ.value.toLowerCase(), dir = wsDir.value;
    const all = [...WS.values()];
    const shown = all.filter((m) => (!dir || String(+m.to_server) === dir) && (!qv || m.url.toLowerCase().includes(qv) || (m.preview || '').toLowerCase().includes(qv)));
    wsCount.textContent = `${shown.length} of ${all.length} messages`;
    wgrid.setRows(shown);
  }, 250);
  wsQ.oninput = refreshWs; wsDir.onchange = refreshWs;
  wsClear.onclick = () => api('/api/ws', { method: 'DELETE' }).catch((e) => toast(e.message));
  async function loadWs() { try { const list = await api('/api/ws'); WS.clear(); for (const m of list) WS.set(m.id, m); refreshWs(); } catch (e) {} }
  bus.on('ws', (m) => { WS.set(m.id, m); refreshWs(); });
  bus.on('ws_clear', () => { WS.clear(); wsDetail = null; paintWs(); refreshWs(); });

  // ============================ Match and replace ============================
  const mp = tabs.panes.matchreplace;
  mp.style.overflow = 'auto';
  const ITEMS = { request_header: 'Request header', request_body: 'Request body', request_first_line: 'Request first line', response_header: 'Response header', response_body: 'Response body' };
  mp.append(h(`<div style="padding:12px 16px;max-width:1200px">
    <p class="hint" style="margin-top:0">Rules rewrite every request and response passing through the proxy, before interception. Header rules apply to each header line (<code>Name: value</code>); an empty match adds the replacement as a new header, and a header replaced with nothing is removed. Regex replacements can use <code>$1</code>.</p>
    <div class="inline" style="margin-bottom:8px"><button class="btn" data-a="add">Add rule</button><button class="btn" data-a="up">Move up</button><button class="btn" data-a="down">Move down</button><button class="btn" data-a="del">Remove</button><span class="hint" data-a="msg"></span></div>
    <table class="rules"><thead><tr><th style="width:56px">Enabled</th><th style="width:150px">Item</th><th>Match</th><th>Replace</th><th style="width:56px">Regex</th><th style="width:22%">Comment</th></tr></thead><tbody></tbody></table>
    <h3 style="margin:22px 0 6px;font-size:13px;color:var(--accent)">Test rules</h3>
    <div class="inline" style="margin-bottom:6px"><select data-a="tkind"><option value="request">Request</option><option value="response">Response</option></select><button class="btn" data-a="test">Test</button><span class="hint">Applies all enabled rules to the sample.</span></div>
    <div class="row" style="gap:10px;min-height:200px"><textarea class="plain" rows="10" data-a="tin">GET /index.html HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0
Referer: https://example.com/
If-None-Match: "abc"

</textarea><textarea class="plain" rows="10" data-a="tout" readonly></textarea></div></div>`));
  const mq = (a) => $(`[data-a=${a}]`, mp);
  let mrSel = -1;
  const saveRules = debounce((rules) => saveSettings({ match_replace: rules }).then(() => { mq('msg').textContent = 'Saved'; setTimeout(() => mq('msg').textContent = '', 1200); }), 400);
  function renderRules() {
    const rules = SETTINGS.cur.match_replace; const tb = $('tbody', mp); tb.replaceChildren();
    rules.forEach((r, i) => {
      const tr = el('tr', r.enabled ? '' : 'dis'); if (i === mrSel) tr.style.outline = '2px solid var(--accent)';
      tr.onmousedown = () => { mrSel = i; $$('tr', tb).forEach((x, j) => x.style.outline = j === i ? '2px solid var(--accent)' : ''); };
      const cell = (node) => { const td = el('td'); td.append(node); tr.append(td); return node; };
      const en = cell(el('input')); en.type = 'checkbox'; en.checked = r.enabled; en.parentNode.className = 'c';
      const it = cell(el('select')); for (const [k, v] of Object.entries(ITEMS)) { const o = el('option', null, v); o.value = k; it.append(o); } it.value = r.item;
      const ma = cell(el('input')); ma.type = 'text'; ma.value = r.match; ma.placeholder = '(empty: add header)';
      const re = cell(el('input')); re.type = 'text'; re.value = r.replace;
      const rx = cell(el('input')); rx.type = 'checkbox'; rx.checked = r.regex; rx.parentNode.className = 'c';
      const co = cell(el('input')); co.type = 'text'; co.value = r.comment;
      const upd = () => { const rules2 = JSON.parse(JSON.stringify(SETTINGS.cur.match_replace)); rules2[i] = { enabled: en.checked, item: it.value, match: ma.value, replace: re.value, regex: rx.checked, comment: co.value }; tr.className = en.checked ? '' : 'dis'; SETTINGS.cur.match_replace = rules2; saveRules(rules2); };
      [en, it, rx].forEach((x) => x.onchange = upd); [ma, re, co].forEach((x) => x.oninput = upd);
      tb.append(tr);
    });
  }
  const mutate = (fn) => { const rules = JSON.parse(JSON.stringify(SETTINGS.cur.match_replace)); fn(rules); saveSettings({ match_replace: rules }); renderRules(); };
  mq('add').onclick = () => mutate((r) => { r.push({ enabled: true, item: 'request_header', match: '', replace: '', regex: false, comment: '' }); mrSel = r.length - 1; });
  mq('del').onclick = () => { if (mrSel < 0) return toast('Select a rule first', true); mutate((r) => { r.splice(mrSel, 1); mrSel = Math.min(mrSel, r.length - 1); }); };
  mq('up').onclick = () => { if (mrSel > 0) mutate((r) => { [r[mrSel - 1], r[mrSel]] = [r[mrSel], r[mrSel - 1]]; mrSel--; }); };
  mq('down').onclick = () => { if (mrSel >= 0 && mrSel < SETTINGS.cur.match_replace.length - 1) mutate((r) => { [r[mrSel + 1], r[mrSel]] = [r[mrSel], r[mrSel + 1]]; mrSel++; }); };
  mq('tkind').onchange = () => { mq('tin').value = mq('tkind').value === 'request' ? 'GET /index.html HTTP/1.1\nHost: example.com\nUser-Agent: Mozilla/5.0\nReferer: https://example.com/\n\n' : 'HTTP/1.1 200 OK\nContent-Type: text/html\nStrict-Transport-Security: max-age=31536000\n\n<html><body>Hello</body></html>'; };
  mq('test').onclick = async () => { try { const r = await postJson('/api/match_replace/test', { kind: mq('tkind').value, text: mq('tin').value, rules: SETTINGS.cur.match_replace }); mq('tout').value = r.text; } catch (e) { toast(e.message); } };
  let lastRulesJson = '';
  bus.on('settings', (s) => { const j = JSON.stringify(s.match_replace); if (j !== lastRulesJson && !mp.contains(document.activeElement)) { lastRulesJson = j; renderRules(); } });

  // ============================ actions ============================
  const histReq = async () => selFlow != null ? (await flowDetail(selFlow)).request : null;
  action('intercept.forward', 'Forward intercepted message', 'Ctrl+F', () => forward(false), { when: () => isSub('intercept') && !!cur(), group: 'Proxy' });
  action('intercept.drop', 'Drop intercepted message', '', drop, { when: () => isSub('intercept') && !!cur(), group: 'Proxy' });
  action('intercept.toggle', 'Toggle intercept', 'Ctrl+T', toggle, { group: 'Proxy' });
  action('intercept.forwardAll', 'Forward all intercepted messages', '', () => api('/api/pending/forward_all', { method: 'POST' }), { group: 'Proxy' });
  action('history.clear', 'Clear HTTP history', '', clearHistory, { group: 'Proxy' });
  action('history.filter', 'Edit HTTP history filter', '', () => { showMain('proxy'); tabs.show('history'); hFilter.open(); }, { group: 'Proxy' });
  action('history.top', 'Go to top of table', '', () => activeGrid()?.goto(0), { group: 'Table' });
  action('history.bottom', 'Go to bottom of table', '', () => { const g = activeGrid(); g?.goto(g.view.length - 1); }, { group: 'Table' });
  function activeGrid() { return isSub('history') ? hgrid : isSub('wshistory') ? wgrid : isSub('intercept') ? qgrid : (window.ACTIVE_GRID ? window.ACTIVE_GRID() : null); }

  return {
    historyGrid: hgrid,
    load, loadWs, refreshHistory, resetHistoryView, tabs, activeGrid,
    currentRequest: async () => {
      if (isSub('intercept')) return heldRequest();
      if (isSub('history')) return histReq();
      return null;
    },
    currentFlowIds: () => isSub('history') ? hgrid.selected().map((f) => f.id) : isSub('intercept') && cur() ? [cur().flow_id] : [],
  };
})();
