'use strict';
// Target: Site map and Scope.

const Target = (() => {
  const section = $('#target');
  const tabs = subTabs(section, [{ id: 'sitemap', label: 'Site map' }, { id: 'issues', label: 'Issues', badge: 'icount' }, { id: 'scope', label: 'Scope' }], 'target');
  const ISSUES = new Map();
  const SEV_RANK = { High: 0, Medium: 1, Low: 2, Information: 3 };
  const SEV_COLOR = { High: 'var(--bad)', Medium: '#e67e22', Low: 'var(--warn)', Information: 'var(--info)' };

  // ============================ Site map ============================
  const sp = tabs.panes.sitemap;
  const onlyReq = el('label', 'chk'); const onlyReqBox = el('input'); onlyReqBox.type = 'checkbox'; onlyReqBox.checked = store.get('sm:onlyRequested', false);
  onlyReq.append(onlyReqBox, ' Show only requested items');
  const scopeOnly = el('label', 'chk'); const scopeOnlyBox = el('input'); scopeOnlyBox.type = 'checkbox'; scopeOnlyBox.checked = store.get('sm:scopeOnly', false);
  scopeOnly.append(scopeOnlyBox, ' Show only in-scope hosts');
  const filter = new FilterBar(sp, 'sitemap', () => rebuild(), [onlyReq, scopeOnly]);
  onlyReqBox.onchange = () => { store.set('sm:onlyRequested', onlyReqBox.checked); rebuild(); };
  scopeOnlyBox.onchange = () => { store.set('sm:scopeOnly', scopeOnlyBox.checked); rebuild(); };
  const body = el('div', 'row');
  const treeBox = el('div', 'tree'); treeBox.tabIndex = 0; treeBox.style.width = '320px'; treeBox.style.flex = 'none';
  const vs = el('div', 'vsplit');
  const right = el('div', 'col'); right.style.flex = '1';
  body.append(treeBox, vs, right); sp.append(body);
  splitter(vs, treeBox, 'v', 'sitemap-tree');
  const tableBox = el('div', 'col'); tableBox.style.height = '40%'; tableBox.style.flex = 'none';
  const hs = el('div', 'hsplit');
  const edRow = el('div', 'row'); const reqHost = el('div', 'row'), respHost = el('div', 'row'), inspHost = el('div', 'insp');
  edRow.append(reqHost, respHost, inspHost); right.append(tableBox, hs, edRow);
  splitter(hs, tableBox, 'h', 'sitemap-table');
  const C = FLOW_COLS;
  const grid = new Grid(tableBox, {
    id: 'sitemap', sortKey: 'url', stickBottom: false, empty: 'Select a host or folder in the tree.',
    columns: [C.host, C.method, C.url, C.params, C.status, C.length, C.mime, C.title, C.notes, Object.assign({}, C.time, { t: 'Time requested' }), Object.assign({}, C.id, { hidden: true })],
    rowClass: flowRowClass,
    onSelect: (f) => showDetail(f.id),
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, flowMenu(rows.map((r) => r.id), { extra: [{ sep: 1 }, { label: 'Delete item(s)', fn: () => postJson('/api/flows/delete', { ids: rows.map((r) => r.id) }) }] })),
    copyText: (f) => f.url,
  });
  const ED_REQ = new MessageEditor(reqHost, { title: 'Request', id: 'sm-req', flowId: () => selFlow });
  const ED_RESP = new MessageEditor(respHost, { title: 'Response', id: 'sm-resp', flowId: () => selFlow, request: () => selDetail?.request });
  const INSP = new Inspector(inspHost);
  for (const ed of [ED_REQ, ED_RESP]) ed.onselect = (s) => { if (s !== INSP.selection) INSP.update({ selection: s }); };
  let selFlow = null, selDetail = null;
  async function showDetail(id) {
    selFlow = id;
    try {
      const d = await flowDetail(id); if (selFlow !== id) return; selDetail = d;
      ED_REQ.set(d.request);
      if (d.response) ED_RESP.set(d.response); else ED_RESP.set(null, d.summary.error ? 'Error: ' + d.summary.error : 'No response.');
      INSP.update({ req: d.request, resp: d.response, selection: '' });
    } catch (e) { toast(e.message); }
  }
  ED_REQ.set(null, 'Select an item.'); ED_RESP.set(null, '');

  const DISCOVERED = new Set();
  const expanded = new Set(store.get('sm:expanded', []));
  let root = null, selKey = null, nodeByKey = new Map();
  const node = (key, name, parent) => ({ key, name, parent, children: new Map(), items: [], requested: false, scope: false, count: 0 });
  function insert(url, flow) {
    const { origin, path } = splitUrl(url);
    const qi = path.indexOf('?');
    const p = qi < 0 ? path : path.slice(0, qi), query = qi < 0 ? '' : path.slice(qi);
    let n = root.children.get(origin);
    if (!n) { n = node(origin, origin, root); n.isHost = true; root.children.set(origin, n); }
    const segs = p.split('/').slice(1);
    let key = origin;
    segs.forEach((s, i) => {
      const last = i === segs.length - 1;
      key += '/' + s;
      if (last && s === '') return; // trailing slash: the folder itself
      let c = n.children.get(s);
      if (!c) { c = node(key, s, n); c.isFile = last; n.children.set(s, c); }
      if (!last) c.isFile = false;
      n = c;
    });
    if (query) { let c = n.children.get(query); if (!c) { c = node(n.key + query, query, n); c.isFile = true; n.children.set(query, c); } n = c; }
    if (flow) { n.items.push(flow); for (let x = n; x; x = x.parent) { x.requested = true; x.count++; if (flow.in_scope) x.scope = true; } }
  }
  const rebuild = throttle(() => {
    root = node('', '', null);
    const flows = [...FLOWS.values()].filter((f) => (f.tag === 'proxy' || f.tag === 'import' || f.tag === 'websocket') && filter.fn(f));
    for (const f of flows) insert(f.url, f);
    if (!onlyReqBox.checked) for (const u of DISCOVERED) insert(u, null);
    if (scopeOnlyBox.checked) for (const [k, n] of root.children) if (!n.scope) root.children.delete(k);
    filter.setCount(flows.length, [...FLOWS.values()].filter((f) => f.tag === 'proxy' || f.tag === 'import').length);
    renderTree(); showNode();
  }, 500);
  let sevByKey = new Map();
  function renderTree() {
    sevByKey = new Map();
    for (const i of ISSUES.values()) {
      if (i.false_positive) continue;
      let key = i.origin; const segs = i.path.split('/').filter(Boolean);
      const bump = (k) => { const cur = sevByKey.get(k); if (!cur || SEV_RANK[i.severity] < SEV_RANK[cur]) sevByKey.set(k, i.severity); };
      bump(key); for (const sg of segs) { key += '/' + sg; bump(key); }
    }
    nodeByKey = new Map(); const frag = document.createDocumentFragment();
    const walk = (n, depth) => {
      const kids = [...n.children.values()].sort((a, b) => (a.isFile === b.isFile ? a.name.localeCompare(b.name, undefined, { numeric: true }) : a.isFile ? 1 : -1));
      for (const c of kids) {
        nodeByKey.set(c.key, c);
        const hasKids = c.children.size > 0, open = expanded.has(c.key);
        const row = el('div', 'tn' + (c.key === selKey ? ' sel' : '') + (c.requested ? '' : ' gray') + (c.scope ? ' scope' : ''));
        row.style.paddingLeft = depth * 14 + 4 + 'px'; row.dataset.key = c.key;
        const tw = el('span', 'tw-c', hasKids ? (open ? '▾' : '▸') : '');
        tw.onclick = (e) => { e.stopPropagation(); toggle(c.key); };
        const ic = el('span', 'ic', c.isHost ? '◉' : c.isFile ? '▫' : '▭');
        row.append(tw, ic, el('span', null, c.isHost ? c.name : c.name || '/'));
        if (c.count) row.append(el('span', 'cnt', String(c.count)));
        const sev = sevByKey.get(c.key);
        if (sev) { const d = el('span', null, ' ●'); d.style.color = SEV_COLOR[sev]; d.title = `Highest issue severity here: ${sev}`; row.append(d); }
        row.title = c.key;
        row.onclick = () => select(c.key);
        row.ondblclick = () => toggle(c.key);
        row.oncontextmenu = (e) => { e.preventDefault(); select(c.key); showMenu(e.clientX, e.clientY, treeMenu(c)); };
        frag.append(row);
        if (hasKids && open) walk(c, depth + 1);
      }
    };
    walk(root, 0);
    treeBox.replaceChildren(frag);
    if (!root.children.size) treeBox.append(el('div', 'empty', 'Hosts appear here as you browse through the proxy.'));
  }
  const saveExpanded = () => store.set('sm:expanded', [...expanded].slice(-2000));
  function toggle(key) { if (expanded.has(key)) expanded.delete(key); else expanded.add(key); saveExpanded(); renderTree(); }
  function select(key) { selKey = key; $$('.tn', treeBox).forEach((r) => r.classList.toggle('sel', r.dataset.key === key)); showNode(); }
  const subtree = (n, out = []) => { out.push(...n.items); for (const c of n.children.values()) subtree(c, out); return out; };
  function showNode() { const n = nodeByKey.get(selKey); grid.setRows(n ? subtree(n) : []); }
  function expandAll(n, requestedOnly) { for (const c of n.children.values()) { if (requestedOnly && !c.requested) continue; expanded.add(c.key); expandAll(c, requestedOnly); } }
  function treeMenu(n) {
    const ids = subtree(n).map((f) => f.id);
    const url = n.isHost ? n.key + '/' : n.key;
    return [
      { label: 'Add to scope', fn: () => addToScope([url]) },
      { label: 'Exclude from scope', fn: () => addToScope([url], true) },
      { sep: 1 },
      { label: 'Expand branch', fn: () => { expanded.add(n.key); expandAll(n); saveExpanded(); renderTree(); } },
      { label: 'Expand requested items', fn: () => { expanded.add(n.key); expandAll(n, true); saveExpanded(); renderTree(); } },
      { label: 'Collapse branch', fn: () => { for (const k of [...expanded]) if (k === n.key || k.startsWith(n.key + '/') || k.startsWith(n.key + '?')) expanded.delete(k); saveExpanded(); renderTree(); } },
      { sep: 1 },
      { label: ids.length === 1 ? 'Send to Replay' : 'Send first item to Replay', disabled: !ids.length, fn: async () => SEND.replay((await flowDetail(ids[0])).request) },
      { label: `Send ${ids.length} item(s) to Organizer`, disabled: !ids.length, fn: () => SEND.organizer(ids) },
      { label: 'Copy URLs in this branch', fn: () => { const urls = new Set(subtree(n).map((f) => f.url)); copyText([...urls].join('\n'), 'URLs'); } },
      { label: 'Save branch as HAR', disabled: !ids.length, fn: () => download('/api/export/har?ids=' + ids.join(',')) },
      { label: `Delete ${n.isHost ? 'host' : 'branch'} (${ids.length} items)`, disabled: !ids.length, fn: () => { if (confirm(`Delete ${ids.length} items under ${n.key}?`)) postJson('/api/flows/delete', { ids }); } },
    ];
  }
  treeBox.onkeydown = (e) => {
    const rows = $$('.tn', treeBox); const i = rows.findIndex((r) => r.dataset.key === selKey);
    if (e.key === 'ArrowDown' && rows[i + 1]) { e.preventDefault(); select(rows[i + 1].dataset.key); rows[i + 1].scrollIntoView({ block: 'nearest' }); }
    if (e.key === 'ArrowUp' && i > 0) { e.preventDefault(); select(rows[i - 1].dataset.key); rows[i - 1].scrollIntoView({ block: 'nearest' }); }
    if (e.key === 'ArrowRight' && selKey && !expanded.has(selKey)) { e.preventDefault(); toggle(selKey); }
    if (e.key === 'ArrowLeft' && selKey) { e.preventDefault(); if (expanded.has(selKey)) toggle(selKey); else { const n = nodeByKey.get(selKey); if (n?.parent?.key) select(n.parent.key); } }
  };
  async function loadDiscovered() { try { const list = await api('/api/discovered'); DISCOVERED.clear(); list.forEach((u) => DISCOVERED.add(u)); rebuild(); } catch (e) {} }
  bus.on('discovered', (urls) => { urls.forEach((u) => DISCOVERED.add(u)); if (isSub('sitemap')) rebuild(); });
  bus.on('flows', rebuild);
  bus.on('flow', () => { if (isSub('sitemap')) rebuild(); });
  bus.on('show:sitemap', rebuild); bus.on('show:target', () => { if (isSub('sitemap')) rebuild(); });

  // ============================ Scope ============================
  const scp = tabs.panes.scope; scp.style.overflow = 'auto';
  scp.append(h(`<div style="padding:12px 18px;max-width:1100px">
    <p class="hint" style="margin-top:0">The target scope decides what counts as in scope everywhere: the history and site map filters, interception rules and the "Show only in-scope" options.</p>
    <div class="inline"><label class="chk"><input type="checkbox" data-a="adv"> Use advanced scope control</label>
      <span class="spacer"></span><button class="btn" data-a="import">Load scope…</button><button class="btn" data-a="export">Save scope</button></div>
    <h3 style="font-size:13px;color:var(--accent);margin:16px 0 6px">Include in scope</h3>
    <div class="inline" style="margin-bottom:6px"><button class="btn" data-a="add-inc">Add</button><button class="btn" data-a="paste-inc">Paste URLs…</button></div>
    <table class="rules" data-t="include"></table>
    <h3 style="font-size:13px;color:var(--accent);margin:18px 0 6px">Exclude from scope</h3>
    <div class="inline" style="margin-bottom:6px"><button class="btn" data-a="add-exc">Add</button><button class="btn" data-a="paste-exc">Paste URLs…</button></div>
    <table class="rules" data-t="exclude"></table>
    <h3 style="font-size:13px;color:var(--accent);margin:18px 0 6px">Out-of-scope traffic</h3>
    <label class="chk"><input type="checkbox" data-a="dontlog"> Don't send out-of-scope items to the history (they are still forwarded)</label>
    <p class="hint" data-a="state"></p></div>`));
  const sq = (a) => $(`[data-a=${a}]`, scp);
  const clone = () => JSON.parse(JSON.stringify(SETTINGS.cur.scope));
  const saveScope = debounce((s) => saveSettings({ scope: s }), 400);
  function renderScope() {
    const s = SETTINGS.cur.scope; sq('adv').checked = s.advanced; sq('dontlog').checked = SETTINGS.cur.history_scope_only;
    for (const which of ['include', 'exclude']) {
      const t = $(`[data-t=${which}]`, scp); t.replaceChildren();
      const head = el('tr');
      const cols = s.advanced ? ['Enabled', 'Protocol', 'Host or IP range (regex)', 'Port (regex)', 'File (regex)', ''] : ['Enabled', 'URL prefix', ''];
      cols.forEach((c, i) => { const th = el('th', null, c); if (i === 0) th.style.width = '60px'; if (i === cols.length - 1) th.style.width = '30px'; if (s.advanced && i === 1) th.style.width = '96px'; head.append(th); });
      t.append(head);
      s[which].forEach((r, i) => {
        const tr = el('tr', r.enabled ? '' : 'dis');
        const td = (n) => { const c = el('td'); c.append(n); tr.append(c); return n; };
        const en = td(el('input')); en.type = 'checkbox'; en.checked = r.enabled; en.parentNode.className = 'c';
        const upd = (k, v) => { const ns = clone(); ns[which][i][k] = v; SETTINGS.cur.scope = ns; tr.className = ns[which][i].enabled ? '' : 'dis'; saveScope(ns); };
        en.onchange = () => upd('enabled', en.checked);
        if (s.advanced) {
          const pr = td(el('select')); for (const p of ['any', 'http', 'https']) { const o = el('option', null, p === 'any' ? 'Any' : p.toUpperCase()); o.value = p; pr.append(o); } pr.value = r.protocol || 'any'; pr.onchange = () => upd('protocol', pr.value);
          for (const k of ['host', 'port', 'file']) { const inp = td(el('input')); inp.type = 'text'; inp.value = r[k]; inp.placeholder = k === 'host' ? '^example\\.com$' : ''; inp.oninput = () => upd(k, inp.value); }
        } else { const inp = td(el('input')); inp.type = 'text'; inp.value = r.prefix; inp.placeholder = 'https://example.com/app/'; inp.oninput = () => upd('prefix', inp.value); }
        const x = td(el('button', 'mini', '×')); x.title = 'Remove'; x.onclick = () => { const ns = clone(); ns[which].splice(i, 1); saveSettings({ scope: ns }); renderScope(); };
        t.append(tr);
      });
      if (!s[which].length) { const tr = el('tr'); const c = el('td', 'hint', which === 'include' ? 'Nothing is in scope yet. Add a URL prefix, or right-click an item in the history or site map and choose "Add to scope".' : 'Nothing excluded.'); c.colSpan = 6; tr.append(c); t.append(tr); }
    }
    const n = [...FLOWS.values()].filter((f) => f.in_scope).length;
    sq('state').textContent = `${n} item(s) in history are currently in scope.`;
  }
  const blank = () => ({ enabled: true, prefix: '', protocol: 'any', host: '', port: '', file: '' });
  const add = (which, rule) => { const ns = clone(); ns[which].push(rule || blank()); saveSettings({ scope: ns }); renderScope(); };
  sq('add-inc').onclick = () => add('include'); sq('add-exc').onclick = () => add('exclude');
  const paste = async (which) => {
    const v = await ask('Paste URLs', '', { multiline: true, text: 'One URL per line.' }); if (!v) return;
    const urls = v.split('\n').map((x) => x.trim()).filter((x) => /^https?:\/\//i.test(x));
    if (!urls.length) return toast('No http(s) URLs found');
    addToScope(urls, which === 'exclude').then(renderScope);
  };
  sq('paste-inc').onclick = () => paste('include'); sq('paste-exc').onclick = () => paste('exclude');
  sq('adv').onchange = () => {
    const ns = clone(); ns.advanced = sq('adv').checked;
    // Convert basic prefixes to advanced rules (and back) so nothing is lost.
    for (const w of ['include', 'exclude']) for (const r of ns[w]) {
      if (ns.advanced && r.prefix && !r.host) {
        try { const u = new URL(/^https?:\/\//.test(r.prefix) ? r.prefix : 'https://' + r.prefix); r.protocol = /^https?:\/\//.test(r.prefix) ? u.protocol.slice(0, -1) : 'any'; r.host = '^' + escRe(u.hostname) + '$'; r.port = u.port ? '^' + u.port + '$' : ''; r.file = u.pathname !== '/' ? '^' + escRe(u.pathname) + '.*' : ''; } catch (e) {}
      }
    }
    saveSettings({ scope: ns }); renderScope();
  };
  sq('dontlog').onchange = () => saveSettings({ history_scope_only: sq('dontlog').checked });
  sq('export').onclick = () => downloadText('scope.json', JSON.stringify(SETTINGS.cur.scope, null, 2), 'application/json');
  sq('import').onclick = () => {
    const inp = el('input'); inp.type = 'file'; inp.accept = '.json';
    inp.onchange = async () => { try { const s = JSON.parse(await inp.files[0].text()); if (!s.include) throw new Error('not a scope file'); await saveSettings({ scope: Object.assign({ advanced: false, include: [], exclude: [] }, s) }); renderScope(); toast('Scope loaded', true); } catch (e) { toast(e.message); } };
    inp.click();
  };
  let lastScope = '';
  bus.on('settings', (s) => { const j = JSON.stringify([s.scope, s.history_scope_only]); if (j !== lastScope && !scp.contains(document.activeElement)) { lastScope = j; renderScope(); } });
  bus.on('show:scope', renderScope);

  // ============================ Issues ============================
  const ipn = tabs.panes.issues;
  ipn.append(h(`<div class="bar"><span class="hint">Severity:</span>
    <label class="chk"><input type="checkbox" data-sev="High" checked> High</label><label class="chk"><input type="checkbox" data-sev="Medium" checked> Medium</label>
    <label class="chk"><input type="checkbox" data-sev="Low" checked> Low</label><label class="chk"><input type="checkbox" data-sev="Information" checked> Information</label>
    <label class="chk"><input type="checkbox" data-a="hidefp" checked> Hide false positives</label><label class="chk"><input type="checkbox" data-a="iscope"> In-scope only</label>
    <input type="search" data-a="iq" placeholder="Filter issues…" style="width:200px"><span class="hint" data-a="icnt"></span><div class="spacer"></div>
    <button class="btn" data-a="report">Report issues…</button><button class="btn" data-a="iclear">Clear issues</button></div>`));
  const iq = (a) => $(`[data-a=${a}]`, ipn);
  const itw = el('div', 'col'); itw.style.height = '38%'; itw.style.flex = 'none';
  const ihs = el('div', 'hsplit'); const irow = el('div', 'row');
  const adv = el('div', 'md'); adv.style.cssText = 'width:38%;flex:none;border-right:1px solid var(--line);overflow:auto';
  const iReqHost = el('div', 'row'), iRespHost = el('div', 'row');
  irow.append(adv, iReqHost, iRespHost); ipn.append(itw, ihs, irow); splitter(ihs, itw, 'h', 'issues');
  const sevCls = (i) => ({ High: 'serr', Medium: 's4', Low: 's4', Information: 's3' })[i.severity];
  const igrid = new Grid(itw, {
    id: 'issues', sortKey: 'sev', stickBottom: false, empty: 'Passive scanning reports issues here as you browse.',
    rowClass: (i) => (i.false_positive ? 'dimc' : ''),
    columns: [
      { k: 'sev', t: 'Severity', w: '96px', get: (i) => i.severity, cls: sevCls, sort: (i) => SEV_RANK[i.severity] * 1e12 + (1e12 - i.ts / 1000) },
      { k: 'name', t: 'Issue', w: '28%', get: (i) => i.name + (i.false_positive ? ' (false positive)' : '') },
      { k: 'host', t: 'Host', w: '18%', get: (i) => i.origin },
      { k: 'path', t: 'Path', w: '', get: (i) => i.path },
      { k: 'conf', t: 'Confidence', w: '90px', get: (i) => i.confidence },
      { k: 'time', t: 'Time', w: '74px', get: (i) => clock(i.ts), sort: (i) => i.ts },
      { k: 'note', t: 'Notes', w: '14%', get: (i) => i.note.split('\n')[0] },
    ],
    onSelect: (i) => showIssue(i),
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, issueMenu(rows)),
    onDelete: (rows) => postJson('/api/issues/delete', { ids: rows.map((r) => r.id) }),
    copyText: (i) => `${i.severity}\t${i.name}\t${i.url}`,
  });
  const ED_IREQ = new MessageEditor(iReqHost, { title: 'Request', id: 'is-req', flowId: () => curIssue?.flow_id });
  const ED_IRESP = new MessageEditor(iRespHost, { title: 'Response', id: 'is-resp', flowId: () => curIssue?.flow_id, request: () => curIssueDetail?.request });
  let curIssue = null, curIssueDetail = null;
  function issueMenu(rows) {
    const ids = rows.map((r) => r.id); const one = rows.length === 1;
    return [
      { label: rows.every((r) => r.false_positive) ? 'Not a false positive' : 'Mark as false positive', fn: () => postJson('/api/issues/update', { ids, false_positive: !rows.every((r) => r.false_positive) }) },
      { header: 'Set severity' }, ...Object.keys(SEV_RANK).map((s) => ({ label: s, fn: () => postJson('/api/issues/update', { ids, severity: s }) })),
      { label: 'Add note…', fn: async () => { const v = await ask('Note', one ? rows[0].note : '', { multiline: true, rows: 5 }); if (v != null) postJson('/api/issues/update', { ids, note: v }); } },
      { sep: 1 },
      { label: 'Send request to Replay', disabled: !one || !rows[0].flow_id, fn: async () => SEND.replay((await flowDetail(rows[0].flow_id)).request) },
      { label: 'Show request in HTTP history', disabled: !one || !rows[0].flow_id, fn: () => bus.emit('goto-flow', rows[0].flow_id) },
      { label: `Report ${rows.length} selected issue(s)…`, fn: () => report(ids) },
      { label: 'Copy URLs', fn: () => copyText(rows.map((r) => r.url).join('\n'), 'URLs') },
      { sep: 1 },
      { label: 'Delete issue(s)', fn: () => postJson('/api/issues/delete', { ids }) },
    ];
  }
  async function showIssue(i) {
    curIssue = i; curIssueDetail = null;
    adv.innerHTML = `<h2></h2><p><b>Severity:</b> <span data-x="sev"></span> &nbsp; <b>Confidence:</b> <span data-x="conf"></span> &nbsp; <b>Classification:</b> <span data-x="cwe"></span></p>
      <p><b>Host:</b> <span data-x="host"></span><br><b>Path:</b> <span data-x="path"></span></p><h3>Issue detail</h3><p data-x="detail"></p>
      <div data-x="notebox"><h3>Notes</h3><div data-x="note"></div></div><h3>Issue background</h3><p data-x="bg"></p><h3>Remediation</h3><p data-x="rem"></p><div data-x="refs"></div>`;
    const set = (x, v) => { $(`[data-x=${x}]`, adv).textContent = v || ''; };
    $('h2', adv).textContent = i.name; set('sev', i.severity); $('[data-x=sev]', adv).className = sevCls(i); set('conf', i.confidence); set('cwe', i.cwe);
    set('host', i.origin); set('path', i.path); set('detail', i.detail); set('bg', i.background); set('rem', i.remediation);
    if (i.note) $('[data-x=note]', adv).innerHTML = markdown(i.note); else $('[data-x=notebox]', adv).remove();
    if (i.references?.length) { const r = $('[data-x=refs]', adv); r.append(el('h3', null, 'References')); const ul = el('ul'); for (const u of i.references) { const li = el('li'); const a = el('a', null, u); a.href = u; a.target = '_blank'; a.rel = 'noopener noreferrer'; li.append(a); ul.append(li); } r.append(ul); }
    if (!i.flow_id) { ED_IREQ.set(null, ''); ED_IRESP.set(null, ''); return; }
    try {
      const d = await flowDetail(i.flow_id); if (curIssue !== i) return; curIssueDetail = d;
      ED_IREQ.set(d.request); if (d.response) ED_IRESP.set(d.response); else ED_IRESP.set(null, '');
      // Highlight the evidence with the editors' search bars.
      const ev = (i.evidence || []).find((x) => x && x.length >= 3);
      for (const ed of [ED_IREQ, ED_IRESP]) { ed.sIn.value = ev || ''; ed.cur = 0; ed.paintMarks(true); }
    } catch (e) { ED_IREQ.set(null, 'The request is no longer in memory.'); ED_IRESP.set(null, ''); }
  }
  const refreshIssues = throttle(() => {
    const sevs = new Set($$('[data-sev]', ipn).filter((c) => c.checked).map((c) => c.dataset.sev));
    const qv = iq('iq').value.toLowerCase(), fp = iq('hidefp').checked, sc = iq('iscope').checked;
    const all = [...ISSUES.values()];
    const shown = all.filter((i) => sevs.has(i.severity) && !(fp && i.false_positive) && (!sc || [...FLOWS.values()].some((f) => f.in_scope && f.url.startsWith(i.origin))) && (!qv || `${i.name} ${i.url} ${i.detail} ${i.note}`.toLowerCase().includes(qv)));
    iq('icnt').textContent = `${shown.length} of ${all.length} issues`;
    const real = all.filter((i) => !i.false_positive && i.severity !== 'Information').length;
    $('#icount').textContent = real || '';
    igrid.setRows(shown);
    if (isSub('sitemap')) renderTree();
  }, 300);
  $$('[data-sev]', ipn).forEach((c) => c.onchange = refreshIssues); iq('hidefp').onchange = refreshIssues; iq('iscope').onchange = refreshIssues; iq('iq').oninput = refreshIssues;
  function report(ids) {
    const w = h(`<div><div class="field"><span>Report title</span><input type="text" value="Security assessment findings"></div>
      <div class="field"><span>Requests and responses</span><select><option value="extract">Include relevant extract (first 4 kB)</option><option value="full">Include in full</option><option value="none">Don't include</option></select></div>
      <p class="hint">Issues marked as false positives are left out. The report is a single HTML file, ordered by severity.</p></div>`);
    modal('Report issues', w, [{ label: 'Cancel' }, { label: 'Save report', primary: true, fn: () => download(`/api/issues/report?ids=${(ids || []).join(',')}&title=${encodeURIComponent($('input', w).value)}&messages=${$('select', w).value}`) }]);
  }
  iq('report').onclick = () => report(igrid.view.map((i) => i.id));
  iq('iclear').onclick = () => { if (confirm('Delete all issues?')) postJson('/api/issues/delete', { ids: [...ISSUES.keys()] }); };
  async function loadIssues() { try { const list = await api('/api/issues'); ISSUES.clear(); for (const i of list) ISSUES.set(i.id, i); refreshIssues(); bus.emit('issues'); } catch (e) {} }
  bus.on('issue', (i) => { ISSUES.set(i.id, i); refreshIssues(); if (curIssue && curIssue.id === i.id) showIssue(i); });
  bus.on('issues_deleted', (ids) => { ids.forEach((x) => ISSUES.delete(x)); refreshIssues(); });
  function gotoIssue(id) { showMain('target'); tabs.show('issues'); refreshIssues(); setTimeout(() => igrid.select(id), 350); }
  ED_IREQ.set(null, ''); ED_IRESP.set(null, '');

  window.ACTIVE_GRID_TARGET = () => (isSub('sitemap') ? grid : isSub('issues') ? igrid : null);
  return { issues: ISSUES, loadIssues, gotoIssue, report, loadDiscovered, rebuild, currentFlowIds: () => isSub('sitemap') ? grid.selected().map((f) => f.id) : [], currentRequest: async () => (isSub('sitemap') && selFlow != null ? (await flowDetail(selFlow)).request : null) };
})();
