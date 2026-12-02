'use strict';
// Replay: manual request editing and resending, in tabs.

const Replay = (() => {
  const section = $('#replay');
  section.append(h(`<div id="rtabs" class="tabs subtabs" style="height:30px"></div>`));
  section.append(h(`<div class="bar">
    <button class="btn primary" data-a="send" title="Send (Ctrl+Space)">Send</button><button class="btn primary sq" data-a="sendmenu" title="Send group" style="display:none;margin-left:-6px">▾</button>
    <button class="btn" data-a="cancel" disabled>Cancel</button>
    <button class="btn sq" data-a="prev" disabled title="Previous request in this tab">&lt;</button>
    <button class="btn sq" data-a="next" disabled title="Next request in this tab">&gt;</button>
    <span class="hint" data-a="status"></span>
    <div class="spacer"></div>
    <span class="hint">Target:</span>
    <input type="text" data-a="target" style="width:280px" placeholder="https://host[:port]">
    <button class="btn" data-a="aitask" title="Let a Strobes AI agent investigate this request">AI task…</button>
    <button class="btn" data-a="actions" title="Custom actions panel">Actions</button>
    <button class="btn sq" data-a="gear" title="Request settings">⚙</button>
  </div>`));
  const row = el('div', 'row'); const reqHost = el('div', 'row'), respHost = el('div', 'row'), inspHost = el('div', 'insp');
  const actPanel = el('div', 'insp'); actPanel.style.display = store.get('replay:actions', false) ? '' : 'none';
  actPanel.append(h(`<div class="ihead" style="cursor:default">Custom actions</div>`));
  const actList = el('div'); actList.style.cssText = 'padding:6px 8px;display:flex;flex-direction:column;gap:4px;overflow:auto;max-height:45%';
  const actOut = el('pre'); actOut.style.cssText = 'flex:1;margin:0;overflow:auto;padding:8px 10px;font:12px/1.5 var(--mono);white-space:pre-wrap;word-break:break-all;border-top:1px solid var(--line)';
  actOut.textContent = 'Run an action on the current request and response. Add your own in Extensions › Script library.';
  actPanel.append(actList, actOut);
  row.append(reqHost, respHost, actPanel, inspHost); section.append(row);
  const q = (a) => $(`[data-a=${a}]`, section);
  const ED_REQ = new MessageEditor(reqHost, { title: 'Request', id: 'r-req', editable: true, base: () => q('target').value.trim() });
  const ED_RESP = new MessageEditor(respHost, { title: 'Response', id: 'r-resp', flowId: () => curTab()?.hist[curTab().pos]?.detail?.summary?.id, request: () => curTab()?.hist[curTab().pos]?.detail?.request });
  const INSP = new Inspector(inspHost, { editor: ED_REQ });
  for (const ed of [ED_REQ, ED_RESP]) ed.onselect = (s) => { if (s !== INSP.selection) INSP.update({ selection: s }); };

  const BLANK = 'GET / HTTP/1.1\nHost: example.com\nUser-Agent: strobes-proxy\nAccept: */*\n\n';
  let tabs = [], cur = null, seq = 1, closed = [], inflight = null;
  const newTab = (target, text) => ({ id: seq, name: String(seq++), target, text, hist: [], pos: -1, follow: 'never', http1: false });
  const curTab = () => tabs.find((t) => t.id === cur);
  // Responses live in the project's history; tabs keep only their flow ids.
  const HIST_KEEP = 20;
  function histOf(t) {
    const all = (t.hist || []).map((h) => ({ text: h.text.length < 300000 ? h.text : BLANK, target: h.target, flowId: h.flowId ?? h.detail?.summary?.id })).filter((h) => h.flowId != null);
    const kept = all.slice(-HIST_KEEP);
    return { hist: kept, pos: Math.max(-1, Math.min(kept.length - 1, (t.pos ?? -1) - (all.length - kept.length))) };
  }
  const persist = debounce(() => {
    const data = { seq, cur, inst: INFO.cur && INFO.cur.instance, tabs: tabs.map((t) => ({ id: t.id, name: t.name, kind: t.kind || 'http', wsUrl: t.wsUrl, wsHeaders: t.wsHeaders, target: t.target, text: t.text.length < 300000 ? t.text : BLANK, follow: t.follow, http1: !!t.http1, group: t.group || null, ...histOf(t) })) };
    store.set('replay', data); api('/api/ui/replay', { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) }).catch(() => {});
  }, 500);
  function save() {
    const t = curTab();
    if (t && t.kind === 'ws') { t.wsUrl = wq('url').value.trim(); t.wsHeaders = wq('headers').value; }
    else if (t) { t.text = ED_REQ.current(); t.target = q('target').value.trim(); }
    persist();
  }
  function renderTabs() {
    const bar = $('#rtabs'); bar.replaceChildren();
    for (const t of tabs) {
      const b = el('button', t.id === cur ? 'on' : null); b.append(el('span', null, t.name));
      const x = el('span', 'mini', '×'); x.style.marginLeft = '6px'; x.title = 'Close tab';
      x.onclick = (e) => { e.stopPropagation(); closeTab(t.id); }; b.append(x);
      if (t.group) { b.style.boxShadow = `inset 0 -3px 0 ${groupColor(t.group)}`; b.title = 'Group: ' + t.group; b.prepend(el('span', 'hint', t.group + ' · ')); }
      b.onclick = () => open(t.id);
      b.ondblclick = () => rename(t);
      b.oncontextmenu = (e) => { e.preventDefault(); showMenu(e.clientX, e.clientY, [
        { label: 'Rename tab…', fn: () => rename(t) },
        { label: 'Duplicate tab', fn: () => { save(); const n = newTab(t.target, t.text); n.follow = t.follow; tabs.splice(tabs.indexOf(t) + 1, 0, n); open(n.id, true); } },
        { sep: 1 },
        { label: 'Close tab', fn: () => closeTab(t.id) },
        { label: 'Close other tabs', fn: () => { save(); closed.push(...tabs.filter((x) => x !== t)); tabs = [t]; open(t.id, true); } },
        { label: 'Close tabs to the right', fn: () => { save(); const i = tabs.indexOf(t); closed.push(...tabs.slice(i + 1)); tabs = tabs.slice(0, i + 1); open(tabs.some((x) => x.id === cur) ? cur : t.id, true); } },
        { label: 'Reopen closed tab', disabled: !closed.length, fn: reopen },
        { sep: 1 },
        { header: 'Tab group' },
        { label: t.group ? `Move to another group…` : 'Add to group…', fn: async () => { const names = [...new Set(tabs.map((x) => x.group).filter(Boolean))]; const g = await ask('Group name', t.group || names[0] || 'Race', { text: names.length ? 'Existing groups: ' + names.join(', ') : 'Tabs in a group can be sent together, in sequence or in parallel.' }); if (g) { t.group = g.trim().slice(0, 30); renderTabs(); updateSend(); persist(); } } },
        { label: 'Remove from group', disabled: !t.group, fn: () => { t.group = null; renderTabs(); updateSend(); persist(); } },
        { label: 'Duplicate into group ×5', fn: () => { save(); const g = t.group || 'Race'; t.group = g; for (let i = 0; i < 5; i++) { const n = newTab(t.target, t.text); n.group = g; tabs.splice(tabs.indexOf(t) + 1, 0, n); } renderTabs(); updateSend(); persist(); } },
      ]); };
      bar.append(b);
    }
    const add = el('button', null, '+'); add.title = 'New tab'; add.onclick = () => { save(); const t = newTab('https://example.com', BLANK); tabs.push(t); open(t.id, true); };
    bar.append(add);
  }
  async function rename(t) { const n = await ask('Tab name', t.name); if (n) { t.name = n.slice(0, 40); renderTabs(); persist(); } }
  function reopen() { const t = closed.pop(); if (!t) return; tabs.push(t); open(t.id); }
  const metaOf = (d) => d.response ? `${d.summary.protocol ? d.summary.protocol + ' | ' : ''}${d.response.body_size.toLocaleString()} bytes | ${(d.summary.duration_ms ?? 0).toLocaleString()} millis${d.redirects ? ` | ${d.redirects} redirect${d.redirects > 1 ? 's' : ''} followed` : ''}` : '';
  function showEntry(t) {
    const hh = t.hist[t.pos];
    if (hh && !hh.detail) {
      // Restored entry: fetch the response from the history.
      ED_RESP.set(null, 'Loading…');
      api('/api/flows/' + hh.flowId).then((d) => { hh.detail = d; }).catch(() => { hh.detail = { summary: { id: hh.flowId, error: 'This response is no longer in the project history' }, response: null, request: null }; })
        .then(() => { if (curTab() === t && t.hist[t.pos] === hh) showEntry(t); });
      q('prev').disabled = t.pos <= 0; q('next').disabled = t.pos >= t.hist.length - 1;
      q('status').textContent = `${t.pos + 1} / ${t.hist.length}`;
      return;
    }
    if (hh && hh.detail.response) ED_RESP.set(hh.detail.response);
    else ED_RESP.set(null, hh ? 'Error: ' + (hh.detail.summary.error || 'request failed') : 'Click Send to issue the request.');
    ED_RESP.info.textContent = hh ? metaOf(hh.detail) : '';
    q('prev').disabled = t.pos <= 0; q('next').disabled = t.pos >= t.hist.length - 1;
    q('status').textContent = t.hist.length ? `${t.pos + 1} / ${t.hist.length}` : '';
    inspect();
  }
  function inspect() {
    const t = curTab(); if (!t) return;
    let req = null; try { req = ED_REQ.parse(q('target').value.trim()); } catch (e) {}
    const hh = t.hist[t.pos];
    INSP.update({ req, resp: hh && hh.detail ? hh.detail.response : null });
  }
  function open(id, skipSave) {
    if (!skipSave) save();
    cur = id; const t = curTab(); if (!t) return;
    const isWs = t.kind === 'ws';
    row.style.display = isWs ? 'none' : ''; httpBar.style.display = isWs ? 'none' : ''; wsView.style.display = isWs ? '' : 'none';
    if (isWs) { renderTabs(); renderWs(t); persist(); return; }
    q('target').value = t.target; ED_REQ.setText(t.text, 'request', t.orig);
    renderTabs(); showEntry(t); updateSend(); persist();
  }
  function closeTab(id) {
    save();
    const i = tabs.findIndex((t) => t.id === id); closed.push(tabs[i]); if (closed.length > 20) closed.shift();
    tabs.splice(i, 1);
    if (!tabs.length) tabs.push(newTab('https://example.com', BLANK));
    open(cur === id ? tabs[Math.max(0, i - 1)].id : cur, true);
  }
  function sendTo(req) {
    if (!req) return toast('There is no request here to send');
    save();
    const t = newTab(splitUrl(req.url).origin, toRaw(req)); t.orig = req; tabs.push(t);
    if (isMain('replay')) open(t.id, true);
    else { renderTabs(); pendingOpen = t.id; flashTab('replay'); toast(`Sent to Replay (tab ${t.name})`, true); persist(); }
  }
  let pendingOpen = null;
  // Old flow ids now point at different flows; forget them.
  bus.on('server-restarted', () => { for (const t of tabs) { t.hist = []; t.pos = -1; } const t = curTab(); if (t && t.kind !== 'ws') showEntry(t); persist(); });
  bus.on('show:replay', () => { if (pendingOpen != null) { open(pendingOpen); pendingOpen = null; } });
  async function send() {
    const t = curTab(); if (!t || inflight) return;
    if (t.kind === 'ws') return wsSend();
    let msg;
    try { msg = ED_REQ.parse(q('target').value.trim()); } catch (e) { return toast(e.message); }
    save();
    const ctl = new AbortController(); inflight = ctl;
    q('send').disabled = true; q('cancel').disabled = false; q('status').textContent = 'Waiting…';
    try {
      const detail = await api('/api/replay', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(Object.assign({}, msg, { follow: t.follow, http1: !!t.http1 })), signal: ctl.signal });
      t.hist.push({ text: t.text, target: t.target, detail }); t.pos = t.hist.length - 1; persist();
    } catch (e) { if (e.name !== 'AbortError') toast(e.message); else toast('Cancelled', true); }
    inflight = null; q('send').disabled = false; q('cancel').disabled = true;
    if (t.id === cur) showEntry(t);
  }
  function step(d) {
    const t = curTab(); if (!t) return;
    const p = t.pos + d; if (p < 0 || p >= t.hist.length) return;
    t.pos = p; const hh = t.hist[p]; t.text = hh.text; t.target = hh.target;
    q('target').value = hh.target; ED_REQ.setText(hh.text, 'request', t.orig); showEntry(t);
    persist();
  }
  q('send').onclick = send; q('cancel').onclick = () => inflight && inflight.abort();
  q('aitask').onclick = () => { let r; try { r = ED_REQ.parse(q('target').value.trim()); } catch (e) { return toast(e.message); } const t = curTab(); const hh = t && t.hist[t.pos]; AI.task(r, hh && hh.detail && hh.detail.response ? toRaw(hh.detail.response) : null); };
  function groupColor(g) { let x = 0; for (const c of g) x = (x * 31 + c.charCodeAt(0)) >>> 0; return `hsl(${x % 360} 70% 50%)`; }
  function updateSend() { const t = curTab(); q('sendmenu').style.display = t && t.group ? '' : 'none'; }
  async function sendGroup(mode) {
    const t = curTab(); if (!t || !t.group) return;
    save();
    const members = tabs.filter((x) => x.group === t.group);
    let reqs;
    try { reqs = members.map((x) => fromRaw(x.text, 'request', x.orig, x.target)); } catch (e) { return toast(e.message); }
    q('send').disabled = true; q('status').textContent = `Sending ${members.length} requests ${mode === 'parallel' ? 'in parallel' : 'in sequence'}…`;
    try {
      const r = await postJson('/api/replay/group', { mode, requests: reqs });
      r.results.forEach((detail, i) => { const x = members[i]; x.hist.push({ text: x.text, target: x.target, detail }); x.pos = x.hist.length - 1; }); persist();
      const times = r.results.map((d) => d.summary.duration_ms || 0);
      toast(`Group sent: ${r.results.length} requests, response times ${Math.min(...times)}–${Math.max(...times)} ms`, true);
    } catch (e) { toast(e.message); }
    q('send').disabled = false; showEntry(curTab());
  }
  // ---- custom actions ----
  function renderActions() {
    actList.replaceChildren();
    const acts = [...(window.Scripts ? Scripts.byType('action').filter((s) => s.enabled).map((s) => ({ name: s.name, code: s.code })) : []), ...((window.EXT_REG && window.EXT_REG.actions) || [])];
    for (const a of acts) {
      const b = el('button', 'btn small', a.name); b.style.textAlign = 'left'; b.style.whiteSpace = 'normal';
      b.onclick = async () => {
        const t = curTab(); const hh = t && t.hist[t.pos];
        const ctx = {
          request: ED_REQ.current(), response: hh && hh.detail && hh.detail.response ? toRaw(hh.detail.response) : null, target: q('target').value.trim(),
          setRequest: (text) => ED_REQ.replaceAll(text), send: (req) => postJson('/api/replay', req), sendCurrent: () => send(),
          utils: { b64Dec: (s) => CODEC.b64Dec(s), b64Enc: CODEC.b64Enc, urlDecode: CODEC.urlDec, urlEncode: CODEC.urlAll, htmlDecode: CODEC.htmlDec, md5: (s) => hexOf(md5(TE.encode(s))) },
          log: (x) => { actOut.textContent += '\n' + x; },
        };
        actOut.textContent = `Running ${a.name}…`;
        try { const r = a.fn ? await a.fn(ctx) : await runCustomAction(a.code, ctx); actOut.textContent = r == null ? 'Done.' : String(r); }
        catch (e) { actOut.textContent = 'Error: ' + e.message; }
      };
      actList.append(b);
    }
    if (!acts.length) actList.append(el('div', 'hint', 'No actions. Add one in Extensions › Script library.'));
  }
  q('actions').onclick = () => { const on = actPanel.style.display === 'none'; actPanel.style.display = on ? '' : 'none'; store.set('replay:actions', on); if (on) renderActions(); bus.emit('refit'); };
  bus.on('scripts', renderActions); setTimeout(renderActions, 0);
  q('sendmenu').onclick = (e) => menuAt(e.target, [
    { label: 'Send group in parallel (last-byte sync)', fn: () => sendGroup('parallel') },
    { label: 'Send group in sequence', fn: () => sendGroup('sequence') },
  ]);
  q('prev').onclick = () => step(-1); q('next').onclick = () => step(1);
  q('gear').onclick = (e) => {
    const t = curTab(); if (!t) return;
    const opt = (v, label) => ({ label: (t.follow === v ? '● ' : '○ ') + label, fn: () => { t.follow = v; persist(); } });
    menuAt(e.target, [{ header: 'Follow redirections' }, opt('never', 'Never'), opt('same_host', 'On-site only'), opt('always', 'Always'),
      { sep: 1 }, { header: 'Protocol' },
      { label: (t.http1 ? '○ ' : '● ') + 'HTTP/2 when the server supports it', fn: () => { t.http1 = false; persist(); } },
      { label: (t.http1 ? '● ' : '○ ') + 'HTTP/1.1 only', fn: () => { t.http1 = true; persist(); } },
      { sep: 1 }, { label: 'Content-Length is always recomputed from the body', disabled: true }]);
  };
  let t1; ED_REQ.onchange = () => { clearTimeout(t1); t1 = setTimeout(() => { save(); inspect(); }, 300); };
  q('target').onchange = () => { save(); inspect(); };
  // ---- WebSocket tabs ----
  const httpBar = section.querySelector('.bar');
  const wsView = h(`<div class="col" style="flex:1;display:none">
    <div class="bar"><span class="hint">URL</span><input type="text" data-w="url" style="flex:1" placeholder="wss://host/path"><button class="btn primary" data-w="connect">Connect</button><button class="btn" data-w="disconnect" disabled>Disconnect</button><span class="hint" data-w="status">Not connected</span></div>
    <div class="row"><div class="col" style="flex:1"><div class="title">Messages</div><div class="col" data-w="grid" style="flex:1"></div>
      <div class="title">Send message</div><div class="col" style="height:150px;flex:none;padding:6px;gap:6px"><textarea class="plain" data-w="out" style="flex:1;resize:none" placeholder="Message text (Ctrl+Space sends)"></textarea>
      <div class="inline"><button class="btn primary" data-w="send">Send</button><label class="chk"><input type="checkbox" data-w="bin"> Binary (text is base64)</label></div></div></div>
      <div class="col" style="width:38%;flex:none;border-left:1px solid var(--line)"><div class="title">Handshake headers (one per line)</div><textarea class="plain" data-w="headers" style="flex:1;resize:none;border:0;border-radius:0"></textarea><div class="title">Selected message</div><pre data-w="sel" style="flex:1;margin:0;overflow:auto;padding:8px 10px;font:12px/1.5 var(--mono);white-space:pre-wrap;word-break:break-all"></pre></div></div></div>`);
  section.append(wsView);
  const wq = (k) => $(`[data-w=${k}]`, wsView);
  const wgrid = new Grid(wq('grid'), { id: 'wsr', key: (m) => m._k, sortKey: '_k', columns: [
    { k: '_k', t: '#', w: '50px', get: (m) => m._k + 1 }, { k: 'dir', t: 'Direction', w: '110px', get: (m) => m.to_server ? '→ To server' : '← To client', cls: (m) => m.to_server ? 's3' : 's4' },
    { k: 'time', t: 'Time', w: '74px', get: (m) => clock(m.ts) }, { k: 'len', t: 'Length', w: '70px', get: (m) => (m.text ?? m.b64 ?? '').length, cls: () => 'r' },
    { k: 'text', t: 'Data', w: '', get: (m) => m.opcode === 8 ? '(close)' : (m.text ?? '[binary] ' + m.b64) }],
    onSelect: (m) => { wq('sel').textContent = m.text ?? m.b64 ?? ''; },
    onOpen: (m) => { wq('out').value = m.text ?? ''; },
    empty: 'Connect, then send messages. Double-click a message to copy it into the composer.' });
  function renderWs(t) {
    wq('url').value = t.wsUrl || ''; wq('headers').value = t.wsHeaders || '';
    const isOpen = t.session != null && t.wsOpen;
    wq('connect').disabled = isOpen; wq('disconnect').disabled = !isOpen; wq('status').textContent = isOpen ? 'Connected' : t.session != null ? 'Closed' : 'Not connected';
    (t.wsMessages || []).forEach((m, i) => { m._k = i; }); wgrid.setRows(t.wsMessages || []);
  }
  wq('connect').onclick = async () => {
    const t = curTab(); save();
    const headers = (t.wsHeaders || '').split('\n').map((l) => l.trim()).filter((l) => l.includes(':')).map((l) => [l.slice(0, l.indexOf(':')).trim(), l.slice(l.indexOf(':') + 1).trim()]);
    wq('status').textContent = 'Connecting…';
    try { const sess = await postJson('/api/wsr/connect', { url: t.wsUrl, headers }); t.session = sess.id; t.wsOpen = true; t.wsMessages = []; renderWs(t); }
    catch (e) { wq('status').textContent = 'Failed'; toast(e.message); }
  };
  wq('disconnect').onclick = () => { const t = curTab(); if (t.session != null) postJson(`/api/wsr/${t.session}/close`, {}); };
  async function wsSend() {
    const t = curTab(); if (t.session == null || !t.wsOpen) return toast('Connect first');
    try { await postJson(`/api/wsr/${t.session}/send`, wq('bin').checked ? { b64: wq('out').value.trim() } : { text: wq('out').value }); } catch (e) { toast(e.message); }
  }
  wq('send').onclick = wsSend;
  wq('url').onchange = save; wq('headers').onchange = save;
  bus.on('wsr', ({ session, message }) => { const t = tabs.find((x) => x.session === session); if (!t) return; (t.wsMessages ||= []).push(message); if (t.id === cur) renderWs(t); });
  bus.on('wsr_closed', (session) => { const t = tabs.find((x) => x.session === session); if (t) { t.wsOpen = false; if (t.id === cur) renderWs(t); } });
  SEND.wsReplay = (url, headers) => {
    save();
    const t = newTab('', ''); t.kind = 'ws'; t.wsUrl = url.replace(/^http/, 'ws'); t.wsMessages = [];
    t.wsHeaders = (headers || []).filter(([k]) => !/^(host|connection|upgrade|sec-websocket-(key|version|extensions)|content-length)$/i.test(k)).map(([k, v]) => `${k}: ${v}`).join('\n');
    tabs.push(t);
    if (isMain('replay')) open(t.id, true); else { renderTabs(); pendingOpen = t.id; flashTab('replay'); toast(`Sent to Replay (WebSocket tab ${t.name})`, true); persist(); }
  };

  // trustHist: the saved history's flow ids belong to the server we're talking to.
  function restore(s, trustHist) {
    if (s && Array.isArray(s.tabs) && s.tabs.length) {
      if (!trustHist) s = Object.assign({}, s, { tabs: s.tabs.map((x) => Object.assign({}, x, { hist: [], pos: -1 })) });
      seq = s.seq || 1;
      tabs = s.tabs.map((x) => ({ id: x.id, name: x.name, kind: x.kind || 'http', wsUrl: x.wsUrl, wsHeaders: x.wsHeaders || '', wsMessages: [], target: x.target, text: x.text, follow: x.follow || 'never', http1: !!x.http1, group: x.group || null,
        hist: (x.hist || []).map((h) => ({ text: h.text, target: h.target, flowId: h.flowId, detail: null })), pos: Array.isArray(x.hist) && x.hist.length ? Math.min(x.pos ?? x.hist.length - 1, x.hist.length - 1) : -1 }));
      cur = tabs.some((t) => t.id === s.cur) ? s.cur : tabs[0].id;
    } else { tabs = [newTab('https://example.com', BLANK)]; cur = tabs[0].id; }
    open(cur, true);
  }
  restore(store.get('replay', null), false);
  // The project's copy wins when one exists (opened projects carry their tabs).
  async function loadFromProject() {
    try {
      const s = await api('/api/ui/replay');
      if (s && s.tabs) return restore(s, true);
    } catch (e) {}
    // No project copy: the browser's copy is only trusted for the same server run.
    const l = store.get('replay', null);
    if (l && l.inst && INFO.cur && l.inst === INFO.cur.instance) restore(l, true);
  }

  SEND.replay = sendTo;
  action('replay.send', 'Send request', 'Ctrl+Space', send, { when: () => isMain('replay'), group: 'Replay' });
  action('replay.new', 'New Replay tab', '', () => { showMain('replay'); $('#rtabs button:last-child').click(); }, { group: 'Replay' });
  action('replay.close', 'Close Replay tab', '', () => closeTab(cur), { when: () => isMain('replay'), group: 'Replay' });
  action('replay.reopen', 'Reopen closed Replay tab', '', () => { showMain('replay'); reopen(); }, { group: 'Replay', paletteAlways: true });
  action('replay.group.parallel', 'Send tab group in parallel', '', () => sendGroup('parallel'), { when: () => isMain('replay') && !!curTab()?.group, group: 'Replay' });
  action('replay.group.sequence', 'Send tab group in sequence', '', () => sendGroup('sequence'), { when: () => isMain('replay') && !!curTab()?.group, group: 'Replay' });
  action('replay.prev', 'Previous request in tab', '', () => step(-1), { when: () => isMain('replay'), group: 'Replay' });
  action('replay.next', 'Next request in tab', '', () => step(1), { when: () => isMain('replay'), group: 'Replay' });
  return { sendTo, loadFromProject, currentRequest: () => { try { return ED_REQ.parse(q('target').value.trim()); } catch (e) { return null; } } };
})();
