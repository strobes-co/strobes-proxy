'use strict';
// Active scans (new scan dialog, task details), the OOB Server tab and
// Compare site maps.

const Scans = (() => {
  const SCANS = new Map();
  async function load() { try { const list = await api('/api/scans'); SCANS.clear(); for (const s of list) SCANS.set(s.id, s); bus.emit('scans'); } catch (e) {} }
  bus.on('scan', (s) => { SCANS.set(s.id, s); bus.emit('scans'); });
  bus.on('scan_deleted', (id) => { SCANS.delete(id); bus.emit('scans'); });

  function newScan(prefillUrls) {
    const w = h(`<div>
      <div class="inline" style="margin-bottom:8px"><label class="chk"><input type="radio" name="sk" value="crawl" checked> Crawl and audit</label><label class="chk"><input type="radio" name="sk" value="crawlonly"> Crawl only</label><span class="spacer"></span><button class="btn small" data-x="api">API scan (OpenAPI)…</button></div>
      <div class="inline" style="margin-bottom:8px"><span>Configuration</span><select data-x="preset"><option value="fast">Fast: 50 pages, depth 3, no time-based checks</option><option value="balanced" selected>Balanced: 150 pages, depth 5</option><option value="deep">Deep: 600 pages, depth 10</option></select></div>
      <div class="field"><span>URLs to scan (one per line)</span><textarea class="plain" rows="4" data-x="urls" placeholder="https://app.example.com/"></textarea></div>
      <div class="inline"><span>Max pages</span><input type="number" data-x="pages" value="150" min="1" max="5000"><span>Max link depth</span><input type="number" data-x="depth" value="5" min="0" max="20"><span>Concurrent items</span><input type="number" data-x="conc" value="4" min="1" max="20"></div>
      <div class="field" style="margin-top:10px"><span>Extra request headers (e.g. a session cookie), one per line</span><textarea class="plain" rows="3" data-x="headers" placeholder="Cookie: session=…"></textarea></div>
      <div class="inline" style="margin:6px 0"><label class="chk"><input type="checkbox" data-x="sched"> Schedule for</label><input type="datetime-local" data-x="at"></div>
      <label class="chk"><input type="checkbox" data-x="time" checked> Include time-based checks (OS command injection; adds about 7 s per test that triggers a delay)</label>
      <p class="hint">The crawler stays on the start URLs' hosts (and the target scope, if set), skips logout/delete links, and records POST forms for auditing without submitting them. Audit checks: SQL injection (error and boolean), reflected XSS, path traversal, template injection, open redirection, header injection, OS command injection and out-of-band interactions (when the OOB server is on). Only scan systems you are authorised to test.</p></div>`);
    $('[data-x=urls]', w).value = (prefillUrls || []).join('\n');
    const presets = { fast: [50, 3, false], balanced: [150, 5, true], deep: [600, 10, true] };
    $('[data-x=preset]', w).onchange = (e) => { const [p, d, t] = presets[e.target.value]; $('[data-x=pages]', w).value = p; $('[data-x=depth]', w).value = d; $('[data-x=time]', w).checked = t; };
    const soon = new Date(Date.now() + 3600e3); soon.setMinutes(soon.getMinutes() - soon.getTimezoneOffset()); $('[data-x=at]', w).value = soon.toISOString().slice(0, 16);
    $('[data-x=api]', w).onclick = () => { $('.modal-back:not(.closing)')?.remove(); ENGAGE.apiScan(); };
    modal('New scan', w, [{ label: 'Cancel' }, { label: 'Start scan', primary: true, fn: async () => {
      const kind = $$('input[name=sk]', w).find((r) => r.checked).value;
      const headers = $('[data-x=headers]', w).value.split('\n').map((l) => l.trim()).filter((l) => l.includes(':')).map((l) => [l.slice(0, l.indexOf(':')).trim(), l.slice(l.indexOf(':') + 1).trim()]);
      const r = await postJson('/api/scans', { kind: 'crawl', audit: kind === 'crawl', urls: $('[data-x=urls]', w).value.split('\n').map((x) => x.trim()).filter(Boolean),
        max_pages: +$('[data-x=pages]', w).value, max_depth: +$('[data-x=depth]', w).value, concurrency: +$('[data-x=conc]', w).value, time_based: $('[data-x=time]', w).checked, headers,
        start_at: $('[data-x=sched]', w).checked ? new Date($('[data-x=at]', w).value).getTime() : null });
      toast('Scan started', true); showMain('dashboard'); return r;
    } }]);
  }
  async function audit(ids) {
    try { await postJson('/api/scans', { kind: 'audit', flow_ids: ids, audit: true }); toast(`Active scan of ${ids.length} item(s) started`, true); flashTab('dashboard'); }
    catch (e) { toast(e.message); }
  }
  async function details(id) {
    const box = el('div', 'col'); box.style.height = '64vh';
    const head = el('div', 'bar'); const tabsEl = h(`<div class="tabs modes" style="border:1px solid var(--line);border-radius:4px"><button data-v="items" class="on">Audit items</button><button data-v="log">Event log</button></div>`);
    const info = el('span', 'hint'); head.append(tabsEl, info); box.append(head);
    const gbox = el('div', 'col'); gbox.style.flex = '1'; box.append(gbox);
    const m = modal('Scan details', box, [{ label: 'Close', primary: true }], { wide: true });
    let view = 'items', grid = null;
    const render = async () => {
      let d; try { d = await api('/api/scans/' + id); } catch (e) { return; }
      m.head.firstChild.textContent = d.scan.name;
      info.textContent = `${d.scan.state} · ${d.scan.phase} · ${d.scan.requests} requests · ${d.scan.locations} locations crawled · ${d.scan.items_done}/${d.scan.items_total} items audited · ${d.scan.issues} issues · ${d.scan.errors} errors`;
      gbox.replaceChildren();
      if (view === 'items') {
        grid = new Grid(gbox, { id: 'scan-items', key: (r) => r._k, sortKey: '_k', stickBottom: false, empty: 'No items audited yet.', columns: [
          { k: '_k', t: '#', w: '50px', get: (r) => r._k + 1 }, { k: 'method', t: 'Method', w: '70px', get: (r) => r.method }, { k: 'url', t: 'URL', w: '', get: (r) => r.url, title: (r) => r.url },
          { k: 'points', t: 'Insertion points', w: '120px', get: (r) => r.points }, { k: 'requests', t: 'Requests', w: '90px', get: (r) => r.requests }, { k: 'issues', t: 'Issues', w: '70px', get: (r) => r.issues, cls: (r) => r.issues ? 'serr' : '' }] });
        grid.setRows(d.items.map((x, i) => Object.assign({ _k: i }, x)));
      } else {
        grid = new Grid(gbox, { id: 'scan-log', key: (r) => r._k, sortKey: '_k', columns: [{ k: '_k', t: 'Time', w: '90px', get: (r) => clock(r.ts) }, { k: 'm', t: 'Event', w: '', get: (r) => r.message, title: (r) => r.message }] });
        grid.setRows(d.log.map((x, i) => Object.assign({ _k: i }, x)));
      }
    };
    $$('[data-v]', tabsEl).forEach((b) => b.onclick = () => { view = b.dataset.v; $$('[data-v]', tabsEl).forEach((x) => x.classList.toggle('on', x === b)); render(); });
    render();
    const timer = setInterval(() => { if (!document.body.contains(box)) return clearInterval(timer); if (SCANS.get(id)?.state === 'running') render(); }, 2000);
  }
  ENGAGE.scan = audit;
  return { SCANS, load, newScan, audit, details };
})();

// ============================ OOB Server tab ============================
const OOB = (() => {
  const section = $('#oob');
  section.append(h(`<div class="bar"><button class="btn primary" data-a="copy">Copy payload to clipboard</button><label class="chk"><input type="checkbox" data-a="url" checked> As URL</label>
    <button class="btn" data-a="poll">Poll now</button><span class="hint" data-a="status"></span><div class="spacer"></div><button class="btn" data-a="settings">Server settings</button><button class="btn" data-a="clear">Clear</button></div>`));
  const tw = el('div', 'col'); tw.style.height = '45%'; tw.style.flex = 'none';
  const hs = el('div', 'hsplit'); const pre = el('pre'); pre.style.cssText = 'flex:1;margin:0;overflow:auto;padding:10px 12px;font:var(--edfont)/1.5 var(--mono);white-space:pre-wrap;word-break:break-all';
  section.append(tw, hs, pre); splitter(hs, tw, 'h', 'oob');
  const q = (a) => $(`[data-a=${a}]`, section);
  const ITEMS = new Map(); let status = null;
  const grid = new Grid(tw, {
    id: 'oob', sortKey: 'id', empty: 'Interactions with your payloads appear here.',
    columns: [
      { k: 'id', t: '#', w: '58px', get: (i) => i.id, cls: () => 'dimc' }, { k: 'time', t: 'Time', w: '80px', get: (i) => clock(i.ts), sort: (i) => i.ts },
      { k: 'kind', t: 'Type', w: '64px', get: (i) => i.kind }, { k: 'token', t: 'Payload', w: '200px', get: (i) => i.token || '(unknown)' },
      { k: 'client', t: 'Source IP', w: '130px', get: (i) => i.client }, { k: 'owner', t: 'From', w: '80px', get: (i) => i.owner },
      { k: 'detail', t: 'Detail', w: '', get: (i) => i.detail.split('\n')[0] },
    ],
    onSelect: (i) => { pre.textContent = `${i.kind} interaction from ${i.client} at ${new Date(i.ts).toLocaleString()}\nPayload: ${i.token || '(not one of ours)'}\n\n${i.detail}`; },
    copyText: (i) => i.detail,
  });
  const refresh = throttle(() => grid.setRows([...ITEMS.values()]), 300);
  function paintStatus() {
    if (!status) return;
    const on = status.http_port || status.dns_port;
    q('status').textContent = status.error ? 'Error: ' + status.error : on ? `Listening: ${status.http_port ? 'HTTP on port ' + status.http_port : ''}${status.http_port && status.dns_port ? ', ' : ''}${status.dns_port ? 'DNS on port ' + status.dns_port : ''}${SETTINGS.cur?.oob_domain ? ' · domain ' + SETTINGS.cur.oob_domain : ' · no domain (HTTP URL payloads only)'}` : 'The OOB server is off. Set a port in Server settings.';
    q('copy').disabled = !on;
  }
  async function load() { try { const d = await api('/api/oob'); status = d.status; ITEMS.clear(); for (const i of d.interactions) ITEMS.set(i.id, i); refresh(); paintStatus(); } catch (e) {} }
  async function newPayload(asUrl) {
    const [p] = await postJson('/api/oob/payload', { count: 1 });
    return asUrl ? p.url : p.payload;
  }
  q('copy').onclick = async () => { try { copyText(await newPayload(q('url').checked), 'OOB payload'); } catch (e) { toast(e.message); } };
  q('poll').onclick = load; q('settings').onclick = () => openSettings('oob');
  q('clear').onclick = () => { api('/api/oob', { method: 'DELETE' }); ITEMS.clear(); refresh(); pre.textContent = ''; };
  bus.on('oob', (i) => { ITEMS.set(i.id, i); refresh(); if (!isMain('oob')) flashTab('oob'); toast(`OOB ${i.kind} interaction from ${i.client}`, true); });
  bus.on('oob_status', (s) => { status = s; paintStatus(); });
  bus.on('settings', paintStatus);
  return { load, newPayload };
})();

// ============================ Compare site maps ============================
ENGAGE.compare = (ids) => {
  const w = h(`<div><p class="hint" style="margin-top:0">Re-request the selected items with a second session and compare the responses: the usual way to find access-control gaps (for example, admin pages that a low-privilege user can also load).</p>
    <div class="field"><span>Headers for the second session (one per line)</span><textarea class="plain" rows="4" placeholder="Cookie: session=low-privilege-user&#10;Authorization: Bearer …"></textarea></div>
    <div class="field"><span>Headers to remove (comma separated)</span><input type="text" placeholder="Cookie, Authorization"></div></div>`);
  modal(`Compare site maps (${ids.length} items)`, w, [{ label: 'Cancel' }, { label: 'Compare', primary: true, fn: async () => {
    const set_headers = $('textarea', w).value.split('\n').map((l) => l.trim()).filter((l) => l.includes(':')).map((l) => [l.slice(0, l.indexOf(':')).trim(), l.slice(l.indexOf(':') + 1).trim()]);
    const remove_headers = $('input', w).value.split(',').map((x) => x.trim()).filter(Boolean);
    toast(`Re-requesting ${ids.length} items…`, true);
    const res = await postJson('/api/compare', { flow_ids: ids, set_headers, remove_headers });
    showCompare(res);
  } }]);
};
function showCompare(res) {
  const box = el('div', 'col'); box.style.height = '62vh';
  const counts = { identical: 0, similar: 0, different: 0 }; res.forEach((r) => counts[r.verdict]++);
  box.append(h(`<div class="bar"><span>${counts.identical} identical · ${counts.similar} similar · ${counts.different} different</span><span class="hint">Identical or similar responses for the second session can mean missing access control. Double-click a row to diff the responses in Comparer.</span></div>`));
  const gbox = el('div', 'col'); gbox.style.flex = '1'; box.append(gbox);
  const cls = { identical: 'serr', similar: 's4', different: 's2' };
  res.forEach((r, i) => r._k = i);
  const g = new Grid(gbox, { id: 'compare', key: (r) => r._k, sortKey: '_k', stickBottom: false, columns: [
    { k: 'method', t: 'Method', w: '70px', get: (r) => r.method }, { k: 'url', t: 'URL', w: '', get: (r) => r.url, title: (r) => r.url },
    { k: 's1', t: 'Status 1', w: '76px', get: (r) => r.status1 }, { k: 'l1', t: 'Length 1', w: '80px', get: (r) => r.len1 },
    { k: 's2', t: 'Status 2', w: '76px', get: (r) => r.status2 }, { k: 'l2', t: 'Length 2', w: '80px', get: (r) => r.len2 },
    { k: 'v', t: 'Result', w: '90px', get: (r) => r.verdict, cls: (r) => cls[r.verdict] }],
    onOpen: async (r) => { const [a, b] = await Promise.all([flowDetail(r.flow1), flowDetail(r.flow2)]); if (a.response) SEND.comparer(toRaw(a.response), `#${r.flow1} session 1`); if (b.response) SEND.comparer(toRaw(b.response), `#${r.flow2} session 2`); m.close(); showMain('comparer'); Comparer.compare('words'); },
    copyText: (r) => `${r.verdict}\t${r.method}\t${r.url}`,
  });
  const m = modal('Compare site maps: results', box, [{ label: 'Export CSV', fn: () => { downloadText('compare.csv', g.toCsv(), 'text/csv'); return false; } }, { label: 'Close', primary: true }], { wide: true });
  setTimeout(() => g.setRows(res), 0);
}

// ============================ macros from history ============================
ENGAGE.macro = async (ids) => {
  const name = await ask('Macro name', 'Login', { text: `Create a macro from ${ids.length} selected request(s), in order. Use it in a session handling rule (Settings › Session handling).` });
  if (name == null) return;
  try { await postJson('/api/macros', { name, flow_ids: [...ids].sort((a, b) => a - b) }); toast('Macro created', true); openSettings('session-rules'); } catch (e) { toast(e.message); }
};


// ============================ DOM testing ============================
const DomTest = (() => {
  const p = $('#domtest');
  p.append(h(`<div class="bar"><label class="chk"><input type="checkbox" data-d="on"> Inject DOM testing hooks into pages</label><label class="chk"><input type="checkbox" data-d="scope"> In-scope pages only</label>
    <span class="hint">Canary:</span><code data-d="canary"></code><button class="btn small" data-d="copy">Copy</button><div class="spacer"></div>
    <button class="btn" data-d="open">Open URL with canary…</button><button class="btn" data-d="pp">Test prototype pollution…</button><button class="btn" data-d="ext">Extension folder…</button><button class="btn" data-d="clear">Clear</button></div>`));
  p.append(h(`<p class="hint" style="margin:6px 12px">With hooks on, every HTML page sent to the browser starts with a script that watches DOM XSS sinks (innerHTML, document.write, eval, setTimeout, location, jQuery…), postMessage traffic and prototype pollution. Put the canary in a URL parameter, the fragment, a form field or a message: any sink it reaches is reported here and as an issue. The history keeps pages as served; Content-Security-Policy headers are extended just enough for the hooks to run and report.</p>`));
  const tw = el('div', 'col'); tw.style.height = '50%'; tw.style.flex = 'none'; const hs = el('div', 'hsplit');
  const pre = el('pre'); pre.style.cssText = 'flex:1;margin:0;overflow:auto;padding:8px 10px;font:12px/1.5 var(--mono);white-space:pre-wrap;word-break:break-all';
  p.append(tw, hs, pre); splitter(hs, tw, 'h', 'domtest');
  const d = (k) => $(`[data-d=${k}]`, p);
  const EV = [];
  const grid = new Grid(tw, { id: 'dom', key: (e) => e._k, sortKey: '_k', empty: 'Turn the hooks on, then browse with the canary in a URL (Open URL with canary…).', columns: [
    { k: '_k', t: '#', w: '50px', get: (e) => e._k + 1 }, { k: 'time', t: 'Time', w: '74px', get: (e) => clock(e.ts) },
    { k: 'type', t: 'Type', w: '140px', get: (e) => ({ sink: 'Sink reached', message: 'postMessage', prototype_pollution: 'Prototype pollution', source: 'Canary in source' })[e.type] || e.type, cls: (e) => e.type === 'sink' || e.type === 'prototype_pollution' ? 'serr' : '' },
    { k: 'where', t: 'Sink / direction', w: '170px', get: (e) => e.sink || (e.direction ? `${e.direction}${e.origin ? ' · ' + e.origin : ''}` : '') },
    { k: 'page', t: 'Page', w: '30%', get: (e) => e.page, title: (e) => e.page },
    { k: 'val', t: 'Value', w: '', get: (e) => (e.value || e.data || '').slice(0, 200) }],
    onSelect: (e) => { pre.textContent = JSON.stringify(e, null, 2).replace(/\\n/g, '\n'); },
    copyText: (e) => JSON.stringify(e) });
  const refresh = throttle(() => { EV.forEach((e, i) => { e._k = i; }); grid.setRows(EV); }, 300);
  let canary = '';
  async function load() { try { const r = await api('/api/dom'); canary = r.canary; d('canary').textContent = canary; EV.length = 0; EV.push(...r.events); refresh(); } catch (e) {} }
  bus.on('dom', (e) => { EV.push(e); refresh(); if (e.type === 'sink' && !isSub('domtest')) flashTab('proxy'); });
  bus.on('settings', (s) => { d('on').checked = !!s.dom_inject; d('scope').checked = !!s.dom_scope_only; });
  d('on').onchange = () => saveSettings({ dom_inject: d('on').checked });
  d('scope').onchange = () => saveSettings({ dom_scope_only: d('scope').checked });
  d('copy').onclick = () => copyText(canary, 'Canary');
  const openIn = async (url) => { try { await postJson('/api/browser', { url }); toast('Opened in the proxied browser', true); } catch (e) { copyText(url, 'URL'); toast('No browser to open; URL copied', true); } };
  d('open').onclick = async () => {
    const u = await ask('Open a URL with the canary', 'https://', { text: 'The canary is added as a query parameter and as the fragment.' }); if (!u) return;
    if (!SETTINGS.cur.dom_inject) await saveSettings({ dom_inject: true });
    const url = new URL(u); url.searchParams.set('strobes', canary); url.hash = canary; openIn(url.href);
  };
  d('pp').onclick = async () => {
    const u = await ask('Test a URL for client-side prototype pollution', 'https://', { text: 'Opens the URL with __proto__[strobespp]=polluted in the query string and fragment.' }); if (!u) return;
    if (!SETTINGS.cur.dom_inject) await saveSettings({ dom_inject: true });
    const base = u.split('#')[0]; openIn(`${base}${base.includes('?') ? '&' : '?'}__proto__[strobespp]=polluted#__proto__[strobespp]=polluted`);
  };
  d('ext').onclick = async () => { try { const r = await postJson('/api/dom/extension', {}); copyText(r.path, 'Folder path'); toast('Extension written to ' + r.path + ' (path copied). In Chromium, load it at chrome://extensions › Load unpacked.', true); } catch (e) { toast(e.message); } };
  d('clear').onclick = () => { api('/api/dom', { method: 'DELETE' }); EV.length = 0; refresh(); pre.textContent = ''; };
  return { load };
})();


// ============================ AI (Strobes agents) ============================
const AI = (() => {
  const TASKS = new Map();
  const ACTIVE = ['starting', 'queued', 'pending', 'running', 'in_progress'];
  // Browser sign-in to Strobes (device flow, same as `strobes login`).
  async function signIn(onDone) {
    let info = {}; try { info = await api('/api/ai'); } catch (e) {}
    const w = h(`<div><p class="hint" style="margin-top:0">Signs in with your browser, like <code>strobes login</code>. The login is shared with the Strobes CLI and MCP server.</p>
      <div class="field"><span>Strobes URL</span><input type="text" data-x="url" placeholder="https://acme.strobes.co"></div>
      <div class="inline"><span>Profile</span><input type="text" data-x="profile" style="width:160px"><label class="chk"><input type="checkbox" data-x="insecure"> Skip TLS verification (self-signed servers)</label></div>
      <div data-x="flow" style="display:none;margin-top:12px" class="card"></div></div>`);
    $('[data-x=url]', w).value = (info.strobes && info.strobes.signed_in && info.strobes.url) || 'https://app.strobes.co';
    $('[data-x=profile]', w).value = (info.strobes && info.strobes.profile && info.strobes.profile !== 'environment' ? info.strobes.profile : 'default');
    let timer = null;
    const m = modal('Sign in to Strobes', w, [{ label: 'Close', fn: () => { clearInterval(timer); } }, { label: 'Open sign-in page', primary: true, fn: async () => {
      const flow = $('[data-x=flow]', w);
      let r; try { r = await postJson('/api/ai/login', { url: $('[data-x=url]', w).value.trim(), profile: $('[data-x=profile]', w).value.trim(), insecure: $('[data-x=insecure]', w).checked }); }
      catch (e) { flow.style.display = ''; flow.textContent = 'Error: ' + e.message; return false; }
      flow.style.display = ''; flow.style.padding = '10px 12px';
      flow.replaceChildren(h(`<div><div>Confirm this code in the browser, pick the organization, then click <b>Authorize</b>:</div><div style="font:600 22px var(--mono);letter-spacing:3px;margin:8px 0" data-x="code"></div><div class="inline"><a class="btn" data-x="open" target="_blank" rel="noopener">Open sign-in page</a><span class="hint" data-x="st">Waiting for approval…</span></div></div>`));
      $('[data-x=code]', flow).textContent = r.user_code; $('[data-x=open]', flow).href = r.verification_url;
      window.open(r.verification_url, '_blank', 'noopener');
      clearInterval(timer);
      timer = setInterval(async () => {
        let i; try { i = await api('/api/ai'); } catch (e) { return; }
        const st = i.login || {};
        if (st.status === 'approved') { clearInterval(timer); toast(`Signed in to Strobes${st.email ? ' as ' + st.email : ''}`, true); m.close(); onDone && onDone(); }
        else if (st.status && st.status !== 'pending') { clearInterval(timer); $('[data-x=st]', flow).textContent = st.error || st.status; }
      }, 2000);
      return false;
    } }]);
  }
  const needLogin = async () => {
    const i = await api('/api/ai'); if (i.configured) return false;
    toast('Sign in to Strobes first'); openSettings('ai'); return true;
  };
  async function explain(text, context) {
    if (await needLogin()) return;
    const out = el('div', 'md'); out.style.cssText = 'padding:0'; out.textContent = 'Asking the Strobes security assistant… (usually under a minute)';
    const sel = el('pre', 'code'); sel.textContent = text.slice(0, 600) + (text.length > 600 ? '…' : '');
    const w = el('div'); w.append(sel, out);
    modal('Explain this', w, [{ label: 'Copy', fn: () => { copyText(answer || out.textContent, 'Explanation'); return false; } }, { label: 'Close', primary: true }], { wide: false }).box.style.width = 'min(760px, 94vw)';
    let answer = '';
    try { const r = await postJson('/api/ai/explain', { text, context: context || '' }); answer = r.text; out.innerHTML = markdown(answer); } catch (e) { out.textContent = 'Error: ' + e.message; }
  }
  async function task(req, responseText) {
    if (!req) return toast('There is no request here');
    if (await needLogin()) return;
    const w = h(`<div><p class="hint" style="margin-top:0">A Strobes AI agent investigates the goal against <b data-x="origin"></b>, in your Strobes workspace, and its findings are imported here as issues. It uses the workspace's AI credits. Agents run in Strobes (or on a strobes-bridge machine attached to the workspace), so targets only reachable from your network need a bridge. Only use this on systems you are authorised to test.</p>
      <div class="field"><span>Goal</span><textarea class="plain" rows="3" data-x="goal" placeholder="e.g. Check whether changing the order id lets me read another user's order (IDOR)"></textarea></div></div>`);
    $('[data-x=origin]', w).textContent = splitUrl(req.url).origin;
    modal('AI task (Strobes)', w, [{ label: 'Cancel' }, { label: 'Start', primary: true, fn: async () => {
      const goal = $('[data-x=goal]', w).value.trim(); if (!goal) { toast('Describe the goal'); return false; }
      const r = await postJson('/api/ai/task', { goal, request: req, response_text: responseText || null });
      setTimeout(() => view(r.id), 0);
    } }]);
    setTimeout(() => $('[data-x=goal]', w).focus(), 0);
  }
  function view(id) {
    const box = el('div', 'col'); box.style.height = '64vh';
    const head = el('div', 'bar'); const info = el('span', 'hint'); const link = el('a', 'btn', 'Open in Strobes'); link.target = '_blank'; link.rel = 'noopener';
    const stop = el('button', 'btn', 'Stop'); head.append(info, el('span', 'spacer'), link, stop); box.append(head);
    const log = el('div'); log.style.cssText = 'flex:1;overflow:auto;padding:10px 4px;display:flex;flex-direction:column;gap:6px;font-size:13px'; box.append(log);
    const m = modal('AI task', box, [{ label: 'Close', primary: true }], { wide: true });
    const icon = { info: 'ℹ', tool: '⚙', finding: '⚑', error: '⚠', done: '■' };
    let shown = 0;
    const paint = (d) => {
      m.head.firstChild.textContent = 'AI task: ' + d.task.goal;
      info.textContent = `${d.task.state} · ${d.task.findings} finding${d.task.findings === 1 ? '' : 's'} imported`;
      link.href = d.task.web_url; stop.disabled = !ACTIVE.includes(d.task.state);
      log.replaceChildren(...d.steps.map((s, i) => {
        const row = el('div', 'card' + (i >= shown ? ' sp-enter' : '')); row.style.padding = '6px 10px';
        const t = el('div');
        if (s.kind === 'text') { t.className = 'md'; t.innerHTML = markdown(s.text); }
        else { t.style.whiteSpace = 'pre-wrap'; t.textContent = `${icon[s.kind] || '·'} ${s.text}`; }
        if (s.kind === 'finding') t.className = 'serr'; if (s.kind === 'info' || s.kind === 'done') t.className = 'dimc';
        if (s.kind === 'tool') { t.className = 'dimc'; t.style.fontFamily = 'var(--mono)'; t.style.fontSize = '12px'; }
        if (s.kind === 'finding' && s.url) { t.style.cursor = 'pointer'; t.title = 'Open the finding in Strobes'; t.onclick = () => window.open(s.url, '_blank', 'noopener'); }
        row.append(t); return row;
      }));
      shown = d.steps.length;
      log.scrollTo({ top: log.scrollHeight, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    };
    const load = async () => { try { paint(await api('/api/ai/task/' + id)); } catch (e) {} };
    stop.onclick = () => postJson(`/api/ai/task/${id}/stop`, {});
    load();
    bus.on('ai', (e) => { if (e.task === id && document.body.contains(box)) load(); });
  }
  bus.on('ai', (e) => { TASKS.set(e.task, e.summary); bus.emit('ai_tasks'); if (e.step && e.step.kind === 'done') Notify.add(`AI task ${e.summary.state}: ${e.summary.goal.slice(0, 60)}`); });
  async function load() { try { const i = await api('/api/ai'); for (const t of i.tasks) TASKS.set(t.id, t); bus.emit('ai_tasks'); } catch (e) {} }
  return { explain, task, view, load, signIn, TASKS };
})();
