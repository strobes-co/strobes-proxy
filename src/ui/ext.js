'use strict';
// Extensions (a JavaScript API for the UI), the script library (filters,
// custom columns, Replay custom actions), notifications, detachable tabs,
// the startup project picker, clickjacking PoCs and API (OpenAPI) scanning.

// ============================ notifications ============================
const Notify = (() => {
  const list = store.get('notifications', []).slice(-100);
  let unread = 0;
  const btn = el('button', 'ibtn'); btn.innerHTML = '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 8a6 6 0 1 1 12 0c0 7 3 9 3 9H3s3-2 3-9M10.3 21a1.9 1.9 0 0 0 3.4 0"/></svg>'; btn.title = 'Notifications'; btn.id = 'bell';
  const badge = el('span', 'badge'); btn.append(badge);
  $('#settingsBtn').before(btn);
  const paint = () => { badge.textContent = unread || ''; };
  function add(text, kind = 'info', action) {
    list.push({ ts: Date.now(), text, kind }); while (list.length > 100) list.shift(); store.set('notifications', list);
    unread++; paint();
    if (action) btn.onclickAction = action;
  }
  btn.onclick = () => {
    unread = 0; paint();
    showMenu(btn.getBoundingClientRect().left - 260, 40, list.length ? [...list].reverse().slice(0, 30).map((n) => ({ label: `${clock(n.ts)}  ${n.kind === 'error' ? '⚠ ' : ''}${n.text}`.slice(0, 110), fn: () => {} })).concat([{ sep: 1 }, { label: 'Clear notifications', fn: () => { list.length = 0; store.set('notifications', list); } }]) : [{ label: 'No notifications', disabled: true }]);
  };
  // Wire up the events worth hearing about.
  const finished = new Set();
  bus.on('scan', (s) => { if ((s.state === 'finished' || s.state === 'stopped') && !finished.has('s' + s.id)) { finished.add('s' + s.id); add(`${s.name} ${s.state}: ${s.issues} issues`); } });
  bus.on('attack', (a) => { if (a.state === 'finished' && !finished.has('a' + a.id)) { finished.add('a' + a.id); add(`${a.name} finished (${a.done} requests)`); } });
  bus.on('oob', (i) => add(`OOB ${i.kind} interaction from ${i.client}`));
  bus.on('issue', (i) => { if (i.severity === 'High' && !finished.has('i' + i.id)) { finished.add('i' + i.id); add(`High: ${i.name} at ${i.origin}${i.path}`); } });
  bus.on('log', (e) => { if (e.level === 'error') add(`${e.source}: ${e.message}`, 'error'); });
  paint();
  return { add };
})();

// ============================ detachable tabs ============================
(() => {
  const solo = new URLSearchParams(location.search).get('solo');
  $('#mainTabs').addEventListener('contextmenu', (e) => {
    const b = e.target.closest('button[data-main]'); if (!b) return; e.preventDefault();
    showMenu(e.clientX, e.clientY, [{ label: `Open ${b.textContent} in a new window`, fn: () => window.open(`/?solo=${b.dataset.main}`, '_blank', 'width=1300,height=850') }]);
  });
  // Runs after main.js has built the tab bar.
  if (solo && $('#' + solo)) setTimeout(() => {
    $$('#mainTabs button').forEach((b) => { if (b.dataset.main !== solo) { b.dataset.soloHidden = '1'; b.style.display = 'none'; } });
    showMain(solo);
    const label = (MAIN_TABS.find((t) => t.id === solo) || {}).label || solo;
    document.title = `${label} - Strobes Proxy`;
  }, 0);
})();

// ============================ script library ============================
const Scripts = (() => {
  const SAMPLES = [
    { name: 'Slow responses (> 1 s)', type: 'filter', code: 'return item.duration_ms > 1000;' },
    { name: 'Errors and 5xx only', type: 'filter', code: 'return item.state === "error" || item.status >= 500;' },
    { name: 'Large responses (> 100 kB)', type: 'filter', code: 'return item.resp_size > 100 * 1024;' },
    { name: 'Response time', type: 'column', code: 'return item.duration_ms != null ? item.duration_ms + " ms" : "";', enabled: false },
    { name: 'Has session cookie', type: 'column', code: 'return /sess|sid|token/i.test(item.cookies) ? "✓" : "";', enabled: false },
    { name: 'Decode JWTs in the request', type: 'action', code: `const jwts = ctx.request.match(/eyJ[\\w-]+\\.eyJ[\\w-]+\\.[\\w-]*/g) || [];
if (!jwts.length) return 'No JWT found in the request.';
return jwts.map((t) => { const [h, p] = t.split('.'); return 'Header: ' + ctx.utils.b64Dec(h) + '\\nClaims: ' + ctx.utils.b64Dec(p); }).join('\\n\\n');` },
    { name: 'List emails in the response', type: 'action', code: `const m = [...new Set((ctx.response || '').match(/[\\w.+-]+@[\\w-]+(\\.[\\w-]+)+/g) || [])];
return m.length ? m.join('\\n') : 'No email addresses found.';` },
    { name: 'List links in the response', type: 'action', code: `const m = [...new Set([...(ctx.response || '').matchAll(/(?:href|src|action)=["']([^"']+)/gi)].map((x) => x[1]))];
return m.join('\\n') || 'No links found.';` },
    { name: 'Add a random request ID header', type: 'action', code: `const id = crypto.randomUUID();
ctx.setRequest(ctx.request.replace(/\\n\\n/, '\\nX-Request-ID: ' + id + '\\n\\n'));
return 'Added X-Request-ID: ' + id;` },
    { name: 'Refresh CSRF token from the page, then send', type: 'action', code: `// Fetch the page in the Referer header (or /), copy its csrf token into this request, and send it.
const ref = (ctx.request.match(/^Referer: *(.+)$/mi) || [])[1] || ctx.target + '/';
const page = await ctx.send({ kind: 'request', method: 'GET', url: ref, headers: [['Host', new URL(ref).host]], body_text: '' });
const token = ((page.response && page.response.body_text) || '').match(/name=["']?csrf[^>]*value=["']([^"']+)/i);
if (!token) return 'No csrf token found on ' + ref;
ctx.setRequest(ctx.request.replace(/(csrf[^=&\\s]*=)[^&\\s]*/i, '$1' + encodeURIComponent(token[1])));
await ctx.sendCurrent();
return 'Used token ' + token[1];` },
  ];
  let list = store.get('scripts', null);
  if (!list) { list = SAMPLES.map((s, i) => Object.assign({ id: 's' + i, enabled: s.type !== 'column' ? true : false }, s)); store.set('scripts', list); }
  const save = () => { store.set('scripts', list); bus.emit('scripts'); };
  return { all: () => list, byType: (t) => list.filter((s) => s.type === t), save, set(l) { list = l; save(); }, SAMPLES };
})();
window.Scripts = Scripts;

// Run a Replay custom action. ctx gives the current request/response text and helpers.
async function runCustomAction(code, ctx) {
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  return await new AsyncFunction('ctx', code)(ctx);
}

// ============================ extensions ============================
const Extensions = (() => {
  const section = $('#extensions');
  const tabs = subTabs(section, [{ id: 'ext-installed', label: 'Installed' }, { id: 'ext-store', label: 'Store' }, { id: 'ext-scripts', label: 'Script library' }, { id: 'ext-docs', label: 'API documentation' }], 'extensions');
  let exts = store.get('extensions', []);
  const runtime = new Map(); // id -> {output, errors, loaded}
  const persist = () => store.set('extensions', exts.map(({ id, name, enabled, code, source }) => ({ id, name, enabled, code, source })));
  const REG = { menus: [], editorMenus: [], columns: [], tabs: [], actions: [], generators: [], editorViews: [] };

  function makeApi(ext) {
    const rt = runtime.get(ext.id);
    const out = (kind) => (...a) => { rt[kind].push(`${clock(Date.now())} ${a.map((x) => typeof x === 'string' ? x : JSON.stringify(x)).join(' ')}`); if (kind === 'errors') Notify.add(`Extension ${ext.name}: ${a[0]}`, 'error'); renderInstalled(); };
    const storeKey = 'extdata:' + ext.id;
    return Object.freeze({
      name: ext.name,
      log: out('output'), error: out('errors'), toast,
      registerContextMenuItem: (label, fn) => REG.menus.push({ ext: ext.name, label, fn }),
      registerEditorMenuItem: (label, fn) => REG.editorMenus.push({ ext: ext.name, label, fn }),
      registerColumn: (col) => { REG.columns.push(Object.assign({ ext: ext.name }, col)); bus.emit('scripts'); },
      registerTab: (title, render) => REG.tabs.push({ title, render, ext: ext.name }),
      registerEditorView: (name, fn) => { REG.editorViews.push({ name, fn, ext: ext.name }); for (const ed of ALL_EDITORS) ed.addView(name, fn); },
      registerAction: (a) => action('ext.' + ext.id + '.' + (a.id || a.title), a.title, a.keys || '', a.run, { group: 'Extension: ' + ext.name, paletteAlways: true }),
      registerCustomAction: (name, fn) => REG.actions.push({ name, fn, ext: ext.name }),
      registerPayloadGenerator: (name, fn) => REG.generators.push({ name, fn, ext: ext.name }),
      on: (event, fn) => bus.on(event, (...a) => { try { fn(...a); } catch (e) { out('errors')(e.message); } }),
      flows: () => [...FLOWS.values()], flow: (id) => flowDetail(id),
      send: (req) => postJson('/api/replay', req),
      addIssue: (issue) => postJson('/api/issues/add', issue),
      settings: () => JSON.parse(JSON.stringify(SETTINGS.cur)), saveSettings: (patch) => saveSettings(patch),
      highlight: (ids, color) => annotate(ids, { highlight: color }), note: (ids, text) => annotate(ids, { note: text }),
      storage: { get: (k, d) => (store.get(storeKey, {})[k] ?? d), set: (k, v) => { const all = store.get(storeKey, {}); all[k] = v; store.set(storeKey, all); } },
      utils: { urlEncode: CODEC.urlAll, urlDecode: CODEC.urlDec, htmlEncode: CODEC.htmlKey, htmlDecode: CODEC.htmlDec, b64Enc: CODEC.b64Enc, b64Dec: CODEC.b64Dec, md5: (s) => hexOf(md5(TE.encode(s))), hash: async (alg, s) => hexOf(await hashBytes(alg, TE.encode(s))), toRaw, fromRaw, splitUrl },
      ui: { el, h, modal, ask, showMain, copyText },
    });
  }
  function load(ext) {
    runtime.set(ext.id, { output: [], errors: [], loaded: false });
    if (!ext.enabled) return;
    try { new Function('api', ext.code)(makeApi(ext)); runtime.get(ext.id).loaded = true; }
    catch (e) { runtime.get(ext.id).errors.push(`Failed to load: ${e.message}`); Notify.add(`Extension ${ext.name} failed to load: ${e.message}`, 'error'); }
  }

  // ---- installed ----
  const ip = tabs.panes['ext-installed'];
  ip.append(h(`<div class="bar"><button class="btn" data-a="add">Add from file…</button><button class="btn" data-a="new">New extension…</button><span class="hint">Extensions run in this page with full access to the proxy's API. Only install code you trust. Changes apply after a reload.</span><div class="spacer"></div><button class="btn" data-a="reload">Reload UI</button></div>`));
  const itw = el('div', 'col'); itw.style.height = '40%'; itw.style.flex = 'none'; const ihs = el('div', 'hsplit');
  const idet = el('div', 'col'); idet.style.flex = '1'; ip.append(itw, ihs, idet); splitter(ihs, itw, 'h', 'ext');
  const igrid = new Grid(itw, {
    id: 'extensions', key: (x) => x.id, sortKey: 'name', stickBottom: false, empty: 'No extensions installed. Add one from a file, write one, or pick a sample in the Store.',
    columns: [
      { k: 'enabled', t: 'Loaded', w: '70px', get: (x) => x.enabled ? (runtime.get(x.id)?.loaded ? '✓' : '⚠') : '', cls: () => 'c' },
      { k: 'name', t: 'Name', w: '', get: (x) => x.name },
      { k: 'source', t: 'Source', w: '140px', get: (x) => x.source || 'local' },
      { k: 'errs', t: 'Errors', w: '70px', get: (x) => runtime.get(x.id)?.errors.length || '', cls: () => 'serr' },
    ],
    onSelect: (x) => showExt(x),
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, [
      { label: rows[0].enabled ? 'Disable' : 'Enable', fn: () => { rows.forEach((r) => r.enabled = !rows[0].enabled); persist(); toast('Reload the UI to apply', true); renderInstalled(); } },
      { label: 'Edit code…', disabled: rows.length !== 1, fn: () => editExt(rows[0]) },
      { label: 'Export', disabled: rows.length !== 1, fn: () => downloadText(rows[0].name.replace(/\W+/g, '-') + '.js', `// @name ${rows[0].name}\n` + rows[0].code, 'text/javascript') },
      { label: 'Remove', fn: () => { exts = exts.filter((x) => !rows.includes(x)); persist(); renderInstalled(); toast('Removed; reload the UI to unload it', true); } },
    ]),
  });
  let selExt = null;
  function showExt(x) {
    selExt = x; const rt = runtime.get(x.id) || { output: [], errors: [] };
    idet.replaceChildren(h(`<div class="tabs subtabs"><button data-v="out" class="on">Output</button><button data-v="err">Errors</button><button data-v="code">Code</button></div>`));
    const pre = el('pre'); pre.style.cssText = 'flex:1;margin:0;overflow:auto;padding:8px 10px;font:12px/1.5 var(--mono);white-space:pre-wrap'; idet.append(pre);
    const set = (v) => { $$('[data-v]', idet).forEach((b) => b.classList.toggle('on', b.dataset.v === v)); pre.textContent = v === 'out' ? (rt.output.join('\n') || '(no output)') : v === 'err' ? (rt.errors.join('\n') || '(no errors)') : x.code; };
    $$('[data-v]', idet).forEach((b) => b.onclick = () => set(b.dataset.v)); set(rt.errors.length ? 'err' : 'out');
  }
  const renderInstalled = throttle(() => { igrid.setRows(exts); if (selExt) showExt(selExt); }, 200);
  function install(name, code, source) {
    const x = { id: 'x' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), name, enabled: true, code, source };
    exts.push(x); persist(); load(x); renderInstalled(); toast(`Installed ${name}. Some features need a UI reload.`, true);
  }
  async function editExt(x) {
    const w = h(`<div><div class="field"><span>Name</span><input type="text"></div><div class="field"><span>Code (receives <code>api</code>)</span><textarea class="plain" rows="18" spellcheck="false"></textarea></div></div>`);
    $('input', w).value = x ? x.name : 'My extension'; $('textarea', w).value = x ? x.code : `// The extension receives \`api\`; see the API documentation tab.\napi.registerContextMenuItem('Log URL', async (ctx) => {\n  for (const id of ctx.flowIds) api.log((await api.flow(id)).summary.url);\n});\n`;
    modal(x ? 'Edit extension' : 'New extension', w, [{ label: 'Cancel' }, { label: 'Save', primary: true, fn: () => {
      if (x) { x.name = $('input', w).value; x.code = $('textarea', w).value; persist(); renderInstalled(); toast('Saved; reload the UI to apply', true); } else install($('input', w).value, $('textarea', w).value, 'local');
    } }], { wide: true });
  }
  $('[data-a=new]', ip).onclick = () => editExt(null);
  $('[data-a=reload]', ip).onclick = () => location.reload();
  $('[data-a=add]', ip).onclick = () => { const i = el('input'); i.type = 'file'; i.accept = '.js'; i.onchange = async () => { const code = await i.files[0].text(); const name = (code.match(/@name\s+(.+)/) || [])[1] || i.files[0].name.replace(/\.js$/, ''); install(name.trim(), code, 'file'); }; i.click(); };

  // ---- store (bundled samples) ----
  const STORE = [
    { name: 'JWT editor tab', desc: 'Adds a "JWT" view to message editors that decodes every token in the message.', code: `api.registerEditorView('JWT', (text) => {
  const t = text.match(/eyJ[\\w-]+\\.eyJ[\\w-]+\\.[\\w-]*/g) || [];
  return t.length ? t.map((x) => { const [h, p, s] = x.split('.'); return 'Header:  ' + api.utils.b64Dec(h) + '\\nPayload: ' + api.utils.b64Dec(p) + '\\nSignature: ' + (s || '(none)'); }).join('\\n\\n') : 'No JWTs in this message.';
});` },
    { name: 'Copy as Python requests', desc: 'Right-click any request: copy it as a Python requests snippet.', code: `api.registerContextMenuItem('Copy as Python requests', async (ctx) => {
  const r = (await api.flow(ctx.flowIds[0])).request;
  const hdrs = Object.fromEntries(r.headers.filter(([k]) => !/^(host|content-length)$/i.test(k)));
  const py = 'import requests\\n\\nresp = requests.request(' + JSON.stringify(r.method) + ', ' + JSON.stringify(r.url) + ',\\n    headers=' + JSON.stringify(hdrs, null, 4) + (r.body_text ? ',\\n    data=' + JSON.stringify(r.body_text) : '') + ')\\nprint(resp.status_code, resp.text[:500])\\n';
  api.ui.copyText(py, 'Python snippet');
});` },
    { name: 'Highlight server errors', desc: 'Highlights 5xx responses red and notes their status as they arrive.', code: `api.on('flow', (f) => {
  if (f.status >= 500 && !f.highlight) api.highlight([f.id], 'red');
});` },
    { name: 'Interesting headers column', desc: 'Adds a column flagging responses that set security-relevant headers missing elsewhere.', code: `api.registerColumn({ title: 'Cookie set', width: '80px', value: (item) => item.cookies ? '✓' : '' });` },
    { name: 'Secrets finder', desc: 'Passively looks for API keys and tokens in responses and reports them as issues.', code: `const RX = [[/AKIA[0-9A-Z]{16}/, 'AWS access key'], [/AIza[0-9A-Za-z_-]{35}/, 'Google API key'], [/ghp_[0-9A-Za-z]{36}/, 'GitHub token'], [/xox[baprs]-[0-9A-Za-z-]{10,}/, 'Slack token'], [/-----BEGIN (RSA |EC )?PRIVATE KEY-----/, 'Private key']];
const seen = new Set();
api.on('flow', async (f) => {
  if (f.state !== 'done' || seen.has(f.id) || !(f.mime || '').match(/javascript|json|html|text/)) return;
  seen.add(f.id);
  const d = await api.flow(f.id); const body = (d.response && d.response.body_text) || '';
  for (const [rx, name] of RX) { const m = body.match(rx); if (m) api.addIssue({ name: 'Exposed secret: ' + name, severity: 'High', confidence: 'Firm', detail: 'The response contains what looks like a ' + name + '.', remediation: 'Remove secrets from client-visible responses and rotate the exposed credential.', url: f.url, flow_id: f.id, evidence: [m[0]] }); }
});` },
    { name: 'Wordlist from traffic', desc: 'Adds a Fuzzer payload generator that returns words seen in responses (for content discovery).', code: `api.registerPayloadGenerator('Words from traffic', async (count) => {
  const words = new Set();
  for (const f of api.flows().slice(-200)) { for (const seg of f.path.split(/[\\/?&=._-]+/)) if (/^[a-z][a-z0-9]{2,20}$/i.test(seg)) words.add(seg.toLowerCase()); }
  return [...words].slice(0, count || 500);
});` },
  ];
  const sp = tabs.panes['ext-store']; sp.style.overflow = 'auto';
  const renderStore = () => {
    sp.replaceChildren(el('p', 'hint', 'Bundled extensions. Install one, then reload the UI if it adds tabs or editor views.'));
    sp.firstChild.style.padding = '0 16px';
    for (const s of STORE) {
      const c = el('div', 'card'); c.style.margin = '8px 16px';
      const head = el('div', 'ch'); head.append(el('span', null, s.name), el('span', 'spacer'));
      const installed = exts.some((x) => x.name === s.name);
      const b = el('button', 'btn small' + (installed ? '' : ' primary'), installed ? 'Reinstall' : 'Install');
      b.onclick = () => { exts = exts.filter((x) => x.name !== s.name); install(s.name, s.code, 'store'); renderStore(); };
      head.append(b); c.append(head, el('div', 'cm', s.desc)); sp.append(c);
    }
  };

  // ---- script library ----
  const lp = tabs.panes['ext-scripts'];
  lp.append(h(`<div class="bar"><button class="btn" data-a="snew">New script</button><button class="btn" data-a="sexp">Export library</button><button class="btn" data-a="simp">Import…</button><button class="btn" data-a="ssamples">Restore samples</button><span class="hint">Filters plug into the filter dialog's script mode, columns into HTTP history, and actions into Replay's custom actions panel.</span></div>`));
  const lrow = el('div', 'row'); const lleft = el('div', 'col'); lleft.style.width = '40%'; lleft.style.flex = 'none';
  const lright = el('div', 'col'); lright.style.cssText = 'flex:1;padding:10px 14px;gap:6px;border-left:1px solid var(--line)';
  lrow.append(lleft, lright); lp.append(lrow);
  const sgrid = new Grid(lleft, { id: 'scripts', key: (x) => x.id, sortKey: 'type', stickBottom: false, columns: [
    { k: 'type', t: 'Type', w: '80px', get: (x) => x.type }, { k: 'name', t: 'Name', w: '', get: (x) => x.name }, { k: 'enabled', t: 'Enabled', w: '70px', get: (x) => x.enabled ? '✓' : '', cls: () => 'c' }],
    onSelect: (x) => editScript(x) });
  function editScript(x) {
    lright.replaceChildren(h(`<div><div class="inline"><input type="text" data-x="name" style="flex:1"><select data-x="type"><option value="filter">Filter</option><option value="column">Column</option><option value="action">Custom action</option></select><label class="chk"><input type="checkbox" data-x="en"> Enabled</label></div>
      <p class="hint" data-x="help"></p><textarea class="plain" data-x="code" rows="16" spellcheck="false"></textarea>
      <div class="inline"><button class="btn primary" data-x="save">Save</button><button class="btn" data-x="del">Delete</button><span class="hint" data-x="msg"></span></div></div>`));
    const f = (k) => $(`[data-x=${k}]`, lright);
    const help = { filter: 'Function body; item is a history item (id, method, url, host, path, status, mime, req_size, resp_size, duration_ms, in_scope, highlight, note, title, cookies…). Return true to show it.', column: 'Function body; item is a history item. Return the cell value. Enabled columns appear in HTTP history.', action: 'Async function body; ctx has request, response (raw text), target, setRequest(text), send(requestObject), sendCurrent(), utils (b64Dec, urlDecode…), log(text). Return text to show.' };
    f('name').value = x.name; f('type').value = x.type; f('en').checked = !!x.enabled; f('code').value = x.code; f('help').textContent = help[x.type];
    f('type').onchange = () => { f('help').textContent = help[f('type').value]; };
    f('save').onclick = () => { try { new (Object.getPrototypeOf(async function () {}).constructor)(f('type').value === 'action' ? 'ctx' : 'item', f('code').value); } catch (e) { f('msg').textContent = 'Syntax error: ' + e.message; return; } Object.assign(x, { name: f('name').value, type: f('type').value, enabled: f('en').checked, code: f('code').value }); Scripts.save(); sgrid.setRows(Scripts.all()); f('msg').textContent = 'Saved'; };
    f('del').onclick = () => { Scripts.set(Scripts.all().filter((s) => s !== x)); sgrid.setRows(Scripts.all()); lright.replaceChildren(); };
  }
  $('[data-a=snew]', lp).onclick = () => { const x = { id: 's' + Date.now(), name: 'New script', type: 'action', enabled: true, code: "return ctx.request.split('\\n')[0];" }; Scripts.set([...Scripts.all(), x]); sgrid.setRows(Scripts.all()); sgrid.select(x.id); };
  $('[data-a=sexp]', lp).onclick = () => downloadText('script-library.json', JSON.stringify(Scripts.all(), null, 2), 'application/json');
  $('[data-a=simp]', lp).onclick = () => { const i = el('input'); i.type = 'file'; i.accept = '.json'; i.onchange = async () => { try { const l = JSON.parse(await i.files[0].text()); Scripts.set([...Scripts.all(), ...l.map((s, k) => Object.assign({}, s, { id: 'i' + Date.now() + k }))]); sgrid.setRows(Scripts.all()); } catch (e) { toast(e.message); } }; i.click(); };
  $('[data-a=ssamples]', lp).onclick = () => { Scripts.set([...Scripts.all().filter((s) => !Scripts.SAMPLES.some((x) => x.name === s.name)), ...Scripts.SAMPLES.map((s, i) => Object.assign({ id: 'r' + Date.now() + i, enabled: s.type !== 'column' }, s))]); sgrid.setRows(Scripts.all()); };
  bus.on('show:ext-scripts', () => sgrid.setRows(Scripts.all()));

  // ---- docs ----
  const dp = tabs.panes['ext-docs']; dp.style.overflow = 'auto';
  dp.append(h(`<div class="md" style="max-width:900px"><h2>Extension API</h2>
    <p>An extension is JavaScript run once when the UI loads, with an <code>api</code> object. Everything is in this browser page; the proxy's own HTTP API is also available through <code>api.send</code> and <code>fetch('/api/…')</code>.</p>
    <h3>Registering features</h3><ul>
    <li><code>api.registerContextMenuItem(label, async (ctx) =&gt; {})</code>: right-click menu on history, site map and logger items; <code>ctx.flowIds</code>.</li>
    <li><code>api.registerEditorMenuItem(label, (ctx) =&gt; {})</code>: message editor menu; <code>ctx.text</code>, <code>ctx.selection</code>, <code>ctx.replaceSelection(s)</code>, <code>ctx.editable</code>.</li>
    <li><code>api.registerEditorView(name, (text, kind) =&gt; string)</code>: an extra view tab in every message editor.</li>
    <li><code>api.registerColumn({ title, width, value: (item) =&gt; any })</code>: a column in HTTP history and Logger.</li>
    <li><code>api.registerTab(title, (element) =&gt; {})</code>: a top-level tab.</li>
    <li><code>api.registerAction({ title, keys, run })</code>: a command-palette action with an optional hotkey (e.g. <code>'Ctrl+Alt+J'</code>).</li>
    <li><code>api.registerCustomAction(name, async (ctx) =&gt; string)</code>: a Replay custom action (same <code>ctx</code> as script-library actions).</li>
    <li><code>api.registerPayloadGenerator(name, async (count) =&gt; string[])</code>: a Fuzzer payload type.</li></ul>
    <h3>Data and actions</h3><ul>
    <li><code>api.on(event, fn)</code>: events <code>flow</code>, <code>issue</code>, <code>ws</code>, <code>oob</code>, <code>scan</code>, <code>attack</code>, <code>log</code>.</li>
    <li><code>api.flows()</code> (summaries), <code>await api.flow(id)</code> (request and response), <code>await api.send(request)</code> (via Replay).</li>
    <li><code>api.addIssue({ name, severity, confidence, detail, remediation, url, flow_id, evidence })</code>.</li>
    <li><code>api.highlight(ids, color)</code>, <code>api.note(ids, text)</code>, <code>api.settings()</code>, <code>api.saveSettings(patch)</code>.</li>
    <li><code>api.storage.get(key, default)</code> / <code>set(key, value)</code>: per-extension storage.</li>
    <li><code>api.utils</code>: urlEncode, urlDecode, htmlEncode, htmlDecode, b64Enc, b64Dec, md5, hash(alg, s), toRaw, fromRaw, splitUrl.</li>
    <li><code>api.log(...)</code>, <code>api.error(...)</code>, <code>api.toast(text)</code>, <code>api.ui</code> (el, h, modal, ask, showMain, copyText).</li></ul>
    <h3>Request objects</h3><p><code>{ kind: 'request', method, url, headers: [[name, value]…], body_text }</code> (or <code>body_b64</code> for binary bodies).</p>
    <h3>REST API</h3><p>Start with <code>--api-key KEY</code> to let other hosts use <code>/api/v1/scan</code> (POST, start a scan), <code>/api/v1/scan/{id}</code> (status and issues) and <code>/api/v1/issues</code> with the header <code>X-API-Key</code>. For CI, run <code>strobes-proxy scan URL --report out.html --fail-on high</code>.</p></div>`));

  window.EXT_REG = REG;
  // Load enabled extensions now.
  for (const x of exts) load(x);
  for (const t of REG.tabs) {
    const id = 'exttab-' + t.title.replace(/\W+/g, '-').toLowerCase();
    const sec = el('section', 'main'); sec.id = id; document.body.insertBefore(sec, $('#menu'));
    const b = el('button', null, t.title); b.dataset.main = id; b.onclick = () => showMain(id); $('#mainTabs').append(b);
    MAIN_TABS.push({ id, label: t.title });
    try { t.render(sec); } catch (e) { toast(`Extension tab ${t.title}: ${e.message}`); }
  }
  renderInstalled(); renderStore();
  // Custom columns from the script library and extensions.
  const applyColumns = () => {
    const cols = [
      ...Scripts.byType('column').filter((s) => s.enabled).map((s) => { let fn; try { fn = new Function('item', s.code); } catch (e) { fn = () => 'error'; } return { k: 'x:' + s.id, t: s.name, w: '110px', get: (f) => { try { const v = fn(f); return v == null ? '' : v; } catch (e) { return 'error'; } } }; }),
      ...REG.columns.map((c, i) => ({ k: 'x:ext' + i, t: c.title, w: c.width || '110px', get: (f) => { try { const v = c.value(f); return v == null ? '' : v; } catch (e) { return 'error'; } } })),
    ];
    for (const g of [Proxy_.historyGrid, Logger.grid]) g.setExtraColumns(cols);
  };
  applyColumns(); bus.on('scripts', applyColumns);
  return { REG, install };
})();

// The editor-view hook (registerEditorView) is installed on the API object
// after construction so extensions loaded above can use it.
// ============================ clickjacking PoC ============================
ENGAGE.clickjack = (url) => {
  const w = h(`<div><div class="inline"><span>Target URL</span><input type="text" data-x="url" style="flex:1"></div>
    <div class="inline" style="margin-top:6px"><span>Decoy text</span><input type="text" data-x="decoy" value="Click here to claim your prize"><span>Top</span><input type="number" data-x="top" value="300"><span>Left</span><input type="number" data-x="left" value="60"></div>
    <div class="inline" style="margin-top:6px"><span>Target opacity</span><input type="range" min="0" max="100" value="30" data-x="op"><span data-x="opv">30%</span><span>Zoom</span><input type="range" min="50" max="200" value="100" data-x="zoom"><span data-x="zv">100%</span></div>
    <div class="row" style="gap:10px;margin-top:8px;height:360px"><textarea class="plain" data-x="out" spellcheck="false" style="flex:1;resize:none"></textarea><iframe data-x="prev" sandbox="allow-same-origin" style="flex:1;border:1px solid var(--line);background:#fff"></iframe></div>
    <p class="hint">Position the decoy over the button you want the victim to click (set opacity to 0 for the real attack). If the target sends X-Frame-Options or CSP frame-ancestors, the frame stays blank: the page is protected.</p></div>`);
  const f = (k) => $(`[data-x=${k}]`, w); f('url').value = url;
  const gen = () => {
    f('opv').textContent = f('op').value + '%'; f('zv').textContent = f('zoom').value + '%';
    const z = f('zoom').value / 100;
    f('out').value = `<html>\n  <head><title>Clickjacking PoC</title>\n  <style>\n    #target { position: absolute; top: 0; left: 0; width: ${Math.round(1000 / z)}px; height: ${Math.round(700 / z)}px; transform: scale(${z}); transform-origin: 0 0; opacity: ${f('op').value / 100}; z-index: 2; border: 0; }\n    #decoy { position: absolute; top: ${f('top').value}px; left: ${f('left').value}px; z-index: 1; padding: 10px 18px; font: 16px sans-serif; background: #2a7; color: #fff; border-radius: 6px; }\n  </style></head>\n  <body>\n    <div id="decoy">${esc(f('decoy').value)}</div>\n    <iframe id="target" src="${esc(f('url').value)}"></iframe>\n  </body>\n</html>\n`;
    f('prev').srcdoc = f('out').value;
  };
  $$('input', w).forEach((i) => i.oninput = gen); gen();
  modal('Clickjacking PoC builder', w, [{ label: 'Copy HTML', fn: () => { copyText(f('out').value, 'HTML'); return false; } }, { label: 'Save file', fn: () => { downloadText('clickjacking-poc.html', f('out').value, 'text/html'); return false; } }, { label: 'Close', primary: true }], { wide: true });
};

// ============================ API scan (OpenAPI) ============================
function openapiRequests(spec, baseOverride, extraHeaders) {
  const resolve = (o) => { let n = 0; while (o && o.$ref && n++ < 20) { o = o.$ref.replace(/^#\//, '').split('/').reduce((a, k) => a && a[k.replace(/~1/g, '/').replace(/~0/g, '~')], spec); } return o || {}; };
  const sample = (schema, depth = 0) => {
    schema = resolve(schema);
    if (depth > 6) return null;
    if (schema.example !== undefined) return schema.example;
    if (schema.default !== undefined) return schema.default;
    if (schema.enum) return schema.enum[0];
    if (schema.allOf) return Object.assign({}, ...schema.allOf.map((s) => sample(s, depth + 1)));
    if (schema.oneOf || schema.anyOf) return sample((schema.oneOf || schema.anyOf)[0], depth + 1);
    const type = schema.type || (schema.properties ? 'object' : 'string');
    if (type === 'object') { const o = {}; for (const [k, v] of Object.entries(schema.properties || {})) o[k] = sample(v, depth + 1); return o; }
    if (type === 'array') return [sample(schema.items || {}, depth + 1)];
    if (type === 'integer') return 1;
    if (type === 'number') return 1.5;
    if (type === 'boolean') return true;
    return { email: 'user@example.com', uuid: '00000000-0000-4000-8000-000000000000', 'date-time': '2026-01-01T00:00:00Z', date: '2026-01-01', uri: 'https://example.com/', password: 'Password1!' }[schema.format] || 'test';
  };
  let base = baseOverride;
  if (!base) {
    if (spec.servers && spec.servers[0]) base = spec.servers[0].url;
    else if (spec.host) base = `${(spec.schemes && spec.schemes[0]) || 'https'}://${spec.host}${spec.basePath || ''}`;
  }
  if (!base || !/^https?:\/\//.test(base)) throw new Error('Enter the API base URL (the definition has no absolute server URL).');
  base = base.replace(/\/+$/, '');
  const out = [];
  for (const [path, item] of Object.entries(spec.paths || {})) {
    for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
      const op = item[method]; if (!op) continue;
      const params = [...(item.parameters || []), ...(op.parameters || [])].map(resolve);
      let p = path; const query = []; const headers = [['Host', new URL(base).host], ['Accept', 'application/json'], ...extraHeaders];
      let body = '', ct = '';
      for (const prm of params) {
        const v = prm.example ?? (prm.schema ? sample(prm.schema) : sample({ type: prm.type || 'string', format: prm.format, enum: prm.enum, default: prm.default }));
        if (prm.in === 'path') p = p.replace(`{${prm.name}}`, encodeURIComponent(String(v)));
        else if (prm.in === 'query') query.push(`${encodeURIComponent(prm.name)}=${encodeURIComponent(String(v))}`);
        else if (prm.in === 'header') headers.push([prm.name, String(v)]);
        else if (prm.in === 'body') { body = JSON.stringify(sample(prm.schema || {})); ct = 'application/json'; }
        else if (prm.in === 'formData') { body += (body ? '&' : '') + `${encodeURIComponent(prm.name)}=${encodeURIComponent(String(v))}`; ct = 'application/x-www-form-urlencoded'; }
      }
      const rb = op.requestBody && resolve(op.requestBody);
      if (rb && rb.content) {
        if (rb.content['application/json']) { body = JSON.stringify(sample(rb.content['application/json'].schema || {})); ct = 'application/json'; }
        else if (rb.content['application/x-www-form-urlencoded']) { const o = sample(rb.content['application/x-www-form-urlencoded'].schema || {}) || {}; body = Object.entries(o).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join('&'); ct = 'application/x-www-form-urlencoded'; }
      }
      if (ct) headers.push(['Content-Type', ct]);
      out.push({ kind: 'request', method: method.toUpperCase(), url: base + p + (query.length ? '?' + query.join('&') : ''), headers, body_text: body });
    }
  }
  return out;
}
ENGAGE.apiScan = () => {
  const w = h(`<div><p class="hint" style="margin-top:0">Paste or load an OpenAPI 3 or Swagger 2 definition (JSON). Each operation becomes a request with sample values; they are added to the history and audited.</p>
    <div class="inline"><button class="btn" data-x="load">Load file…</button><input type="text" data-x="url" placeholder="…or fetch from https://api.example.com/openapi.json" style="flex:1"><button class="btn" data-x="fetch">Fetch</button></div>
    <textarea class="plain" data-x="def" rows="10" style="margin-top:6px" placeholder='{"openapi": "3.0.0", "paths": {…}}'></textarea>
    <div class="field"><span>API base URL (leave empty to use the definition's server)</span><input type="text" data-x="base" placeholder="https://api.example.com/v1"></div>
    <div class="field"><span>Authentication headers, one per line</span><textarea class="plain" data-x="auth" rows="2" placeholder="Authorization: Bearer …"></textarea></div>
    <label class="chk"><input type="checkbox" data-x="time"> Include time-based checks</label><p class="hint" data-x="msg"></p></div>`);
  const f = (k) => $(`[data-x=${k}]`, w);
  f('load').onclick = () => { const i = el('input'); i.type = 'file'; i.accept = '.json'; i.onchange = async () => { f('def').value = await i.files[0].text(); }; i.click(); };
  f('fetch').onclick = async () => { try { const d = await postJson('/api/replay', { kind: 'request', method: 'GET', url: f('url').value.trim(), headers: [['Host', new URL(f('url').value.trim()).host], ['Accept', 'application/json']], body_text: '' }); f('def').value = d.response?.body_text || ''; f('msg').textContent = d.response ? 'Fetched.' : 'Fetch failed.'; } catch (e) { toast(e.message); } };
  modal('API scan', w, [{ label: 'Cancel' }, { label: 'Import and scan', primary: true, fn: async () => {
    let spec; try { spec = JSON.parse(f('def').value); } catch (e) { toast('The definition must be JSON: ' + e.message); return false; }
    const auth = f('auth').value.split('\n').map((l) => l.trim()).filter((l) => l.includes(':')).map((l) => [l.slice(0, l.indexOf(':')).trim(), l.slice(l.indexOf(':') + 1).trim()]);
    let reqs; try { reqs = openapiRequests(spec, f('base').value.trim(), auth); } catch (e) { toast(e.message); return false; }
    if (!reqs.length) { toast('No operations found in the definition'); return false; }
    const { ids } = await postJson('/api/import/requests', { requests: reqs });
    await postJson('/api/scans', { kind: 'audit', flow_ids: ids, audit: true, time_based: f('time').checked, name: `API scan of ${spec.info?.title || new URL(reqs[0].url).host} (${ids.length} operations)` });
    toast(`Imported ${ids.length} operations and started the audit`, true); showMain('dashboard');
  } }], { wide: true });
};

// ============================ startup project picker ============================
async function projectPicker(force) {
  if (!force && (INFO.cur.project || FLOWS.size || sessionStorage.getItem('sp:picked') || new URLSearchParams(location.search).get('solo'))) return;
  sessionStorage.setItem('sp:picked', '1');
  let recent = []; try { recent = await api('/api/project/recent'); } catch (e) {}
  const w = h(`<div><h3 style="margin-top:0">Project</h3>
    <label class="chk" style="display:flex"><input type="radio" name="pp" value="temp" checked> Temporary project in memory</label>
    <label class="chk" style="display:flex;margin-top:6px"><input type="radio" name="pp" value="new"> New project on disk:</label><input type="text" data-x="newpath" placeholder="~/projects/client.strobes.json" style="width:100%;margin:4px 0 0 22px;width:calc(100% - 22px)">
    <label class="chk" style="display:flex;margin-top:6px"><input type="radio" name="pp" value="open"> Open existing project:</label><div data-x="recent" style="margin-left:22px"></div>
    <h3>Configuration</h3>
    <label class="chk" style="display:flex"><input type="radio" name="pc" value="default" checked> Use current settings</label>
    <label class="chk" style="display:flex;margin-top:4px"><input type="radio" name="pc" value="file"> Load settings from a JSON file</label></div>`);
  const box = $('[data-x=recent]', w);
  if (!recent.length) box.append(el('div', 'hint', 'No recent projects.'));
  let chosen = null;
  for (const r of recent) {
    const d = el('label', 'chk'); d.style.display = 'flex'; const rb = el('input'); rb.type = 'radio'; rb.name = 'pr'; rb.disabled = !r.exists; rb.onchange = () => { chosen = r.path; $('input[value=open]', w).checked = true; };
    d.append(rb, ` ${r.path.split('/').pop()}`, el('span', 'hint', `  ${r.exists ? fmtSize(r.size) + ' · ' + new Date(r.modified).toLocaleString() : 'missing'}`)); d.title = r.path; box.append(d);
  }
  const extra = el('input'); extra.type = 'text'; extra.placeholder = 'or a path: ~/projects/old.json'; extra.style.cssText = 'width:100%;margin-top:4px'; extra.oninput = () => { chosen = extra.value; $('input[value=open]', w).checked = true; }; box.append(extra);
  modal('Welcome to Strobes Proxy', w, [{ label: 'Start', primary: true, fn: async () => {
    const mode = $$('input[name=pp]', w).find((r) => r.checked).value;
    try {
      if (mode === 'new') { const r = await postJson('/api/project/save_as', { path: $('[data-x=newpath]', w).value }); INFO.cur.project = r.path; bus.emit('project', r.path); }
      if (mode === 'open') { if (!chosen) { toast('Choose a project to open'); return false; } await postJson('/api/project/open', { path: chosen }); }
      if ($$('input[name=pc]', w).find((r) => r.checked).value === 'file') { const i = el('input'); i.type = 'file'; i.accept = '.json'; i.onchange = async () => { try { await saveSettings(JSON.parse(await i.files[0].text())); toast('Settings loaded', true); } catch (e) { toast(e.message); } }; i.click(); }
    } catch (e) { toast(e.message); return false; }
  } }]);
}
