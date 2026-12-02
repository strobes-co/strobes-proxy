'use strict';
// Settings dialog: left navigation, keyword search, user/project scope labels.

const SETTING_SECTIONS = [
  { id: 'proxy-listeners', group: 'Proxy', title: 'Proxy listener and CA certificate', scope: 'User' },
  { id: 'proxy-intercept', group: 'Proxy', title: 'Interception rules', scope: 'Project' },
  { id: 'proxy-respmod', group: 'Proxy', title: 'Response modification', scope: 'Project' },
  { id: 'proxy-passthrough', group: 'Proxy', title: 'TLS pass-through', scope: 'Project' },
  { id: 'scanner', group: 'Scanner', title: 'Passive scanning', scope: 'Project' },
  { id: 'sessions', group: 'Sessions', title: 'Cookie jar', scope: 'Project' },
  { id: 'session-rules', group: 'Sessions', title: 'Session handling rules and macros', scope: 'Project' },
  { id: 'network', group: 'Network', title: 'Upstream proxy, authentication and client certificate', scope: 'User' },
  { id: 'project', group: 'Project', title: 'Project file', scope: 'Project' },
  { id: 'oob', group: 'Project', title: 'OOB server', scope: 'Project' },
  { id: 'display', group: 'User interface', title: 'Display', scope: 'User' },
  { id: 'hotkeys', group: 'User interface', title: 'Hotkeys', scope: 'User' },
  { id: 'ai', group: 'Suite', title: 'AI (Strobes)', scope: 'User' },
  { id: 'backup', group: 'Suite', title: 'Import and export settings', scope: 'User' },
];
window.SETTING_SECTIONS = SETTING_SECTIONS;

async function openBrowser() {
  try { const r = await api('/api/browser', { method: 'POST' }); toast('Opened ' + r.browser.split('/').pop() + ' through the proxy', true); }
  catch (e) { toast(e.message); }
}

function openSettings(sectionId) {
  const s = () => SETTINGS.cur;
  const wrap = el('div', 'settings');
  const nav = el('nav'); const search = el('input'); search.type = 'search'; search.placeholder = 'Search settings…'; nav.append(search);
  const body = el('div', 'sbody');
  wrap.append(nav, body);
  const m = modal('Settings', wrap, [{ label: 'Close', primary: true }], { wide: true });
  m.body.style.padding = '0';
  let lastGroup = '';
  const navLinks = {};
  for (const sec of SETTING_SECTIONS) {
    if (sec.group !== lastGroup) { nav.append(el('div', 'ng', sec.group)); lastGroup = sec.group; }
    const a = el('a', null, sec.title); a.onclick = () => { $('#set-' + sec.id, body)?.scrollIntoView({ block: 'start' }); mark(sec.id); };
    navLinks[sec.id] = a; nav.append(a);
  }
  const mark = (id) => Object.entries(navLinks).forEach(([k, a]) => a.classList.toggle('on', k === id));
  const sect = (id, extra) => {
    const def = SETTING_SECTIONS.find((x) => x.id === id);
    const d = el('div', 'sect'); d.id = 'set-' + id;
    const h2 = el('h2', null, def.title); h2.append(el('span', 'scope', def.scope + ' setting')); d.append(h2);
    if (extra) d.append(extra);
    body.append(d); return d;
  };
  const chk = (label, key, onSave) => {
    const l = el('label', 'chk'); const c = el('input'); c.type = 'checkbox'; c.checked = !!s()[key];
    c.onchange = () => { saveSettings({ [key]: c.checked }).then(onSave || (() => {})); };
    l.append(c, ' ' + label); const line = el('div', 'line'); line.append(l); return line;
  };
  const text = (label, key, opts = {}) => {
    const line = el('div', 'line'); line.append(el('span', null, label));
    const i = el('input'); i.type = 'text'; i.value = opts.list ? (s()[key] || []).join(opts.sep || ', ') : s()[key] || ''; i.style.width = opts.width || '360px'; if (opts.placeholder) i.placeholder = opts.placeholder;
    i.onchange = () => saveSettings({ [key]: opts.list ? i.value.split(opts.sep ? /\n/ : /[,\s]+/).map((x) => x.trim()).filter(Boolean) : i.value });
    line.append(i); return line;
  };

  // ---- Proxy listener & CA ----
  const info = INFO.cur;
  const d1 = sect('proxy-listeners', h(`<div>
    <p>Configure your browser or tool to use this address as its HTTP and HTTPS proxy. Clients that aren't proxy-aware can connect straight to it (invisible proxying): the Host header or TLS SNI names the target.</p>
    <table class="rules" style="max-width:720px"><tr><th>Running</th><th>Interface</th><th>Invisible</th><th>Certificate</th><th>HTTP/2</th></tr>
      <tr><td class="c">✓</td><td data-x="addr"></td><td class="c">✓ (automatic)</td><td>Per-host, signed by the CA</td><td data-x="h2"></td></tr></table>
    <p class="hint">Change the address with <code>--proxy &lt;addr&gt;</code> when starting Strobes Proxy.</p>
    <div class="line"><button class="btn primary" data-x="browser">Open browser</button><span class="hint" data-x="bin"></span></div>
    <p>The browser opens with its own profile, already using the proxy and trusting its certificates, so you don't need to install the CA.</p>
    <h2 style="margin-top:16px">CA certificate</h2>
    <p>HTTPS is decrypted with per-host certificates signed by a CA generated on this machine. To use another client, install the CA in it.</p>
    <div class="line"><a class="btn" href="/ca.pem">Export certificate (PEM)</a><a class="btn" href="/ca.cer">Export certificate (DER)</a><span class="hint">or visit <code>http://strobes.proxy/</code> through the proxy</span></div>
    <p>On disk:</p><span class="code" data-x="ca"></span>
    <p>macOS (login keychain):</p><span class="code" data-x="mac"></span>
    <p>Quick test:</p><span class="code" data-x="curl"></span>
    <p>The private key next to it (<code>ca.key</code>) can sign certificates for any site. Keep it private, and remove the CA from trust stores when you stop using the proxy.</p></div>`));
  $('[data-x=addr]', d1).textContent = info.proxy_addr || '';
  $('[data-x=h2]', d1).textContent = s().client_h2 ? 'Yes (ALPN)' : 'No (HTTP/1.1)';
  // additional listeners
  const lbox = el('div'); lbox.append(el('h2', null, 'Additional listeners'), el('p', null, 'Extra ports to accept proxy traffic on. A listener with a redirect sends everything it receives to that host:port, for clients you can only point at an address (set "Force HTTPS" when the target speaks TLS but the client does not).'));
  const lt = el('table', 'rules'); lbox.append(lt);
  const saveL = debounce((list) => saveSettings({ extra_listeners: list }).then(() => api('/api/info').then((i) => { INFO.cur = i; renderL(); })), 600);
  const renderL = () => {
    const list = JSON.parse(JSON.stringify(s().extra_listeners || [])); const st = INFO.cur.listeners || [];
    lt.replaceChildren(h('<tr><th>Enabled</th><th>Bind address</th><th>Redirect to host:port</th><th>Force HTTPS</th><th>Status</th><th></th></tr>'));
    list.forEach((l, i) => {
      const tr = el('tr'); const td = (n) => { const c = el('td'); c.append(n); tr.append(c); return n; };
      const en = td(el('input')); en.type = 'checkbox'; en.checked = l.enabled; en.onchange = () => { l.enabled = en.checked; saveL(list); };
      const ad = td(el('input')); ad.type = 'text'; ad.value = l.addr; ad.placeholder = '127.0.0.1:8085'; ad.onchange = () => { l.addr = ad.value.trim(); saveL(list); };
      const rd = td(el('input')); rd.type = 'text'; rd.value = l.redirect; rd.placeholder = '(none: normal proxy)'; rd.onchange = () => { l.redirect = rd.value.trim(); saveL(list); };
      const tl = td(el('input')); tl.type = 'checkbox'; tl.checked = l.redirect_tls; tl.onchange = () => { l.redirect_tls = tl.checked; saveL(list); };
      const s1 = st.find((x) => x.addr === l.addr); td(el('span', s1 ? (s1.running ? 's2' : 'serr') : 'hint', s1 ? (s1.running ? 'Running' : 'Error: ' + s1.error) : l.enabled ? '…' : 'Off'));
      const x = td(el('button', 'mini', '×')); x.onclick = () => { list.splice(i, 1); saveL(list); };
      lt.append(tr);
    });
    const add = el('button', 'btn small', 'Add listener'); add.onclick = () => { list.push({ enabled: true, addr: '127.0.0.1:' + (8085 + list.length), redirect: '', redirect_tls: false }); saveL(list); };
    const tr = el('tr'); const c = el('td'); c.colSpan = 6; c.append(add); tr.append(c); lt.append(tr);
  };
  renderL();
  d1.querySelector('table').after(lbox);
  const h2box = el('div'); h2box.append(chk('Offer HTTP/2 to clients (ALPN; new connections only)', 'client_h2'), chk('Use HTTP/2 upstream when the server supports it', 'upstream_h2'));
  $('[data-x=bin]', d1).parentNode.before(h2box);
  $('[data-x=ca]', d1).textContent = info.ca_path || '';
  $('[data-x=mac]', d1).textContent = `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ${info.ca_path}`;
  $('[data-x=curl]', d1).textContent = `curl -x http://${info.proxy_addr} --cacert ${info.ca_path} https://example.com/`;
  $('[data-x=bin]', d1).textContent = info.browser ? info.browser : 'No Chrome, Chromium, Edge or Brave found.';
  $('[data-x=browser]', d1).disabled = !info.browser; $('[data-x=browser]', d1).onclick = openBrowser;

  // ---- interception rules ----
  const d2 = sect('proxy-intercept');
  d2.append(el('p', null, 'Which messages "Intercept is on" holds.'));
  d2.append(chk('Intercept requests', 'intercept_requests'));
  d2.append(chk('Intercept responses', 'intercept_responses'));
  d2.append(chk('Intercept WebSocket messages to the server', 'intercept_ws_to_server'));
  d2.append(chk('Intercept WebSocket messages to the client', 'intercept_ws_to_client'));
  d2.append(chk('Only intercept items in the target scope', 'intercept_scope_only'));
  d2.append(chk("Don't intercept requests for these file extensions:", 'intercept_skip_static'));
  d2.append(text('Extensions', 'static_extensions', { width: '460px' }));
  d2.append(text('Only intercept URLs containing', 'intercept_url_contains', { placeholder: '(any URL)' }));
  d2.append(text("Never intercept these hosts (wildcards allowed)", 'intercept_exclude_hosts', { list: true, placeholder: '*.google.com, telemetry.example.com' }));
  d2.append(el('p', 'hint', 'Content-Length is always recomputed after you edit a message.'));

  // ---- response modification ----
  const d3 = sect('proxy-respmod');
  d3.append(el('p', null, 'Changes applied to HTML responses and cookies on their way to the browser. Modified responses are marked as edited, and the original stays viewable.'));
  d3.append(chk('Unhide hidden form fields (and outline them)', 'unhide_hidden_fields'));
  d3.append(chk('Enable disabled form fields', 'enable_disabled_fields'));
  d3.append(chk('Remove input field length limits', 'remove_field_limits'));
  d3.append(chk('Remove the Secure flag from cookies', 'remove_secure_flag'));

  // ---- pass-through ----
  const d4 = sect('proxy-passthrough');
  d4.append(el('p', null, 'Connections to these hosts are tunneled without TLS interception: useful for certificate-pinned apps and services you don\'t want to see. One host per line; * is a wildcard.'));
  const ta = el('textarea', 'plain'); ta.rows = 5; ta.value = (s().passthrough || []).join('\n'); ta.placeholder = '*.apple.com\nupdates.example.com';
  ta.onchange = () => saveSettings({ passthrough: ta.value.split('\n').map((x) => x.trim()).filter(Boolean) });
  d4.append(ta, chk('Automatically add hosts whose clients reject the TLS certificate', 'auto_passthrough'));

  // ---- scanner ----
  const dS = sect('scanner');
  dS.append(el('p', null, 'Passive checks inspect every proxied response for common issues without sending extra requests. Findings appear in Target › Issues and on the Dashboard.'));
  dS.append(chk('Passively scan proxied traffic', 'passive_scan'));
  dS.append(chk('Only scan in-scope items', 'passive_scope_only'));
  dS.append(chk('Live audit from Proxy: actively audit in-scope proxied requests that have parameters', 'live_audit'));
  dS.append(el('p', 'hint', 'Live audit sends attack payloads to everything in scope as you browse. Set a target scope first, and only enable it for systems you are authorised to test.'));
  // custom scan checks
  const cc = el('div'); dS.append(el('h2', null, 'Custom scan checks'), el('p', null, 'Checks run during every audit, for every insertion point: each payload ({value} is the original value) is sent, and a response matching the regex is reported as an issue.'), cc);
  const saveChecks = debounce((list) => saveSettings({ custom_checks: list }), 500);
  const renderChecks = () => {
    const list = JSON.parse(JSON.stringify(s().custom_checks || [])); cc.replaceChildren();
    const commit = () => { SETTINGS.cur.custom_checks = list; saveChecks(list); };
    list.forEach((c, i) => {
      const card = el('div', 'card'); card.style.marginBottom = '8px';
      const top = el('div', 'inline'); const en = el('input'); en.type = 'checkbox'; en.checked = c.enabled; en.onchange = () => { c.enabled = en.checked; commit(); };
      const nm = el('input'); nm.type = 'text'; nm.value = c.name; nm.style.flex = '1'; nm.oninput = () => { c.name = nm.value; commit(); };
      const sv = el('select'); for (const x of ['High', 'Medium', 'Low', 'Information']) { const o = el('option', null, x); sv.append(o); } sv.value = c.severity; sv.onchange = () => { c.severity = sv.value; commit(); };
      const md = el('select'); for (const [v, l] of [['replace', 'Replace value'], ['append', 'Append to value']]) { const o = el('option', null, l); o.value = v; md.append(o); } md.value = c.mode || 'replace'; md.onchange = () => { c.mode = md.value; commit(); };
      const del = el('button', 'mini', 'Delete'); del.onclick = () => { list.splice(i, 1); commit(); renderChecks(); };
      top.append(en, nm, sv, md, del); card.append(top);
      const pl = el('textarea', 'plain'); pl.rows = 2; pl.placeholder = 'Payloads, one per line'; pl.value = c.payloads.join('\n'); pl.oninput = () => { c.payloads = pl.value.split('\n').filter((x) => x !== ''); commit(); };
      const rx = el('input'); rx.type = 'text'; rx.placeholder = 'Response regex'; rx.value = c.match_regex; rx.style.width = '100%'; rx.oninput = () => { c.match_regex = rx.value; commit(); };
      const no = el('label', 'chk'); const nb = el('input'); nb.type = 'checkbox'; nb.checked = c.new_only; nb.onchange = () => { c.new_only = nb.checked; commit(); }; no.append(nb, ' Only when the original response does not match');
      const dt = el('input'); dt.type = 'text'; dt.placeholder = 'Issue detail'; dt.value = c.detail; dt.style.width = '100%'; dt.oninput = () => { c.detail = dt.value; commit(); };
      const rm = el('input'); rm.type = 'text'; rm.placeholder = 'Remediation'; rm.value = c.remediation; rm.style.width = '100%'; rm.oninput = () => { c.remediation = rm.value; commit(); };
      for (const x of [pl, rx, no, dt, rm]) { const d = el('div'); d.style.marginTop = '4px'; d.append(x); card.append(d); }
      cc.append(card);
    });
    const add = el('button', 'btn', 'Add check'); add.onclick = () => { list.push({ enabled: true, name: 'New check', severity: 'Medium', payloads: ["'\"><x>"], mode: 'append', match_regex: '<x>', new_only: true, detail: '', remediation: '' }); commit(); renderChecks(); };
    cc.append(add);
  };
  renderChecks();
  const types = el('table', 'rules'); types.style.maxWidth = '760px'; types.append(h('<tr><th>Check</th><th>Severity</th><th>Confidence</th><th>CWE</th></tr>'));
  api('/api/issue_types').then((list) => { for (const t of list) { const tr = el('tr'); tr.append(el('td', null, t.name), el('td', null, t.severity), el('td', null, t.confidence), el('td', null, t.cwe)); types.append(tr); } });
  dS.append(el('p', 'hint', 'Checks:'), types);

  // ---- sessions ----
  const dJ = sect('sessions');
  dJ.append(el('p', null, 'The cookie jar records cookies set by responses. Replay and Fuzzer can add them to outgoing requests, replacing stale values in the Cookie header, so a session stays valid while you work.'));
  dJ.append(chk('Update the jar from proxied responses', 'jar_from_proxy'));
  dJ.append(chk('Use cookies from the jar in Replay', 'jar_replay'));
  dJ.append(chk('Use cookies from the jar in the Fuzzer', 'jar_fuzzer'));
  const jt = el('table', 'rules'); const jbtns = el('div', 'line');
  const jadd = el('button', 'btn', 'Add cookie'), jclear = el('button', 'btn', 'Clear jar'), jre = el('button', 'btn', 'Refresh'); jbtns.append(jadd, jclear, jre);
  dJ.append(jbtns, jt);
  let jar = [];
  const saveJar = () => api('/api/jar', { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(jar) }).catch((e) => toast(e.message));
  const renderJar = () => {
    jt.replaceChildren(h('<tr><th>Domain</th><th>Path</th><th>Name</th><th>Value</th><th>Expires</th><th></th></tr>'));
    jar.forEach((c, i) => {
      const tr = el('tr');
      for (const k of ['domain', 'path', 'name', 'value', 'expires']) { const td = el('td'); const inp = el('input'); inp.type = 'text'; inp.value = c[k]; inp.onchange = () => { c[k] = inp.value; saveJar(); }; td.append(inp); tr.append(td); }
      const x = el('button', 'mini', '×'); x.onclick = () => { jar.splice(i, 1); saveJar(); renderJar(); }; const td = el('td'); td.append(x); tr.append(td); jt.append(tr);
    });
    if (!jar.length) { const tr = el('tr'); const td = el('td', 'hint', 'The jar is empty. Browse through the proxy to fill it.'); td.colSpan = 6; tr.append(td); jt.append(tr); }
  };
  const loadJar = () => api('/api/jar').then((l) => { jar = l; renderJar(); });
  jadd.onclick = () => { jar.push({ domain: 'example.com', path: '/', name: 'session', value: '', expires: '' }); saveJar(); renderJar(); };
  jclear.onclick = () => { jar = []; saveJar(); renderJar(); }; jre.onclick = loadJar; loadJar();

  // ---- session handling rules & macros ----
  const dR = sect('session-rules');
  dR.append(el('p', null, 'Rules run in order for the tools they apply to and modify each outgoing request. A macro is a recorded request sequence (for example a login); create one by selecting requests in the history and choosing "Create macro from selected…". Rules can run a macro and copy values (such as a fresh CSRF token or session cookie) from its last response into the request.'));
  const rulesBox = el('div'); const macBox = el('div'); const traceBox = el('div');
  dR.append(el('h2', null, 'Rules'), rulesBox, el('h2', null, 'Macros'), macBox, el('h2', null, 'Session tracer'), traceBox);
  const TOOLS = ['proxy', 'replay', 'fuzzer', 'scanner'];
  const KINDS = { use_jar: 'Use cookies from the cookie jar', set_header: 'Set a header', set_cookie: 'Set a cookie', set_param: 'Set a parameter', run_macro: 'Run a macro', check_session: 'Check session is valid, else run a macro' };
  const saveRules = debounce((rules) => saveSettings({ session_rules: rules }), 400);
  const renderRules = () => {
    const rules = JSON.parse(JSON.stringify(s().session_rules || [])); rulesBox.replaceChildren();
    const commit = () => { SETTINGS.cur.session_rules = rules; saveRules(rules); };
    rules.forEach((r, i) => {
      const card = el('div', 'card'); card.style.marginBottom = '8px';
      const top = el('div', 'inline');
      const en = el('input'); en.type = 'checkbox'; en.checked = r.enabled; en.onchange = () => { r.enabled = en.checked; commit(); };
      const desc = el('input'); desc.type = 'text'; desc.value = r.description; desc.placeholder = 'Description'; desc.style.flex = '1'; desc.oninput = () => { r.description = desc.value; commit(); };
      const del = el('button', 'mini', 'Delete rule'); del.onclick = () => { rules.splice(i, 1); commit(); renderRules(); };
      top.append(en, desc, del); card.append(top);
      const tl = el('div', 'inline'); tl.append(el('span', 'hint', 'Tools:'));
      for (const t of TOOLS) { const l = el('label', 'chk'); const c = el('input'); c.type = 'checkbox'; c.checked = r.tools.includes(t); c.onchange = () => { r.tools = TOOLS.filter((x) => x === t ? c.checked : r.tools.includes(x)); commit(); }; l.append(c, ' ' + t[0].toUpperCase() + t.slice(1)); tl.append(l); }
      const so = el('label', 'chk'); const sc = el('input'); sc.type = 'checkbox'; sc.checked = r.scope_only; sc.onchange = () => { r.scope_only = sc.checked; commit(); }; so.append(sc, ' In-scope only'); tl.append(so);
      card.append(tl);
      r.actions.forEach((a, j) => {
        const row = el('div', 'inline'); row.style.margin = '6px 0 0 18px';
        const k = el('select'); for (const [v, lab] of Object.entries(KINDS)) { const o = el('option', null, lab); o.value = v; k.append(o); } k.value = a.kind; k.onchange = () => { a.kind = k.value; commit(); renderRules(); };
        row.append(k);
        const inp = (key, ph, w) => { const x = el('input'); x.type = 'text'; x.value = a[key] || ''; x.placeholder = ph; x.style.width = w || '160px'; x.oninput = () => { a[key] = x.value; commit(); }; row.append(x); };
        if (['set_header', 'set_cookie', 'set_param'].includes(a.kind)) { inp('name', 'Name'); inp('value', 'Value', '240px'); }
        if (a.kind === 'check_session') inp('check_regex', 'Regex that matches a valid session', '220px');
        if (a.kind === 'run_macro' || a.kind === 'check_session') {
          const ms = el('select'); ms.append(el('option', null, '(choose macro)')); for (const m of s().macros || []) { const o = el('option', null, m.name); o.value = m.id; ms.append(o); } ms.value = a.macro_id || '(choose macro)'; ms.onchange = () => { a.macro_id = ms.value; commit(); }; row.append(ms);
          const ex = el('button', 'btn small', `Extract (${a.extract.length})…`); ex.onclick = async () => {
            const v = await ask('Values to copy from the macro\'s last response', a.extract.map((e) => `${e.target} ${e.name} ${e.regex}`).join('\n'), { multiline: true, text: 'One per line: <header|cookie|param> <name> <regex with one capture group>. Example: param csrf name="csrf" value="([^"]+)"' });
            if (v == null) return; a.extract = v.split('\n').map((l) => l.trim().match(/^(header|cookie|param)\s+(\S+)\s+(.+)$/)).filter(Boolean).map((m) => ({ target: m[1], name: m[2], regex: m[3] })); commit(); renderRules();
          }; row.append(ex);
        }
        const x = el('button', 'mini', '×'); x.onclick = () => { r.actions.splice(j, 1); commit(); renderRules(); }; row.append(x);
        card.append(row);
      });
      const addA = el('button', 'btn small', 'Add action'); addA.style.margin = '6px 0 0 18px'; addA.onclick = () => { r.actions.push({ kind: 'use_jar', name: '', value: '', macro_id: '', check_regex: '', extract: [], update_jar: true }); commit(); renderRules(); };
      card.append(addA); rulesBox.append(card);
    });
    const add = el('button', 'btn', 'Add rule'); add.onclick = () => { rules.push({ enabled: true, description: 'New rule', tools: ['replay', 'fuzzer', 'scanner'], scope_only: false, actions: [{ kind: 'use_jar', name: '', value: '', macro_id: '', check_regex: '', extract: [], update_jar: true }] }); commit(); renderRules(); };
    rulesBox.append(add);
  };
  const renderMacros = () => {
    macBox.replaceChildren();
    const ms = s().macros || [];
    if (!ms.length) macBox.append(el('p', 'hint', 'No macros yet. Select requests in HTTP history, right-click › Create macro from selected…'));
    for (const m of ms) {
      const card = el('div', 'card'); card.style.marginBottom = '8px';
      const top = el('div', 'inline'); top.append(el('b', null, m.name), el('span', 'hint', `${m.requests.length} request(s)`), el('span', 'spacer'));
      const t = el('button', 'btn small', 'Test macro'); const out = el('pre'); out.style.cssText = 'font:12px var(--mono);white-space:pre-wrap;margin:6px 0 0;max-height:220px;overflow:auto';
      t.onclick = async () => { out.textContent = 'Running…'; try { const r = await api(`/api/macros/${m.id}/test`, { method: 'POST' }); out.textContent = r.map((x, i) => `${i + 1}. ${x.request.method} ${x.request.url}\n   → ${x.error ? 'error: ' + x.error : x.response.status + ' (' + x.response.body_size + ' bytes)'}${x.response ? '\n' + x.response.headers.filter(([k]) => /set-cookie/i.test(k)).map(([k, v]) => '   ' + k + ': ' + v).join('\n') : ''}`).join('\n'); } catch (e) { out.textContent = e.message; } };
      const d = el('button', 'btn small', 'Delete'); d.onclick = () => { saveSettings({ macros: ms.filter((x) => x.id !== m.id) }).then(() => { renderMacros(); renderRules(); }); };
      top.append(t, d); card.append(top);
      for (const r of m.requests) card.append(el('div', 'hint', `${r.method} ${r.url}`));
      card.append(out); macBox.append(card);
    }
  };
  const renderTrace = async () => {
    traceBox.replaceChildren(el('p', 'hint', 'The most recent requests changed by session rules, newest first.'));
    const rf = el('button', 'btn small', 'Refresh'); rf.onclick = renderTrace; traceBox.append(rf);
    try {
      const list = (await api('/api/session/trace')).slice(-50).reverse();
      const pre = el('pre'); pre.style.cssText = 'font:12px var(--mono);white-space:pre-wrap;max-height:260px;overflow:auto';
      pre.textContent = list.length ? list.map((t) => `${clock(t.ts)} [${t.tool}] ${t.url}\n  ${t.steps.join('\n  ')}`).join('\n\n') : 'Nothing traced yet.';
      traceBox.append(pre);
    } catch (e) {}
  };
  renderRules(); renderMacros(); renderTrace();

  // ---- network ----
  const dN = sect('network');
  dN.append(el('p', null, 'Send all upstream traffic through another proxy (for example a corporate proxy, or a second tool). Supports http://, https:// and socks5:// (with DNS through SOCKS use socks5h://). Credentials can go in the URL. Grouped Replay sends and WebSocket connections go direct.'));
  dN.append(text('Upstream proxy URL', 'upstream_proxy', { placeholder: 'http://user:pass@proxy.corp:3128', width: '420px' }));
  dN.append(el('h2', null, 'Platform authentication'), el('p', null, 'Credentials sent to matching hosts when a request has no Authorization header of its own. Digest answers the server\'s 401 challenge automatically. (NTLM and Kerberos are not supported.)'));
  const pt = el('table', 'rules'); dN.append(pt);
  const saveP = debounce((list) => saveSettings({ platform_auth: list }), 500);
  const renderP = () => {
    const list = JSON.parse(JSON.stringify(s().platform_auth || []));
    pt.replaceChildren(h('<tr><th>Enabled</th><th>Host (wildcards)</th><th>Type</th><th>Username</th><th>Password</th><th>Bearer token</th><th></th></tr>'));
    list.forEach((a, i) => {
      const tr = el('tr'); const td = (n) => { const c = el('td'); c.append(n); tr.append(c); return n; };
      const en = td(el('input')); en.type = 'checkbox'; en.checked = a.enabled; en.onchange = () => { a.enabled = en.checked; saveP(list); };
      const ho = td(el('input')); ho.type = 'text'; ho.value = a.host; ho.placeholder = '*.corp.example'; ho.oninput = () => { a.host = ho.value; saveP(list); };
      const ki = td(el('select')); for (const [v, l] of [['basic', 'Basic'], ['digest', 'Digest'], ['bearer', 'Bearer']]) { const o = el('option', null, l); o.value = v; ki.append(o); } ki.value = a.kind; ki.onchange = () => { a.kind = ki.value; saveP(list); };
      const us = td(el('input')); us.type = 'text'; us.value = a.username; us.oninput = () => { a.username = us.value; saveP(list); };
      const pw = td(el('input')); pw.type = 'password'; pw.value = a.password; pw.oninput = () => { a.password = pw.value; saveP(list); };
      const tk = td(el('input')); tk.type = 'password'; tk.value = a.token; tk.oninput = () => { a.token = tk.value; saveP(list); };
      const x = td(el('button', 'mini', '×')); x.onclick = () => { list.splice(i, 1); saveP(list); renderP(); };
      pt.append(tr);
    });
    const add = el('button', 'btn small', 'Add credentials'); add.onclick = () => { list.push({ enabled: true, host: '', kind: 'basic', username: '', password: '', token: '' }); saveP(list); SETTINGS.cur.platform_auth = list; renderP(); };
    const tr = el('tr'); const c = el('td'); c.colSpan = 7; c.append(add); tr.append(c); pt.append(tr);
  };
  renderP();
  dN.append(el('h2', null, 'Client TLS certificate'), el('p', null, 'For servers that require mutual TLS: a PEM file containing the client certificate and its private key (PKCS#8 or RSA). It is offered to every server that asks.'));
  dN.append(text('Certificate and key file', 'client_cert_file', { placeholder: '~/certs/client.pem', width: '420px' }));

  // ---- project ----
  const d5 = sect('project', h(`<div><p data-x="cur"></p>
    <div class="line"><input type="text" data-x="path" style="width:420px" placeholder="~/projects/acme.strobes.json"><button class="btn" data-x="save">Save project as</button><button class="btn" data-x="open">Open project</button></div>
    <p class="hint">A project file holds the history, WebSocket messages, site map, Organizer, Replay and Fuzzer tabs, scope and other project settings. Once saved, it is written automatically every few seconds while things change. Start with <code>--project &lt;file&gt;</code> to open one directly.</p></div>`));
  const curP = $('[data-x=cur]', d5);
  const showP = () => { curP.textContent = INFO.cur.project ? 'Current project: ' + INFO.cur.project : 'This is a temporary project: everything is kept in memory and lost when Strobes Proxy exits.'; };
  showP();
  $('[data-x=path]', d5).value = INFO.cur.project || '';
  $('[data-x=save]', d5).onclick = async () => { try { const r = await postJson('/api/project/save_as', { path: $('[data-x=path]', d5).value }); INFO.cur.project = r.path; showP(); bus.emit('project', r.path); toast('Project saved', true); } catch (e) { toast(e.message); } };
  $('[data-x=open]', d5).onclick = async () => { if (!confirm('Opening a project replaces everything currently loaded. Continue?')) return; try { const r = await postJson('/api/project/open', { path: $('[data-x=path]', d5).value }); INFO.cur.project = r.path; showP(); m.close(); } catch (e) { toast(e.message); } };

  // ---- OOB server ----
  const dO = sect('oob');
  dO.append(el('p', null, 'A self-hosted out-of-band interaction server. Payloads make a target contact this machine; the scanner uses them to find blind SSRF and similar issues, and you can insert them anywhere (right-click an editor › Insert OOB payload, or the Fuzzer\'s OOB payload type). Targets must be able to reach this machine on these ports. For DNS payloads, delegate a domain (NS record) to this machine and run the DNS listener on port 53.'));
  const portLine = (label, key) => { const line = el('div', 'line'); line.append(el('span', null, label)); const i = el('input'); i.type = 'number'; i.min = 0; i.max = 65535; i.value = s()[key] || 0; i.onchange = () => saveSettings({ [key]: Math.max(0, Math.min(65535, +i.value || 0)) }); line.append(i, el('span', 'hint', '0 = off')); return line; };
  dO.append(portLine('HTTP listener port', 'oob_http_port'), portLine('DNS listener port (UDP)', 'oob_dns_port'));
  dO.append(text('Delegated domain (optional)', 'oob_domain', { placeholder: 'oob.example.com' }));
  dO.append(text('Address targets use to reach this machine', 'oob_host', { placeholder: '192.168.1.20 (DNS A answers use this too)' }));

  // ---- display ----
  const d6 = sect('display', h(`<div><div class="line"><span>Theme</span><select data-x="theme"><option value="light">Light</option><option value="dark">Dark</option></select></div>
    <div class="line"><span>Message editor font size</span><select data-x="font"><option>11px</option><option>12px</option><option>12.5px</option><option>13px</option><option>14px</option><option>16px</option></select></div></div>`));
  $('[data-x=theme]', d6).value = document.documentElement.dataset.theme || 'light';
  $('[data-x=theme]', d6).onchange = (e) => setTheme(e.target.value);
  $('[data-x=font]', d6).value = store.get('edfont', '12.5px');
  $('[data-x=font]', d6).onchange = (e) => { store.set('edfont', e.target.value); document.documentElement.style.setProperty('--edfont', e.target.value); bus.emit('refit'); };

  // ---- hotkeys ----
  const d7 = sect('hotkeys');
  d7.append(el('p', null, 'Click a field and press the new key combination. Backspace clears it. Ctrl means Cmd on macOS as well. Browsers reserve a few combinations (such as Cmd+T and Cmd+W), which can\'t be used.'));
  const tbl = el('table', 'rules hk'); const hk = () => userKeys();
  const renderKeys = () => {
    tbl.replaceChildren(h('<tr><th>Action</th><th>Group</th><th>Hotkey</th><th></th></tr>'));
    const uses = {}; for (const a of ACTIONS) { const b = bindingOf(a); if (b) (uses[b] ||= []).push(a.title); }
    for (const a of ACTIONS.filter((x) => !x.hidden).sort((x, y) => (x.group || '').localeCompare(y.group || '') || x.title.localeCompare(y.title))) {
      const tr = el('tr'); tr.append(el('td', null, a.title), el('td', 'hint', a.group || ''));
      const td = el('td'); const i = el('input'); i.type = 'text'; i.readOnly = true; i.value = bindingOf(a); i.placeholder = '(none)';
      i.onkeydown = (e) => {
        e.preventDefault(); e.stopPropagation();
        const k = hk(); if (e.key === 'Backspace' || e.key === 'Delete') k[a.id] = ''; else { const c = comboOf(e); if (!c) return; k[a.id] = c; }
        store.set('hotkeys', k); renderKeys();
      };
      td.append(i); tr.append(td);
      const b = bindingOf(a); const conflict = b && uses[b].length > 1 ? 'Also: ' + uses[b].filter((t) => t !== a.title).join(', ') : '';
      const td2 = el('td', 'conf', conflict); tr.append(td2); tbl.append(tr);
    }
  };
  renderKeys();
  const reset = el('button', 'btn', 'Restore default hotkeys'); reset.onclick = () => { store.set('hotkeys', {}); renderKeys(); };
  d7.append(tbl, el('div', 'line')); d7.lastChild.append(reset);

  // ---- AI (Strobes) ----
  const dA = sect('ai', h(`<div><p>Explain this (right-click any message) and AI tasks (Replay › AI task…) run on <b>Strobes AI agents</b>, using the same sign-in as the Strobes CLI and the Strobes MCP server. The selected text, the request and its response are sent to your Strobes organization; tasks run in a Strobes workspace and use its AI credits.</p>
    <div class="card" style="padding:10px 12px;margin:8px 0"><div class="inline" style="flex-wrap:wrap;gap:8px"><b data-x="who">Checking…</b><span class="spacer"></span><button class="btn primary" data-x="login">Sign in to Strobes</button><button class="btn" data-x="refresh">Refresh</button></div>
    <div class="hint" data-x="detail" style="margin-top:6px"></div><div data-x="flow" style="display:none;margin-top:10px"></div></div>
    <div class="line"><span>Profile</span><select data-x="profile"></select><span class="hint">Which Strobes login to use (<code>strobes login --profile</code> creates more).</span></div>
    <div class="line"><span>Workspace</span><select data-x="ws" style="min-width:280px"></select><span class="hint">AI tasks and explanations run here.</span></div>
    <p class="hint">Agents run in Strobes, or on a <a href="https://github.com/strobes-co/strobes-bridge" target="_blank" rel="noopener">strobes-bridge</a> machine attached to the workspace (needed for targets only reachable from your network, such as localhost). Their requests don't pass through this proxy; findings they report are imported as issues.</p></div>`));
  const ax = (k) => $(`[data-x=${k}]`, dA);
  const fillSel = (sel, items, cur, blank) => { sel.replaceChildren(); if (blank) { const o = el('option', null, blank); o.value = ''; sel.append(o); } for (const [v, t] of items) { const o = el('option', null, t); o.value = v; sel.append(o); } if (cur && !items.some(([v]) => v === cur)) { const o = el('option', null, cur); o.value = cur; sel.append(o); } sel.value = cur || ''; };
  let catalogLoaded = false;
  async function aiState() {
    let i; try { i = await api('/api/ai'); } catch (e) { return; }
    const p = i.strobes || {};
    ax('who').textContent = i.configured ? `Signed in to ${p.url}` : 'Not signed in to Strobes';
    ax('detail').textContent = i.configured ? `${p.email ? p.email + ' · ' : ''}organization ${p.organization_id} · ${p.source === 'environment' ? 'from STROBES_* environment variables' : 'profile "' + p.profile + '" (' + i.config_path + ')'}` : 'Sign in with your browser, or run `strobes login` in a terminal.';
    ax('login').textContent = i.configured ? 'Sign in again' : 'Sign in to Strobes';
    ax('login').classList.toggle('primary', !i.configured);
    fillSel(ax('profile'), (i.profiles || []).map((n) => [n, n]), s().strobes_profile || '', 'Current Strobes login');
    if (i.configured && !catalogLoaded) loadCatalog(i);
    else if (!i.configured) fillSel(ax('ws'), [], '', 'Sign in first');
    return i;
  }
  async function loadCatalog(i) {
    try {
      const c = await api('/api/ai/catalog'); catalogLoaded = true;
      const def = i.strobes.default_workspace_id;
      fillSel(ax('ws'), c.workspaces.filter((w) => !/archived/i.test(w.status)).map((w) => [w.id, `${w.name}${/active/i.test(w.status) ? '' : ' (' + w.status.toLowerCase() + ')'}${w.id === def ? ' · default' : ''}`]), s().ai_workspace || '', def ? 'Default workspace' : 'Choose a workspace…');
    } catch (e) { ax('detail').textContent += ' · ' + e.message; }
  }
  ax('profile').onchange = async () => { catalogLoaded = false; await saveSettings({ strobes_profile: ax('profile').value, ai_workspace: '' }); aiState(); };
  ax('ws').onchange = () => saveSettings({ ai_workspace: ax('ws').value });
  ax('refresh').onclick = () => { catalogLoaded = false; aiState(); };
  ax('login').onclick = () => AI.signIn(() => { catalogLoaded = false; aiState(); });
  aiState();

  // ---- import / export ----
  const d8 = sect('backup', h(`<div><p>Save or load the proxy settings (scope, interception rules, match and replace, pass-through, response modification) as JSON.</p>
    <div class="line"><button class="btn" data-x="exp">Export settings</button><button class="btn" data-x="imp">Import settings…</button><button class="btn" data-x="def">Restore all defaults</button></div></div>`));
  $('[data-x=exp]', d8).onclick = () => downloadText('strobes-proxy-settings.json', JSON.stringify(s(), null, 2), 'application/json');
  $('[data-x=imp]', d8).onclick = () => { const i = el('input'); i.type = 'file'; i.accept = '.json'; i.onchange = async () => { try { await saveSettings(JSON.parse(await i.files[0].text())); toast('Settings imported', true); m.close(); } catch (e) { toast(e.message); } }; i.click(); };
  $('[data-x=def]', d8).onclick = async () => { if (!confirm('Restore all proxy settings to their defaults? Scope and match-and-replace rules will be reset.')) return; await postJson('/api/settings', {});const fresh = await api('/api/settings'); SETTINGS.cur = fresh; bus.emit('settings', fresh); m.close(); toast('Defaults restored', true); };

  search.oninput = () => {
    const qv = search.value.trim().toLowerCase();
    $$('.sect', body).forEach((d) => { d.style.display = !qv || d.textContent.toLowerCase().includes(qv) ? '' : 'none'; });
    for (const sec of SETTING_SECTIONS) navLinks[sec.id].style.display = $('#set-' + sec.id, body).style.display;
  };
  body.addEventListener('scroll', () => { const secs = $$('.sect', body).filter((d) => d.style.display !== 'none'); const top = body.scrollTop + 30; let curId = secs[0]?.id; for (const d of secs) if (d.offsetTop <= top) curId = d.id; if (curId) mark(curId.slice(4)); });
  setTimeout(() => { if (sectionId) { $('#set-' + sectionId, body)?.scrollIntoView({ block: 'start' }); mark(sectionId); } else mark(SETTING_SECTIONS[0].id); search.focus(); }, 0);
}

function setTheme(t) { document.documentElement.dataset.theme = t; store.set('theme', t); }
