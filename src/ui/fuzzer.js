'use strict';
// Fuzzer: payload positions, payload sets and processing, attack results.

const Fuzzer = (() => {
  const section = $('#fuzzer');
  const WORDLISTS = {
    'Usernames': 'admin\nadministrator\nroot\ntest\nuser\nguest\ninfo\nsupport\noperator\nmanager\nwebmaster\ndemo\nsysadmin\ndev\napi\nservice\nbackup\noracle\npostgres\nftp',
    'Passwords': 'password\n123456\n12345678\nqwerty\nadmin\nletmein\nwelcome\nPassword1\npassword123\n111111\nabc123\nchangeme\nroot\ntoor\nsecret\niloveyou\nmonkey\ndragon\nmaster\nP@ssw0rd',
    'Directories': 'admin\napi\nbackup\nbackups\n.git\n.env\nconfig\nlogin\nlogout\nupload\nuploads\nstatic\nassets\nold\ntest\ndev\ndebug\nconsole\nserver-status\nphpinfo.php\nwp-admin\n.well-known/security.txt\nrobots.txt\nsitemap.xml\nswagger.json\nopenapi.json\nv1\nv2\ngraphql\nactuator',
    'Fuzzing - quick': "'\n\"\n`\n<script>alert(1)</script>\n\"><svg onload=alert(1)>\n' OR '1'='1\n' OR 1=1-- -\n\" OR \"\"=\"\n1;SELECT SLEEP(5)\n{{7*7}}\n${7*7}\n<%= 7*7 %>\n../../../../etc/passwd\n..%2f..%2f..%2fetc%2fpasswd\n%00\n|id\n;id\n$(id)\n-1\n0\n99999999999999999999\nnull\ntrue\n[]\n{}\n%0d%0aSet-Cookie:x=1",
    'Numbers 0-99': Array.from({ length: 100 }, (_, i) => i).join('\n'),
  };
  const TYPES = { list: 'Simple list', numbers: 'Numbers', brute: 'Brute forcer', nulls: 'Null payloads', oob: 'OOB payloads', ext: 'Extension-generated', subst: 'Character substitution', casemod: 'Case modification', frob: 'Character frobber', bitflip: 'Bit flipper', usernames: 'Username generator', dates: 'Dates' };
  const RULES = { prefix: 'Add prefix', suffix: 'Add suffix', replace: 'Match / replace (regex)', case: 'Modify case', encode: 'Encode', decode: 'Decode', hash: 'Hash', skip: 'Skip if matches regex' };
  const ATTACKS = { sniper: 'Sniper: one set, one position at a time', battering_ram: 'Battering ram: one set, all positions at once', pitchfork: 'Pitchfork: one set per position, in lockstep', cluster_bomb: 'Cluster bomb: one set per position, all combinations' };
  const DEFAULT_GREP = 'error\nexception\nillegal\ninvalid\nfail\nstack\naccess\ndirectory\nfile\nnot found\nvarchar\nODBC\nSQL\nquotation\nsyntax\nORA-\n111111';
  const blankSet = () => ({ type: 'list', list: '', from: 1, to: 100, step: 1, digits: 0, chars: 'abcdefghijklmnopqrstuvwxyz0123456789', min: 1, max: 2, count: 10, base: 'password', subs: 'a=4\ne=3\ni=1\no=0\ns=5\nt=7', dfrom: '2024-01-01', dto: '2024-01-31', dstep: 1, dfmt: 'YYYY-MM-DD', rules: [] });
  const newTab = (id, template, target) => ({ id, name: String(id), target: target || 'https://example.com', template: template || 'GET /?q=§test§ HTTP/1.1\nHost: example.com\nUser-Agent: strobes-proxy\n\n',
    attackType: 'sniper', sets: [blankSet()], setIdx: 0, urlEncode: true, encodeChars: './\\=<>?+&*;:"{}|^`#', concurrency: 10, delay: 0,
    grepMatch: DEFAULT_GREP, grepExtract: '', grepPayloads: true, attackIds: [], view: 'setup' });

  section.append(h(`<div id="ftabs" class="tabs subtabs" style="height:30px"></div>`));
  section.append(h(`<div class="bar">
    <div class="tabs modes" data-a="views" style="border:1px solid var(--line);border-radius:4px"><button data-v="setup">Attack setup</button><button data-v="results">Results</button></div>
    <span class="hint" data-a="estimate"></span><div class="spacer"></div>
    <button class="btn primary" data-a="start">Start attack</button></div>`));
  const setupView = h(`<div class="fz">
    <div class="fz-left">
      <div class="bar"><span class="hint">Target:</span><input type="text" data-a="target" style="flex:1;min-width:160px" placeholder="https://host[:port]">
        <button class="btn" data-a="addpos" title="Wrap the selection in § markers">Add §</button><button class="btn" data-a="clearpos">Clear §</button><button class="btn" data-a="autopos" title="Mark parameter and cookie values">Auto §</button></div>
      <div class="row" data-a="edhost"></div>
    </div>
    <div class="fz-right">
      <h3>Attack type</h3><select data-a="atype" style="width:100%"></select>
      <h3>Payloads</h3>
      <div class="inline"><span>Payload set</span><select data-a="setidx"></select><span>Type</span><select data-a="ptype"></select><span class="hint" data-a="pcount"></span></div>
      <div data-a="pconf" style="margin-top:8px"></div>
      <h3>Payload processing</h3>
      <div class="plist" data-a="rules"></div>
      <div class="inline" style="margin-top:6px"><select data-a="rtype"></select><button class="btn" data-a="radd">Add rule</button></div>
      <h3>Payload encoding</h3>
      <label class="chk"><input type="checkbox" data-a="urlenc"> URL-encode these characters:</label>
      <input type="text" data-a="encchars" style="width:100%;margin-top:4px;font-family:var(--mono)">
      <h3>Resource pool</h3>
      <div class="inline"><span>Concurrent requests</span><input type="number" min="1" max="200" data-a="conc"><span>Delay between requests (ms)</span><input type="number" min="0" data-a="delay"></div>
      <h3>Grep - match</h3><p class="hint" style="margin:0 0 4px">Flag responses containing these strings (one per line, case-insensitive).</p>
      <textarea class="plain" rows="5" data-a="grepm"></textarea>
      <h3>Grep - extract</h3><p class="hint" style="margin:0 0 4px">One regex per line; the first capture group (or the whole match) becomes a column.</p>
      <textarea class="plain" rows="3" data-a="grepx" placeholder='&lt;title&gt;(.*?)&lt;/title&gt;'></textarea>
      <h3>Grep - payloads</h3><label class="chk"><input type="checkbox" data-a="grepp"> Flag responses that reflect the payload</label>
    </div></div>`);
  const resultsView = h(`<div class="col" style="flex:1">
    <div class="bar"><select data-a="attacksel"></select>
      <button class="btn" data-a="pause">Pause</button><button class="btn" data-a="stop">Stop</button>
      <span class="prog"><i></i></span><span class="hint" data-a="progress"></span>
      <input type="search" data-a="rfilter" placeholder="Filter payload, status, length…" style="width:220px">
      <div class="spacer"></div><button class="btn" data-a="csv">Save results (CSV)</button><button class="btn" data-a="del">Delete attack</button></div>
    <div class="col" data-a="rgrid" style="height:50%;flex:none"></div><div class="hsplit" data-a="rsplit"></div>
    <div class="row"><div class="row" data-a="rreq"></div><div class="row" data-a="rresp"></div></div></div>`);
  section.append(setupView, resultsView);
  const q = (a) => $(`[data-a=${a}]`, section);
  splitter(q('rsplit'), q('rgrid'), 'h', 'fuzz-results');
  for (const [k, v] of Object.entries(ATTACKS)) { const o = el('option', null, v); o.value = k; q('atype').append(o); }
  for (const [k, v] of Object.entries(TYPES)) { const o = el('option', null, v); o.value = k; q('ptype').append(o); }
  for (const [k, v] of Object.entries(RULES)) { const o = el('option', null, v); o.value = k; q('rtype').append(o); }
  const ED = new MessageEditor(q('edhost'), { title: 'Payload positions', id: 'fz', editable: true, positions: true, base: () => q('target').value.trim() });
  const ED_RREQ = new MessageEditor(q('rreq'), { title: 'Request', id: 'fz-req', flowId: () => selResult?.flow_id });
  const ED_RRESP = new MessageEditor(q('rresp'), { title: 'Response', id: 'fz-resp', flowId: () => selResult?.flow_id, request: () => selDetail?.request });

  let tabs = [], cur = null, seq = 1, selResult = null, selDetail = null;
  const ATTACK_DATA = new Map(); // id -> {attack, results}
  const curTab = () => tabs.find((t) => t.id === cur);
  const persist = debounce(() => {
    const data = { seq, cur, tabs };
    store.set('fuzzer', data); api('/api/ui/fuzzer', { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) }).catch(() => {});
  }, 500);

  // ---- tabs ----
  function renderTabs() {
    const bar = $('#ftabs'); bar.replaceChildren();
    for (const t of tabs) {
      const b = el('button', t.id === cur ? 'on' : null); b.append(el('span', null, t.name));
      const x = el('span', 'mini', '×'); x.style.marginLeft = '6px'; x.onclick = (e) => { e.stopPropagation(); closeTab(t.id); }; b.append(x);
      b.onclick = () => open(t.id); b.ondblclick = async () => { const n = await ask('Tab name', t.name); if (n) { t.name = n.slice(0, 40); renderTabs(); persist(); } };
      bar.append(b);
    }
    const add = el('button', null, '+'); add.title = 'New attack'; add.onclick = () => { readForm(); const t = newTab(seq++); tabs.push(t); open(t.id); }; bar.append(add);
  }
  function closeTab(id) { readForm(); const i = tabs.findIndex((t) => t.id === id); tabs.splice(i, 1); if (!tabs.length) tabs.push(newTab(seq++)); if (cur === id) cur = tabs[Math.max(0, i - 1)].id; open(cur); }
  function open(id) { cur = id; renderTabs(); fillForm(); persist(); }

  // ---- form ----
  function fillForm() {
    const t = curTab(); if (!t) return;
    q('target').value = t.target; ED.setText(t.template, 'request'); q('atype').value = t.attackType;
    q('urlenc').checked = t.urlEncode; q('encchars').value = t.encodeChars; q('conc').value = t.concurrency; q('delay').value = t.delay;
    q('grepm').value = t.grepMatch; q('grepx').value = t.grepExtract; q('grepp').checked = t.grepPayloads;
    syncSets(); renderSet(); showView(t.view || 'setup'); estimate();
  }
  function readForm() {
    const t = curTab(); if (!t) return;
    t.target = q('target').value.trim(); t.template = ED.current(); t.attackType = q('atype').value;
    t.urlEncode = q('urlenc').checked; t.encodeChars = q('encchars').value; t.concurrency = Math.max(1, +q('conc').value || 1); t.delay = Math.max(0, +q('delay').value || 0);
    t.grepMatch = q('grepm').value; t.grepExtract = q('grepx').value; t.grepPayloads = q('grepp').checked;
    const s = t.sets[t.setIdx]; if (s) $$('[data-p]', q('pconf')).forEach((i) => { s[i.dataset.p] = i.type === 'number' ? +i.value : i.value; });
    persist();
  }
  const positions = (text) => Math.floor((text.match(/§/g) || []).length / 2);
  const setsNeeded = (t) => (t.attackType === 'pitchfork' || t.attackType === 'cluster_bomb') ? Math.max(1, positions(ED.current())) : 1;
  function syncSets() {
    const t = curTab(); const n = setsNeeded(t);
    while (t.sets.length < n) t.sets.push(blankSet());
    if (t.setIdx >= n) t.setIdx = 0;
    const sel = q('setidx'); sel.replaceChildren(...Array.from({ length: n }, (_, i) => { const o = el('option', null, String(i + 1)); o.value = i; return o; })); sel.value = t.setIdx;
  }
  function renderSet() {
    const t = curTab(); const s = t.sets[t.setIdx]; q('ptype').value = s.type;
    const box = q('pconf'); box.replaceChildren();
    if (s.type === 'list') {
      const ta = el('textarea', 'plain'); ta.rows = 9; ta.dataset.p = 'list'; ta.value = s.list; ta.placeholder = 'One payload per line'; box.append(ta);
      const row = h(`<div class="inline" style="margin-top:6px"><button class="btn small" data-x="paste">Paste</button><button class="btn small" data-x="load">Load file…</button><button class="btn small" data-x="clear">Clear</button><select data-x="wl"><option value="">Add from list…</option></select></div>`);
      for (const k of Object.keys(WORDLISTS)) { const o = el('option', null, k); o.value = k; $('[data-x=wl]', row).append(o); }
      $('[data-x=paste]', row).onclick = async () => { try { ta.value += (ta.value && !ta.value.endsWith('\n') ? '\n' : '') + await navigator.clipboard.readText(); changed(); } catch (e) { toast('Clipboard is not available'); } };
      $('[data-x=load]', row).onclick = () => { const i = el('input'); i.type = 'file'; i.onchange = async () => { ta.value += (ta.value && !ta.value.endsWith('\n') ? '\n' : '') + (await i.files[0].text()).replace(/\r\n/g, '\n').replace(/\n$/, ''); changed(); }; i.click(); };
      $('[data-x=clear]', row).onclick = () => { ta.value = ''; changed(); };
      $('[data-x=wl]', row).onchange = (e) => { if (!e.target.value) return; ta.value += (ta.value && !ta.value.endsWith('\n') ? '\n' : '') + WORDLISTS[e.target.value]; e.target.value = ''; changed(); };
      box.append(row);
    } else if (s.type === 'numbers') {
      box.append(h(`<div class="inline"><span>From</span><input type="number" data-p="from"><span>To</span><input type="number" data-p="to"><span>Step</span><input type="number" data-p="step"><span>Min digits</span><input type="number" min="0" data-p="digits"></div>`));
    } else if (s.type === 'brute') {
      box.append(h(`<div><div class="field"><span>Character set</span><input type="text" data-p="chars" style="font-family:var(--mono)"></div><div class="inline"><span>Min length</span><input type="number" min="1" data-p="min"><span>Max length</span><input type="number" min="1" data-p="max"></div></div>`));
    } else if (s.type === 'ext') {
      const gens = (window.EXT_REG && window.EXT_REG.generators) || [];
      box.append(h(`<div><div class="inline"><span>Generator</span><select data-g></select><span>Count</span><input type="number" min="1" data-p="count"></div><p class="hint">Payload generators come from extensions (Extensions › Store › "Wordlist from traffic" is one).</p></div>`));
      const sel = $('[data-g]', box); for (const g of gens) { const o = el('option', null, g.name); o.value = g.name; sel.append(o); }
      if (!gens.length) sel.append(el('option', null, '(no generators installed)'));
      sel.value = s.generator || (gens[0] && gens[0].name) || ''; sel.onchange = () => { s.generator = sel.value; persist(); };
    } else if (s.type === 'oob') {
      box.append(h(`<div><div class="inline"><span>Generate</span><input type="number" min="1" data-p="count"><span>unique OOB payloads</span></div><div class="inline" style="margin-top:6px"><label class="chk"><input type="radio" name="oobf" value="url"> As URL (http://…)</label><label class="chk"><input type="radio" name="oobf" value="host"> As host name</label></div><p class="hint">Each request gets its own payload; interactions show up in the OOB Server tab.</p></div>`));
      $$('input[name=oobf]', box).forEach((r) => { r.checked = (s.oobFormat || 'url') === r.value; r.onchange = () => { s.oobFormat = r.value; persist(); }; });
    } else if (['subst', 'casemod', 'frob', 'bitflip'].includes(s.type)) {
      const what = { subst: 'Every combination of the substitutions below applied to the base word (password → p4ssw0rd…).', casemod: 'The base word in lower, UPPER, Capitalised, iNVERTED and alternating case.', frob: 'One payload per character, with that character\'s code incremented by one.', bitflip: 'One payload per bit of the base word, with that bit flipped.' }[s.type];
      box.append(h(`<div><div class="field"><span>Base word</span><input type="text" data-p="base" style="font-family:var(--mono)"></div>${s.type === 'subst' ? '<div class="field"><span>Substitutions (from=to, one per line)</span><textarea class="plain" rows="6" data-p="subs"></textarea></div>' : ''}<p class="hint">${what}</p></div>`));
    } else if (s.type === 'usernames') {
      box.append(h(`<div><div class="field"><span>Names (one "First Last" per line)</span><textarea class="plain" rows="7" data-p="list" placeholder="Jane Doe"></textarea></div><p class="hint">Each name gives common username forms: jane, jdoe, jane.doe, janed, doej, jane_doe, j.doe…</p></div>`));
    } else if (s.type === 'dates') {
      box.append(h(`<div><div class="inline"><span>From</span><input type="date" data-p="dfrom"><span>To</span><input type="date" data-p="dto"><span>Every</span><input type="number" min="1" data-p="dstep"><span>days</span></div><div class="inline" style="margin-top:6px"><span>Format</span><input type="text" data-p="dfmt" style="font-family:var(--mono);width:180px"><span class="hint">YYYY YY MM M DD D MMM</span></div></div>`));
    } else {
      box.append(h(`<div class="inline"><span>Generate</span><input type="number" min="1" data-p="count"><span>empty payloads (sends the base request this many times when there are no positions)</span></div>`));
    }
    $$('[data-p]', box).forEach((i) => { i.value = s[i.dataset.p]; i.oninput = changed; });
    renderRules();
    estimate();
  }
  function renderRules() {
    const t = curTab(); const s = t.sets[t.setIdx]; const box = q('rules'); box.replaceChildren();
    s.rules.forEach((r, i) => {
      const row = el('div'); const en = el('input'); en.type = 'checkbox'; en.checked = r.enabled; en.onchange = () => { r.enabled = en.checked; persist(); };
      row.append(en, el('span', 'd', describeRule(r)));
      const up = el('button', 'mini', '↑'), dn = el('button', 'mini', '↓'), x = el('button', 'mini', '×');
      up.onclick = () => { if (i > 0) { [s.rules[i - 1], s.rules[i]] = [s.rules[i], s.rules[i - 1]]; renderRules(); persist(); } };
      dn.onclick = () => { if (i < s.rules.length - 1) { [s.rules[i + 1], s.rules[i]] = [s.rules[i], s.rules[i + 1]]; renderRules(); persist(); } };
      x.onclick = () => { s.rules.splice(i, 1); renderRules(); persist(); };
      row.append(up, dn, x); box.append(row);
    });
    if (!s.rules.length) box.append(el('div', 'hint', 'No rules: payloads are used as-is.'));
  }
  const describeRule = (r) => ({
    prefix: `Add prefix: ${r.a}`, suffix: `Add suffix: ${r.a}`, replace: `Replace /${r.a}/ with ${r.b}`, case: `Case: ${r.a}`,
    encode: `Encode: ${r.a}`, decode: `Decode: ${r.a}`, hash: `Hash: ${r.a}`, skip: `Skip if matches /${r.a}/`,
  })[r.type];
  q('radd').onclick = async () => {
    const t = curTab(); const s = t.sets[t.setIdx]; const type = q('rtype').value; let a = '', b = '';
    if (type === 'prefix' || type === 'suffix') { a = await ask(RULES[type], ''); if (a == null) return; }
    else if (type === 'replace') { a = await ask('Match regex', ''); if (a == null) return; b = await ask('Replace with ($1 for groups)', ''); if (b == null) return; }
    else if (type === 'skip') { a = await ask('Skip payloads matching regex', ''); if (!a) return; }
    else {
      const opts = { case: ['upper', 'lower'], encode: ['URL (all characters)', 'URL (key characters)', 'Base64', 'HTML'], decode: ['URL', 'Base64', 'HTML'], hash: ['MD5', 'SHA-1', 'SHA-256', 'SHA-512'] }[type];
      a = await new Promise((res) => { const r = q('radd').getBoundingClientRect(); showMenu(r.left, r.bottom, opts.map((o) => ({ label: o, fn: () => res(o) }))); setTimeout(() => document.addEventListener('mousedown', () => setTimeout(() => res(null), 0), { once: true }), 0); });
      if (!a) return;
    }
    s.rules.push({ enabled: true, type, a, b }); renderRules(); persist();
  };

  // ---- payload generation ----
  const uniq = (a) => [...new Set(a)];
  const DERIVED = {
    subst(s) {
      const map = {}; for (const line of (s.subs || '').split('\n')) { const m = line.match(/^(.)=(.+)$/); if (m) (map[m[1].toLowerCase()] ||= []).push(m[2]); }
      let out = ['']; for (const ch of s.base || '') { const alts = [ch, ...(map[ch.toLowerCase()] || [])]; const next = []; for (const p of out) for (const a of alts) { next.push(p + a); if (next.length > MAX) throw new Error('Too many substitutions'); } out = next; }
      return uniq(out);
    },
    casemod(s) { const b = s.base || ''; const inv = [...b].map((c) => (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase())).join(''); const alt = [...b].map((c, i) => (i % 2 ? c.toLowerCase() : c.toUpperCase())).join('');
      return uniq([b, b.toLowerCase(), b.toUpperCase(), b.charAt(0).toUpperCase() + b.slice(1).toLowerCase(), inv, alt, alt.split('').map((c) => (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase())).join('')]); },
    frob(s) { const b = [...(s.base || '')]; return b.map((c, i) => { const n = [...b]; n[i] = String.fromCodePoint(c.codePointAt(0) + 1); return n.join(''); }); },
    bitflip(s) { const bytes = new TextEncoder().encode(s.base || ''); const out = []; for (let i = 0; i < bytes.length; i++) for (let bit = 0; bit < 8; bit++) { const c = bytes.slice(); c[i] ^= 1 << bit; out.push(String.fromCharCode(...c)); } return out; },
    usernames(s) {
      const out = [];
      for (const line of (s.list || '').split('\n')) {
        const parts = line.trim().toLowerCase().split(/\s+/).filter(Boolean); if (!parts.length) continue;
        const f = parts[0], l = parts[parts.length - 1];
        if (parts.length === 1) { out.push(f); continue; }
        out.push(f, l, f + l, f + '.' + l, f + '_' + l, f + '-' + l, f[0] + l, f[0] + '.' + l, f + l[0], l + f, l + '.' + f, l + f[0], l[0] + f, f[0] + l[0], f + '.' + l[0]);
      }
      return uniq(out);
    },
    dates(s) {
      const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      const a = new Date(s.dfrom + 'T00:00:00Z'), b = new Date(s.dto + 'T00:00:00Z'); if (isNaN(a) || isNaN(b)) return [];
      const step = Math.max(1, +s.dstep || 1), out = [];
      for (let d = a; d <= b && out.length <= MAX; d = new Date(d.getTime() + step * 864e5)) {
        const Y = d.getUTCFullYear(), M = d.getUTCMonth() + 1, D = d.getUTCDate();
        out.push((s.dfmt || 'YYYY-MM-DD').replace(/YYYY|YY|MMM|MM|M|DD|D/g, (t) => ({ YYYY: Y, YY: String(Y).slice(2), MMM: MON[M - 1], MM: String(M).padStart(2, '0'), M, DD: String(D).padStart(2, '0'), D })[t]));
      }
      return out;
    },
  };
  const MAX = 100000;
  function countSet(s) {
    if (s.type === 'list') return s.list ? s.list.split('\n').length : 0;
    if (s.type === 'numbers') return s.step ? Math.max(0, Math.floor((s.to - s.from) / s.step) + 1) : 0;
    if (s.type === 'brute') { let n = 0; const c = [...new Set(s.chars)].length; for (let l = s.min; l <= s.max; l++) n += c ** l; return n; }
    if (DERIVED[s.type]) { try { return DERIVED[s.type](s).length; } catch (e) { return 0; } }
    return s.count || 0;
  }
  function rawSet(s) {
    if (countSet(s) > MAX) throw new Error(`Payload set has ${countSet(s).toLocaleString()} payloads; the limit is ${MAX.toLocaleString()}`);
    if (s.type === 'list') return s.list ? s.list.split('\n') : [];
    if (s.type === 'numbers') { const out = []; for (let i = 0, v = s.from; i < MAX && (s.step > 0 ? v <= s.to : v >= s.to); i++, v += s.step) out.push(String(Math.round(v * 1e9) / 1e9).padStart(s.digits || 0, '0')); return out; }
    if (s.type === 'brute') {
      const cs = [...new Set(s.chars)], out = [];
      for (let l = s.min; l <= s.max; l++) { const idx = new Array(l).fill(0); for (;;) { out.push(idx.map((i) => cs[i]).join('')); let k = l - 1; while (k >= 0 && ++idx[k] === cs.length) idx[k--] = 0; if (k < 0) break; } }
      return out;
    }
    if (DERIVED[s.type]) return DERIVED[s.type](s);
    return new Array(s.count || 0).fill('');
  }
  async function processSet(s, t) {
    let list;
    if (s.type === 'oob') list = (await postJson('/api/oob/payload', { count: s.count || 1, owner: 'fuzzer' })).map((p) => (s.oobFormat === 'host' ? p.payload : p.url));
    else if (s.type === 'ext') {
      const g = ((window.EXT_REG && window.EXT_REG.generators) || []).find((x) => x.name === (s.generator || ''));
      if (!g) throw new Error('Choose an extension payload generator (install one from Extensions › Store)');
      list = (await g.fn(s.count || 100)).map(String);
    } else list = rawSet(s);
    for (const r of s.rules.filter((x) => x.enabled)) {
      if (r.type === 'skip') { const re = new RegExp(r.a); list = list.filter((p) => !re.test(p)); continue; }
      const out = [];
      for (const p of list) {
        let v = p;
        if (r.type === 'prefix') v = r.a + v;
        else if (r.type === 'suffix') v = v + r.a;
        else if (r.type === 'replace') v = v.replace(new RegExp(r.a, 'g'), r.b);
        else if (r.type === 'case') v = r.a === 'upper' ? v.toUpperCase() : v.toLowerCase();
        else if (r.type === 'encode') v = r.a.startsWith('URL (all') ? CODEC.urlAll(v) : r.a.startsWith('URL') ? CODEC.urlKey(v) : r.a === 'Base64' ? CODEC.b64Enc(v) : CODEC.htmlKey(v);
        else if (r.type === 'decode') v = r.a === 'URL' ? CODEC.urlDec(v) : r.a === 'Base64' ? CODEC.b64Dec(v) : CODEC.htmlDec(v);
        else if (r.type === 'hash') v = hexOf(await hashBytes(r.a, TE.encode(v)));
        out.push(v);
      }
      list = out;
    }
    if (t.urlEncode && t.encodeChars) {
      const chars = new Set(t.encodeChars);
      list = list.map((p) => [...p].map((c) => chars.has(c) ? [...TE.encode(c)].map((b) => '%' + b.toString(16).toUpperCase().padStart(2, '0')).join('') : c).join(''));
    }
    return list;
  }
  function estimate() {
    const t = curTab(); if (!t) return;
    const n = positions(ED.current()); const counts = t.sets.slice(0, setsNeeded(t)).map(countSet);
    q('pcount').textContent = `${countSet(t.sets[t.setIdx]).toLocaleString()} payloads`;
    let total;
    if (n === 0) total = counts[0];
    else if (t.attackType === 'sniper') total = n * counts[0];
    else if (t.attackType === 'battering_ram') total = counts[0];
    else if (t.attackType === 'pitchfork') total = Math.min(...counts);
    else total = counts.reduce((a, b) => a * b, 1);
    q('estimate').textContent = `${n} position${n === 1 ? '' : 's'} · ${total.toLocaleString()} request${total === 1 ? '' : 's'}${total > MAX ? ' (over the 100,000 limit)' : ''}`;
  }
  function changed() { readForm(); estimate(); }

  // ---- positions ----
  q('addpos').onclick = () => {
    const ta = ED.ta, a = ta.selectionStart, b = ta.selectionEnd; ta.focus();
    if (a === b) document.execCommand('insertText', false, '§');
    else { const sel = ta.value.slice(a, b); document.execCommand('insertText', false, '§' + sel + '§'); }
  };
  q('clearpos').onclick = () => ED.replaceAll(ED.current().replace(/§/g, ''));
  q('autopos').onclick = () => {
    let text = ED.current().replace(/§/g, '').replace(/\r\n/g, '\n');
    const [head, body] = splitHead(text);
    const lines = head.split('\n');
    lines[0] = lines[0].replace(/([?&][^=&\s#]*=)([^&\s#]*)/g, '$1§$2§');
    for (let i = 1; i < lines.length; i++) if (/^cookie:/i.test(lines[i])) lines[i] = lines[i].replace(/(\b[^=;\s]+=)([^;]*)/g, '$1§$2§');
    let b = body || '';
    const ct = (head.match(/^content-type:(.*)$/im) || [])[1] || '';
    if (/json/i.test(ct) || /^\s*[{[]/.test(b)) b = b.replace(/("(?:\\.|[^"\\])*"\s*:\s*")((?:\\.|[^"\\])*)(")/g, '$1§$2§$3').replace(/("(?:\\.|[^"\\])*"\s*:\s*)(-?\d+(?:\.\d+)?|true|false|null)/g, '$1§$2§');
    else if (b && !/multipart/i.test(ct)) b = b.replace(/(^|&)([^=&]*=)([^&]*)/g, '$1$2§$3§');
    ED.replaceAll(lines.join('\n') + (body == null ? '' : '\n\n' + b));
  };
  ED.onchange = debounce(() => { const t = curTab(); if (!t) return; t.template = ED.current(); syncSets(); estimate(); persist(); }, 200);
  q('target').oninput = changed; q('atype').onchange = () => { readForm(); syncSets(); renderSet(); };
  q('setidx').onchange = () => { readForm(); curTab().setIdx = +q('setidx').value; renderSet(); };
  q('ptype').onchange = () => { readForm(); const t = curTab(); t.sets[t.setIdx].type = q('ptype').value; renderSet(); persist(); };
  for (const a of ['urlenc', 'encchars', 'conc', 'delay', 'grepm', 'grepx', 'grepp']) q(a).addEventListener(q(a).type === 'checkbox' ? 'change' : 'input', changed);

  // ---- views ----
  function showView(v) {
    const t = curTab(); if (t) t.view = v;
    $$('[data-v]', section).forEach((b) => b.classList.toggle('on', b.dataset.v === v));
    setupView.style.display = v === 'setup' ? '' : 'none'; resultsView.style.display = v === 'results' ? '' : 'none';
    q('start').style.display = v === 'setup' ? '' : 'none';
    if (v === 'results') renderAttackSelect();
    bus.emit('refit');
  }
  $$('[data-v]', section).forEach((b) => b.onclick = () => { showView(b.dataset.v); persist(); });

  // ---- start ----
  async function start() {
    readForm(); const t = curTab();
    try {
      const n = positions(t.template);
      const sets = [];
      for (let i = 0; i < Math.max(1, setsNeeded(t)); i++) sets.push(await processSet(t.sets[i], t));
      if (!sets[0].length) return toast('Payload set 1 is empty');
      const spec = {
        name: `${t.name}: ${ATTACKS[t.attackType].split(':')[0]} on ${t.target.replace(/^https?:\/\//, '')}`,
        base: t.target, template: t.template, attack_type: n === 0 ? 'sniper' : t.attackType, payload_sets: sets,
        concurrency: t.concurrency, delay_ms: t.delay,
        grep_match: t.grepMatch.split('\n').map((x) => x.trim()).filter(Boolean),
        grep_extract: t.grepExtract.split('\n').map((x) => x.trim()).filter(Boolean), grep_payloads: t.grepPayloads,
      };
      const r = await postJson('/api/attacks', spec);
      t.attackIds.push(r.id); t.viewAttack = r.id; persist();
      ATTACK_DATA.set(r.id, { attack: null, results: [] });
      showView('results'); loadAttack(r.id);
    } catch (e) { toast(e.message); }
  }
  q('start').onclick = start;

  // ---- results ----
  let rgrid = null, gridFor = null;
  function renderAttackSelect() {
    const t = curTab(); const sel = q('attacksel'); sel.replaceChildren();
    const ids = t.attackIds.filter((id) => ATTACK_DATA.has(id));
    for (const id of ids.slice().reverse()) { const d = ATTACK_DATA.get(id); const o = el('option', null, d.attack ? d.attack.name : `Attack ${id}`); o.value = id; sel.append(o); }
    if (!ids.length) { const o = el('option', null, 'No attacks yet'); sel.append(o); }
    if (!ids.includes(t.viewAttack)) t.viewAttack = ids[ids.length - 1];
    if (t.viewAttack != null) sel.value = t.viewAttack;
    buildGrid(); paintResults();
  }
  q('attacksel').onchange = () => { curTab().viewAttack = +q('attacksel').value; persist(); buildGrid(); paintResults(); };
  function buildGrid() {
    const id = curTab().viewAttack; const d = ATTACK_DATA.get(id);
    const key = id + ':' + JSON.stringify(d?.attack ? [d.attack.grep_match, d.attack.grep_extract] : []);
    if (gridFor === key && rgrid) return;
    gridFor = key; q('rgrid').replaceChildren();
    const a = d?.attack || { grep_match: [], grep_extract: [] };
    const cols = [
      { k: 'n', t: 'Request', w: '70px', get: (r) => r.n },
      { k: 'pos', t: 'Position', w: '70px', get: (r) => r.position ?? '' },
      { k: 'payload', t: 'Payload', w: '', get: (r) => r.payloads.join(' | ') },
      { k: 'status', t: 'Status code', w: '88px', get: (r) => r.status ?? '', cls: (r) => r.status ? 's' + String(r.status)[0] : '', sort: (r) => r.status ?? 0 },
      { k: 'time', t: 'Response received', w: '120px', get: (r) => r.time_ms, cls: () => 'r' },
      { k: 'error', t: 'Error', w: '60px', get: (r) => r.error ? '✓' : '', cls: () => 'c serr', title: (r) => r.error || '' },
      { k: 'length', t: 'Length', w: '76px', get: (r) => r.length ?? '', cls: () => 'r', sort: (r) => r.length ?? -1 },
      ...a.grep_match.map((g, i) => ({ k: 'g' + i, t: g, w: '74px', get: (r) => r.grep[i] ? '✓' : '', cls: () => 'c' })),
      ...a.grep_extract.map((g, i) => ({ k: 'x' + i, t: g, w: '160px', get: (r) => r.extract[i] || '' })),
      { k: 'refl', t: 'Reflected', w: '76px', get: (r) => r.reflected ? '✓' : '', cls: () => 'c' },
    ];
    rgrid = new Grid(q('rgrid'), {
      id: 'fuzz-results', key: (r) => r.n, sortKey: 'n', columns: cols, stickBottom: false, empty: 'Results appear here as the attack runs.',
      onSelect: (r) => showResult(r),
      onContext: (e, rows) => {
        const ids = rows.map((r) => r.flow_id).filter((x) => x != null);
        showMenu(e.clientX, e.clientY, flowMenu(ids));
      },
      copyText: (r) => r.payloads.join('\t'),
    });
  }
  const paintResults = throttle(() => {
    const t = curTab(); const d = ATTACK_DATA.get(t?.viewAttack);
    if (!d || !rgrid) { if (rgrid) rgrid.setRows([]); q('progress').textContent = ''; $('.prog i', section).style.width = '0'; return; }
    const f = q('rfilter').value.trim().toLowerCase();
    rgrid.setRows(f ? d.results.filter((r) => `${r.payloads.join(' ')} ${r.status ?? ''} ${r.length ?? ''} ${r.extract.join(' ')} ${r.error || ''}`.toLowerCase().includes(f)) : d.results);
    const a = d.attack;
    if (a) {
      q('progress').textContent = `${a.state === 'running' ? 'Running' : a.state[0].toUpperCase() + a.state.slice(1)}: ${a.done.toLocaleString()} of ${a.total.toLocaleString()}${a.errors ? ` · ${a.errors} errors` : ''}`;
      $('.prog i', section).style.width = (a.total ? (100 * a.done / a.total) : 0) + '%';
      q('pause').textContent = a.state === 'paused' ? 'Resume' : 'Pause';
      q('pause').disabled = q('stop').disabled = !(a.state === 'running' || a.state === 'paused');
    }
  }, 250);
  q('rfilter').oninput = paintResults;
  async function showResult(r) {
    selResult = r; selDetail = null;
    if (r.flow_id == null) { ED_RREQ.set(null, r.error || ''); ED_RRESP.set(null, ''); return; }
    try {
      const d = await flowDetail(r.flow_id); if (selResult !== r) return; selDetail = d;
      ED_RREQ.set(d.request);
      if (d.response) ED_RRESP.set(d.response); else ED_RRESP.set(null, 'Error: ' + (d.summary.error || r.error || 'no response'));
      ED_RRESP.info.textContent = d.response ? `${d.response.body_size.toLocaleString()} bytes | ${r.time_ms} millis` : '';
    } catch (e) { ED_RREQ.set(null, 'This request is no longer in memory (the history keeps the most recent 20,000 items).'); ED_RRESP.set(null, ''); }
  }
  async function loadAttack(id) {
    try { const d = await api('/api/attacks/' + id); ATTACK_DATA.set(id, { attack: d.attack, results: d.results }); renderAttackSelect(); } catch (e) {}
  }
  q('pause').onclick = () => { const id = curTab().viewAttack; const a = ATTACK_DATA.get(id)?.attack; if (a) api(`/api/attacks/${id}/${a.state === 'paused' ? 'resume' : 'pause'}`, { method: 'POST' }).catch((e) => toast(e.message)); };
  q('stop').onclick = () => { const id = curTab().viewAttack; api(`/api/attacks/${id}/stop`, { method: 'POST' }).catch((e) => toast(e.message)); };
  q('del').onclick = () => { const t = curTab(); const id = t.viewAttack; if (id == null) return; api('/api/attacks/' + id, { method: 'DELETE' }).catch(() => {}); ATTACK_DATA.delete(id); t.attackIds = t.attackIds.filter((x) => x !== id); t.viewAttack = null; persist(); renderAttackSelect(); };
  q('csv').onclick = () => { if (rgrid) downloadText('fuzzer-results.csv', rgrid.toCsv(), 'text/csv'); };
  bus.on('attack', (a) => {
    const d = ATTACK_DATA.get(a.id) || { attack: null, results: [] }; const isNew = !d.attack; d.attack = a; ATTACK_DATA.set(a.id, d);
    if (isNew && curTab()?.attackIds.includes(a.id)) renderAttackSelect();
    if (curTab()?.viewAttack === a.id) { if (isNew) buildGrid(); paintResults(); }
  });
  bus.on('attack_result', ({ attack, result }) => {
    let d = ATTACK_DATA.get(attack); if (!d) { d = { attack: null, results: [] }; ATTACK_DATA.set(attack, d); }
    d.results.push(result); if (d.attack) d.attack.done = Math.max(d.attack.done, d.results.length);
    if (curTab()?.viewAttack === attack) paintResults();
  });
  async function loadAttacks() {
    try {
      const list = await api('/api/attacks');
      for (const a of list) { const d = await api('/api/attacks/' + a.id); ATTACK_DATA.set(a.id, { attack: d.attack, results: d.results }); }
      if (curTab()?.view === 'results') renderAttackSelect();
    } catch (e) {}
  }

  // ---- send to ----
  function sendTo(req) {
    if (!req) return toast('There is no request here to send');
    readForm();
    const t = newTab(seq++, toRaw(req), splitUrl(req.url).origin); tabs.push(t);
    open(t.id); q('autopos').click();
    if (!isMain('fuzzer')) { flashTab('fuzzer'); toast(`Sent to Fuzzer (tab ${t.name})`, true); }
  }
  SEND.fuzzer = sendTo;
  // Create a tab from a ready template and optionally start it (content discovery).
  function quick(o) {
    readForm();
    const t = newTab(seq++, o.template, o.target); t.name = String(t.id);
    t.sets[0].list = WORDLISTS[o.list] || o.list; t.urlEncode = false; t.grepMatch = ''; t.grepPayloads = false;
    tabs.push(t); open(t.id); showMain('fuzzer');
    if (o.start) start();
  }
  function restore(s) {
    if (s && s.tabs && s.tabs.length) {
      seq = s.seq || 1;
      tabs = s.tabs.map((t) => Object.assign(newTab(t.id), t, { attackIds: t.attackIds || [] }));
      cur = tabs.some((t) => t.id === s.cur) ? s.cur : tabs[0].id;
    } else { tabs = [newTab(seq++)]; cur = tabs[0].id; }
    renderTabs(); fillForm();
  }
  restore(store.get('fuzzer', null));
  async function loadFromProject() { try { const s = await api('/api/ui/fuzzer'); if (s && s.tabs) restore(s); } catch (e) {} await loadAttacks(); }
  action('fuzzer.start', 'Start attack', '', start, { when: () => isMain('fuzzer'), group: 'Fuzzer' });
  action('fuzzer.new', 'New attack setup', '', () => { showMain('fuzzer'); $('#ftabs button:last-child').click(); }, { group: 'Fuzzer' });
  window.ACTIVE_GRID_FUZZ = () => (isMain('fuzzer') && curTab()?.view === 'results' ? rgrid : null);
  return { sendTo, quick, loadFromProject, attacks: ATTACK_DATA, derived: DERIVED };
})();
