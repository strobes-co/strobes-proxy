'use strict';
// Engagement tools: search, find comments / scripts / references, analyze
// target, discover content and CSRF PoC generation.

(() => {
  // Fetch details for many flows with limited concurrency.
  async function details(ids, max = 400) {
    const out = []; const list = ids.slice(0, max); let i = 0;
    const worker = async () => { while (i < list.length) { const id = list[i++]; try { out.push(await flowDetail(id)); } catch (e) {} } };
    await Promise.all(Array.from({ length: 8 }, worker));
    return out.sort((a, b) => a.summary.id - b.summary.id);
  }
  const body = (m) => (m && m.body_text) || '';
  // Show results in a modal table; double-click a row to open its item.
  function results(title, columns, rows, opts = {}) {
    const box = el('div', 'col'); box.style.height = '62vh';
    if (opts.head) box.append(opts.head);
    const gbox = el('div', 'col'); gbox.style.flex = '1'; box.append(gbox);
    rows.forEach((r, i) => { r._k = i; });
    const g = new Grid(gbox, {
      id: 'eng-' + title.replace(/\W+/g, ''), key: (r) => r._k, sortKey: columns[0].k, columns, stickBottom: false, empty: opts.empty || 'Nothing found.',
      onOpen: (r) => { if (r.flow) { m.close(); bus.emit('goto-flow', r.flow); } },
      onContext: (e, sel) => showMenu(e.clientX, e.clientY, [
        { label: 'Copy', fn: () => copyText(sel.map((r) => columns.map((c) => c.get(r)).join('\t')).join('\n'), 'Rows') },
        { label: 'Show item in HTTP history', disabled: sel.length !== 1 || !sel[0].flow, fn: () => { m.close(); bus.emit('goto-flow', sel[0].flow); } },
      ]),
      copyText: (r) => columns.map((c) => c.get(r)).join('\t'),
    });
    const m = modal(`${title} (${rows.length})`, box, [{ label: 'Export CSV', fn: () => { downloadText(title.toLowerCase().replace(/\W+/g, '-') + '.csv', g.toCsv(), 'text/csv'); return false; } }, { label: 'Close', primary: true }], { wide: true });
    setTimeout(() => g.setRows(rows), 0);
    return { grid: g, modal: m };
  }
  const urlCol = { k: 'url', t: 'URL', w: '38%', get: (r) => r.url, title: (r) => r.url };

  // ---------------- search ----------------
  ENGAGE.search = () => {
    const head = h(`<div class="bar"><input type="text" placeholder="Search requests and responses…" style="flex:1"><label class="chk"><input type="checkbox" data-x="re"> Regex</label><label class="chk"><input type="checkbox" data-x="cs"> Case sensitive</label><label class="chk"><input type="checkbox" data-x="scope"> In-scope only</label><button class="btn primary">Search</button></div>`);
    const r = results('Search', [{ k: 'id', t: '#', w: '60px', get: (x) => x.flow }, { k: 'tool', t: 'Tool', w: '70px', get: (x) => x.tool }, { k: 'method', t: 'Method', w: '70px', get: (x) => x.method }, urlCol, { k: 'status', t: 'Status', w: '70px', get: (x) => x.status ?? '' }, { k: 'len', t: 'Length', w: '80px', get: (x) => x.len ?? '' }], [], { head, empty: 'Enter a term and press Search.' });
    const input = $('input[type=text]', head);
    const go = async () => {
      try {
        const ids = await postJson('/api/search', { term: input.value, regex: $('[data-x=re]', head).checked, case: $('[data-x=cs]', head).checked });
        const rows = ids.map((id) => FLOWS.get(id)).filter((f) => f && (!$('[data-x=scope]', head).checked || f.in_scope))
          .map((f, i) => ({ _k: i, flow: f.id, tool: TOOL_NAMES[f.tag] || f.tag, method: f.method, url: f.url, status: f.status, len: f.resp_size }));
        r.grid.setRows(rows); r.modal.head.firstChild.textContent = `Search (${rows.length})`;
      } catch (e) { toast(e.message); }
    };
    $('button', head).onclick = go; input.onkeydown = (e) => { if (e.key === 'Enter') go(); };
    setTimeout(() => input.focus(), 0);
  };

  // ---------------- comments & scripts ----------------
  ENGAGE.comments = async (ids) => {
    toast('Searching for comments…', true);
    const rows = [];
    for (const d of await details(ids)) {
      const b = body(d.response); if (!b) continue;
      const ct = hdr(d.response, 'content-type');
      for (const m of b.matchAll(/<!--([\s\S]*?)-->/g)) rows.push({ flow: d.summary.id, url: d.summary.url, kind: 'HTML', text: m[1].trim().slice(0, 500) });
      if (/javascript|ecmascript/.test(ct) || /\.m?js(\?|$)/.test(d.summary.path)) {
        for (const m of b.matchAll(/\/\*([\s\S]*?)\*\/|(?:^|[^:\\'"])\/\/([^\n]{3,})/g)) rows.push({ flow: d.summary.id, url: d.summary.url, kind: 'Script', text: (m[1] || m[2] || '').trim().slice(0, 500) });
      }
    }
    results('Comments', [urlCol, { k: 'kind', t: 'Type', w: '70px', get: (r) => r.kind }, { k: 'text', t: 'Comment', w: '', get: (r) => r.text, title: (r) => r.text }], rows.filter((r) => r.text));
  };
  ENGAGE.scripts = async (ids) => {
    toast('Searching for scripts…', true);
    const rows = [];
    for (const d of await details(ids)) {
      const b = body(d.response); if (!b || !/html/.test(hdr(d.response, 'content-type'))) continue;
      for (const m of b.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
        const src = (m[1].match(/\bsrc\s*=\s*["']?([^"'\s>]+)/i) || [])[1];
        let abs = src; try { if (src) abs = new URL(src, d.summary.url).href; } catch (e) {}
        rows.push({ flow: d.summary.id, url: d.summary.url, kind: src ? 'External' : 'Inline', script: src ? abs : m[2].trim().replace(/\s+/g, ' ').slice(0, 300), size: src ? '' : m[2].length });
      }
    }
    results('Scripts', [urlCol, { k: 'kind', t: 'Type', w: '80px', get: (r) => r.kind }, { k: 'script', t: 'Script', w: '', get: (r) => r.script, title: (r) => r.script }, { k: 'size', t: 'Inline size', w: '90px', get: (r) => r.size }], rows);
  };
  ENGAGE.references = async (ids) => {
    const rows = [];
    for (const id of ids.slice(0, 20)) {
      const f = FLOWS.get(id); if (!f) continue;
      const path = f.path.split('?')[0]; if (path === '/' ) continue;
      const hits = await postJson('/api/search', { term: path, regex: false, case: true });
      for (const hid of hits) { const g = FLOWS.get(hid); if (g && hid !== id) rows.push({ flow: hid, url: g.url, target: f.url, status: g.status }); }
    }
    results('References', [{ k: 'target', t: 'Referenced URL', w: '35%', get: (r) => r.target }, Object.assign({}, urlCol, { t: 'Found in' }), { k: 'status', t: 'Status', w: '70px', get: (r) => r.status ?? '' }], rows);
  };

  // ---------------- analyze target ----------------
  ENGAGE.analyze = async (ids) => {
    const hosts = new Set(ids.map((id) => FLOWS.get(id) && splitUrl(FLOWS.get(id).url).origin));
    const flows = [...FLOWS.values()].filter((f) => hosts.has(splitUrl(f.url).origin) && f.tag !== 'fuzzer');
    toast(`Analyzing ${flows.length} items…`, true);
    const urls = new Map(), params = new Map();
    const addParam = (name, where, url, value) => {
      const k = name + '|' + where; const p = params.get(k) || { name, where, count: 0, urls: new Set(), values: new Set() };
      p.count++; p.urls.add(url); if (p.values.size < 20) p.values.add(value); params.set(k, p);
    };
    for (const d of await details(flows.map((f) => f.id), 1500)) {
      const u = d.summary.url.split('?')[0]; const e = urls.get(u) || { url: u, methods: new Set(), dynamic: false, count: 0, flow: d.summary.id }; e.count++; e.methods.add(d.request.method);
      const q = d.summary.path.indexOf('?');
      if (q >= 0) for (const [k, v] of pairs(d.summary.path.slice(q + 1), '&')) { e.dynamic = true; addParam(safeDecode(k), 'URL', u, safeDecode(v)); }
      if (/x-www-form-urlencoded/.test(hdr(d.request, 'content-type'))) for (const [k, v] of pairs(body(d.request), '&')) { e.dynamic = true; addParam(safeDecode(k), 'Body', u, safeDecode(v)); }
      else if (/json/.test(hdr(d.request, 'content-type'))) { try { for (const [k, v] of flattenJson(JSON.parse(body(d.request)), '', [])) { e.dynamic = true; addParam(k, 'JSON', u, v); } } catch (x) {} }
      for (const [k, v] of pairs(hdr(d.request, 'cookie'), ';')) addParam(k, 'Cookie', u, v);
      urls.set(u, e);
    }
    const list = [...urls.values()];
    const head = h(`<div class="bar"><b></b><span class="spacer"></span><div class="tabs modes" style="border:1px solid var(--line);border-radius:4px"><button data-v="dyn" class="on">Dynamic URLs</button><button data-v="static">Static URLs</button><button data-v="params">Parameters</button></div></div>`);
    $('b', head).textContent = `${hosts.size} host(s): ${list.filter((x) => x.dynamic).length} dynamic URLs, ${list.filter((x) => !x.dynamic).length} static URLs, ${params.size} parameters`;
    const cols = [{ k: 'a', t: 'Item', w: '45%', get: (r) => r.a, title: (r) => r.a }, { k: 'b', t: 'Detail', w: '', get: (r) => r.b, title: (r) => r.b }, { k: 'c', t: 'Count', w: '80px', get: (r) => r.c }];
    const views = {
      dyn: list.filter((x) => x.dynamic).map((x) => ({ a: x.url, b: [...x.methods].join(', '), c: x.count, flow: x.flow })),
      static: list.filter((x) => !x.dynamic).map((x) => ({ a: x.url, b: [...x.methods].join(', '), c: x.count, flow: x.flow })),
      params: [...params.values()].map((p) => ({ a: `${p.name} (${p.where})`, b: [...p.values].join(', ').slice(0, 300), c: p.count })),
    };
    const r = results('Target analysis', cols, views.dyn, { head });
    $$('[data-v]', head).forEach((b) => b.onclick = () => { $$('[data-v]', head).forEach((x) => x.classList.toggle('on', x === b)); views[b.dataset.v].forEach((x, i) => x._k = i); r.grid.setRows(views[b.dataset.v]); });
  };

  // ---------------- discover content ----------------
  ENGAGE.discover = (req) => {
    if (!req) return;
    const { origin, path } = splitUrl(req.url);
    const dir = path.split('?')[0].replace(/[^/]*$/, '');
    const keep = req.headers.filter(([k]) => !/^(content-length|content-type)$/i.test(k)).map(([k, v]) => `${k}: ${v}`).join('\n');
    Fuzzer.quick({ name: 'Discover ' + dir, target: origin, template: `GET ${dir}§x§ HTTP/1.1\n${keep}\n\n`, list: 'Directories', start: true });
  };

  // ---------------- CSRF PoC ----------------
  const attr = (s) => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
  function csrfHtml(req, auto) {
    const method = req.method.toUpperCase();
    const ct = hdr(req, 'content-type').toLowerCase();
    const u = splitUrl(req.url); const qi = u.path.indexOf('?');
    let action = req.url, enctype = '', fields = [], note = '';
    if (method === 'GET') { action = u.origin + (qi < 0 ? u.path : u.path.slice(0, qi)); fields = qi < 0 ? [] : pairs(u.path.slice(qi + 1), '&').map(([k, v]) => [safeDecode(k), safeDecode(v)]); }
    else if (ct.includes('multipart/form-data')) {
      enctype = 'multipart/form-data';
      for (const m of body(req).matchAll(/name="([^"]+)"(?:[^\r\n]*)\r?\n(?:[^\r\n]+\r?\n)*\r?\n([\s\S]*?)\r?\n--/g)) fields.push([m[1], m[2]]);
    } else if (ct.includes('x-www-form-urlencoded') || !body(req)) fields = pairs(body(req), '&').map(([k, v]) => [safeDecode(k), safeDecode(v)]);
    else {
      // text/plain trick: the browser sends "name=value", so split the body at its first '='.
      enctype = 'text/plain'; const b = body(req); const eq = b.indexOf('=');
      fields = eq > 0 ? [[b.slice(0, eq), b.slice(eq + 1)]] : [[b, '']];
      note = eq > 0 ? '' : '\n    <!-- The body is sent as text/plain; the browser appends "=" to it. -->';
    }
    const m = method === 'GET' ? 'GET' : 'POST';
    const ov = method !== 'GET' && method !== 'POST' ? `\n    <!-- The original method was ${method}; HTML forms can only send GET or POST. -->` : '';
    return `<html>\n  <!-- CSRF PoC - generated by Strobes Proxy -->\n  <body>${note}${ov}\n    <form action="${attr(action)}" method="${m}"${enctype ? ` enctype="${enctype}"` : ''}>\n${fields.map(([k, v]) => `      <input type="hidden" name="${attr(k)}" value="${attr(v)}" />`).join('\n')}${fields.length ? '\n' : ''}      <input type="submit" value="Submit request" />\n    </form>\n${auto ? '    <script>\n      history.pushState("", "", "/");\n      document.forms[0].submit();\n    </script>\n' : ''}  </body>\n</html>\n`;
  }
  ENGAGE.csrfHtml = csrfHtml;
  ENGAGE.csrf = (req) => {
    if (!req) return toast('Select a request first');
    const w = h(`<div><div class="inline" style="margin-bottom:8px"><label class="chk"><input type="checkbox" data-x="auto"> Include auto-submit script</label><span class="hint"></span></div><textarea class="plain" rows="18" spellcheck="false"></textarea></div>`);
    const ta = $('textarea', w), auto = $('[data-x=auto]', w);
    $('.hint', w).textContent = `${req.method} ${req.url}`;
    const gen = () => { ta.value = csrfHtml(req, auto.checked); }; auto.onchange = gen; gen();
    modal('CSRF PoC generator', w, [
      { label: 'Copy HTML', fn: () => { copyText(ta.value, 'HTML'); return false; } },
      { label: 'Save file', fn: () => { downloadText('csrf-poc.html', ta.value, 'text/html'); return false; } },
      { label: 'Test in browser', fn: async () => {
        const r = await postJson('/api/poc', { html: ta.value });
        copyText(r.url, 'PoC URL');
        try { await postJson('/api/browser', { url: r.url }); toast('Opened the PoC in the proxied browser', true); }
        catch (e) { toast('PoC URL copied. Open it in a browser that uses the proxy: ' + r.url, true); }
        return false;
      } },
      { label: 'Close', primary: true },
    ], { wide: false }).box.style.width = 'min(900px, 96vw)';
  };
})();
