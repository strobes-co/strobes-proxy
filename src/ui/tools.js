'use strict';
// Decoder, Comparer, Logger, Organizer and Dashboard.

// ============================ Decoder ============================
const Decoder = (() => {
  const section = $('#decoder');
  section.append(h(`<div class="bar"><span class="hint">Each transform adds a panel below. Editing a panel recomputes everything beneath it.</span><div class="spacer"></div><button class="btn" data-a="load">Load file…</button><button class="btn" data-a="clear">Clear</button></div>`));
  const box = el('div', 'dec'); section.append(box);
  const ENC = ['URL', 'HTML', 'Base64', 'ASCII hex', 'Hex escapes', 'Octal', 'Binary', 'Gzip'];
  const HASHES = ['MD5', 'SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'];
  // panels: [{ bytes: Uint8Array, view: 'text'|'hex', op: {kind, name} | null }]
  let panels = [];
  const gz = async (bytes, decompress) => new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(decompress ? new DecompressionStream('gzip') : new CompressionStream('gzip'))).arrayBuffer());
  async function apply(op, b) {
    const s = bytesToLatin1(b), t = bytesToText(b);
    if (op.kind === 'hash') return TE.encode(hexOf(await hashBytes(op.name, b)));
    if (op.kind === 'encode') switch (op.name) {
      case 'URL': return TE.encode([...b].map((x) => '%' + x.toString(16).padStart(2, '0')).join(''));
      case 'HTML': return TE.encode(CODEC.htmlAll(t));
      case 'Base64': return TE.encode(bytesToB64(b));
      case 'ASCII hex': return TE.encode(hexOf(b));
      case 'Hex escapes': return TE.encode([...b].map((x) => '\\x' + x.toString(16).padStart(2, '0')).join(''));
      case 'Octal': return TE.encode([...b].map((x) => x.toString(8).padStart(3, '0')).join(' '));
      case 'Binary': return TE.encode([...b].map((x) => x.toString(2).padStart(8, '0')).join(' '));
      case 'Gzip': return gz(b, false);
    }
    if (op.kind === 'decode') switch (op.name) {
      case 'URL': return pctDecodeBytes(s);
      case 'HTML': return TE.encode(CODEC.htmlDec(t));
      case 'Base64': return b64ToBytes(s);
      case 'ASCII hex': { const hx = s.replace(/[^0-9a-f]/gi, ''); if (hx.length % 2) throw new Error('odd number of hex digits'); return Uint8Array.from(hx.match(/../g) || [], (x) => parseInt(x, 16)); }
      case 'Hex escapes': return latin1ToBytes(s.replace(/\\x([0-9a-f]{2})/gi, (m, x) => String.fromCharCode(parseInt(x, 16))));
      case 'Octal': return Uint8Array.from(s.trim().split(/\s+/).filter(Boolean), (x) => parseInt(x, 8) & 255);
      case 'Binary': return Uint8Array.from(s.trim().split(/\s+/).filter(Boolean), (x) => parseInt(x, 2) & 255);
      case 'Gzip': return gz(b, true);
    }
    throw new Error('unknown transform');
  }
  // Readable text (or gzip, which decodes further).
  const readable = (d) => d.length > 0 && ((d[0] === 0x1f && d[1] === 0x8b) || (isUtf8(d) && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(bytesToText(d))));
  // Guess one decoding step; null when nothing applies.
  async function smartStep(b) {
    const s = bytesToLatin1(b).trim();
    if (b[0] === 0x1f && b[1] === 0x8b) return { kind: 'decode', name: 'Gzip' };
    if (/%[0-9a-f]{2}/i.test(s)) return { kind: 'decode', name: 'URL' };
    if (/&(#x?[0-9a-f]+|[a-z]+);/i.test(s)) return { kind: 'decode', name: 'HTML' };
    if (/^(?:[0-9a-f]{2})+$/i.test(s) && (/[a-f]/i.test(s) ? s.length >= 4 : s.length >= 8) && readable(Uint8Array.from(s.match(/../g), (x) => parseInt(x, 16)))) return { kind: 'decode', name: 'ASCII hex' };
    if (/^(\\x[0-9a-f]{2})+$/i.test(s)) return { kind: 'decode', name: 'Hex escapes' };
    if (/^[A-Za-z0-9+/_-]{4,}={0,2}$/.test(s) && s.length % 4 !== 1) {
      try { if (readable(b64ToBytes(s))) return { kind: 'decode', name: 'Base64' }; } catch (e) {}
    }
    return null;
  }
  async function recompute(from) {
    for (let i = from + 1; i < panels.length; i++) {
      try { panels[i].bytes = await apply(panels[i].op, panels[i - 1].bytes); panels[i].err = ''; } catch (e) { panels[i].bytes = new Uint8Array(); panels[i].err = e.message; }
    }
    render();
  }
  async function addOp(i, op) {
    panels = panels.slice(0, i + 1);
    panels.push({ bytes: new Uint8Array(), view: 'text', op });
    await recompute(i);
  }
  async function smart(i) {
    panels = panels.slice(0, i + 1);
    let added = 0;
    for (let k = 0; k < 10; k++) {
      const last = panels[panels.length - 1]; const op = await smartStep(last.bytes); if (!op) break;
      let out; try { out = await apply(op, last.bytes); } catch (e) { break; }
      if (out.length === last.bytes.length && out.every((x, j) => x === last.bytes[j])) break;
      panels.push({ bytes: out, view: 'text', op }); added++;
    }
    if (!added) toast('Nothing to decode', true);
    render();
  }
  function render() {
    box.replaceChildren();
    panels.forEach((p, i) => {
      const pane = el('div', 'dpanel');
      const ta = el('textarea'); ta.spellcheck = false;
      const shownLatin1 = p.view !== 'hex' && !isUtf8(p.bytes);
      ta.value = p.err ? `Error: ${p.err}` : p.view === 'hex' ? hexOf(p.bytes).replace(/(..)/g, '$1 ').trim() : bytesToText(p.bytes);
      ta.oninput = debounce(() => {
        // Binary content is shown as Latin-1; read edits back the same way.
        try { p.bytes = p.view === 'hex' ? Uint8Array.from(ta.value.replace(/[^0-9a-f]/gi, '').match(/../g) || [], (x) => parseInt(x, 16)) : (shownLatin1 && /^[\x00-\xff]*$/.test(ta.value) ? latin1ToBytes(ta.value) : TE.encode(ta.value)); p.err = ''; }
        catch (e) { return; }
        recompute(i).then(() => { const t = $$('textarea', box)[i]; if (t) { t.focus(); t.setSelectionRange(t.value.length, t.value.length); } });
      }, 300);
      const ctl = el('div', 'dctl');
      if (p.op) ctl.append(el('div', 'hint', `${p.op.kind === 'hash' ? 'Hash' : p.op.kind === 'encode' ? 'Encoded as' : 'Decoded as'} ${p.op.name}`));
      ctl.append(h(`<div class="inline"><label class="chk"><input type="radio" value="text"> Text</label><label class="chk"><input type="radio" value="hex"> Hex</label></div>`));
      $$('input[type=radio]', ctl).forEach((r) => { r.name = 'dv' + i; r.checked = r.value === p.view; r.onchange = () => { p.view = r.value; render(); }; });
      const sel = (label, kind, opts) => { const s = el('select'); s.append(el('option', null, label)); for (const o of opts) { const x = el('option', null, o); x.value = o; s.append(x); } s.onchange = () => { if (s.value !== label) addOp(i, { kind, name: s.value }); }; ctl.append(s); };
      sel('Decode as…', 'decode', ENC); sel('Encode as…', 'encode', ENC); sel('Hash…', 'hash', HASHES);
      const sm = el('button', 'btn', 'Smart decode'); sm.onclick = () => smart(i); ctl.append(sm);
      ctl.append(el('span', 'hint', `${p.bytes.length.toLocaleString()} bytes`));
      pane.append(ta, ctl); box.append(pane);
    });
  }
  function setInput(text) { panels = [{ bytes: TE.encode(text), view: 'text', op: null }]; render(); }
  $('[data-a=clear]', section).onclick = () => setInput('');
  $('[data-a=load]', section).onclick = () => { const i = el('input'); i.type = 'file'; i.onchange = async () => { panels = [{ bytes: new Uint8Array(await i.files[0].arrayBuffer()), view: 'text', op: null }]; render(); }; i.click(); };
  setInput('');
  SEND.decoder = (text) => { setInput(text); if (isMain('decoder')) return; flashTab('decoder'); toast('Sent to Decoder', true); };
  return { setInput, smart: () => smart(0), panels: () => panels };
})();

// ============================ Comparer ============================
const Comparer = (() => {
  const section = $('#comparer');
  const items = []; let seq = 1;
  section.append(h(`<div class="bar"><span class="hint">Select one item in each list, then compare.</span><div class="spacer"></div>
    <button class="btn" data-a="paste">Paste</button><button class="btn" data-a="load">Load file…</button><button class="btn" data-a="remove">Remove</button><button class="btn" data-a="clear">Clear</button>
    <button class="btn primary" data-a="words">Compare words</button><button class="btn primary" data-a="bytes">Compare bytes</button></div>`));
  const lists = el('div', 'col'); lists.style.height = '220px'; lists.style.flex = 'none';
  const a = el('div', 'row'), b = el('div', 'row'); lists.append(a, el('div', 'hsplit'), b);
  const hs = el('div', 'hsplit');
  const result = el('div', 'col'); result.style.flex = '1';
  section.append(lists, hs, result);
  splitter(hs, lists, 'h', 'comparer');
  const cols = [
    { k: 'n', t: '#', w: '50px', get: (x) => x.n },
    { k: 'src', t: 'Source', w: '', get: (x) => x.label },
    { k: 'len', t: 'Length', w: '90px', get: (x) => x.text.length, cls: () => 'r' },
    { k: 'data', t: 'Data', w: '45%', get: (x) => x.text.slice(0, 200).replace(/\s+/g, ' ') },
  ];
  const ga = new Grid(a, { id: 'cmp-a', key: (x) => x.n, sortKey: 'n', columns: cols, stickBottom: false, empty: 'Use "Send to Comparer" from any message, or Paste.' });
  const gb = new Grid(b, { id: 'cmp-b', key: (x) => x.n, sortKey: 'n', columns: cols, stickBottom: false, empty: '' });
  let lastFocus = ga;
  ga.wrap.addEventListener('focus', () => lastFocus = ga); gb.wrap.addEventListener('focus', () => lastFocus = gb);
  function add(text, label) {
    items.push({ n: seq++, text, label: label || 'Pasted' });
    ga.setRows(items); gb.setRows(items);
    if (items.length === 1) ga.select(items[0].n, false);
    if (items.length >= 2) { ga.select(items[items.length - 2].n, false); gb.select(items[items.length - 1].n, false); }
  }
  const q = (x) => $(`[data-a=${x}]`, section);
  q('paste').onclick = async () => { try { add(await navigator.clipboard.readText(), 'Pasted'); } catch (e) { const v = await ask('Paste text', '', { multiline: true }); if (v != null) add(v, 'Pasted'); } };
  q('load').onclick = () => { const i = el('input'); i.type = 'file'; i.onchange = async () => add(await i.files[0].text(), i.files[0].name); i.click(); };
  q('remove').onclick = () => { for (const x of lastFocus.selected()) items.splice(items.indexOf(x), 1); ga.setRows(items); gb.setRows(items); };
  q('clear').onclick = () => { items.length = 0; ga.setRows(items); gb.setRows(items); result.replaceChildren(); };

  // Myers diff over token arrays; returns [op, token] with op in '=', '-', '+'.
  function diff(A, B) {
    const N = A.length, M = B.length, MAX = N + M;
    if (N * M > 4e7 && MAX > 20000) return null;
    const V = new Map([[1, 0]]), trace = [];
    for (let d = 0; d <= MAX; d++) {
      trace.push(new Map(V));
      for (let k = -d; k <= d; k += 2) {
        let x = (k === -d || (k !== d && (V.get(k - 1) ?? -1) < (V.get(k + 1) ?? -1))) ? V.get(k + 1) ?? 0 : (V.get(k - 1) ?? 0) + 1;
        let y = x - k;
        while (x < N && y < M && A[x] === B[y]) { x++; y++; }
        V.set(k, x);
        if (x >= N && y >= M) {
          const out = []; let cx = N, cy = M;
          for (let dd = d; dd > 0; dd--) {
            const v = trace[dd], kk = cx - cy;
            const prevK = (kk === -dd || (kk !== dd && (v.get(kk - 1) ?? -1) < (v.get(kk + 1) ?? -1))) ? kk + 1 : kk - 1;
            const px = v.get(prevK) ?? 0, py = px - prevK;
            while (cx > px && cy > py) { out.push(['=', A[--cx]]); cy--; }
            if (cx === px) out.push(['+', B[--cy]]); else out.push(['-', A[--cx]]);
          }
          while (cx > 0) { out.push(['=', A[--cx]]); cy--; }
          return out.reverse();
        }
      }
      if (d > 6000) return null;
    }
    return null;
  }
  function compare(mode) {
    const [x] = ga.selected(), [y] = gb.selected();
    if (!x || !y) return toast('Select one item in each list');
    const tokens = (s) => mode === 'words' ? s.match(/\s+|[A-Za-z0-9_]+|[^\sA-Za-z0-9_]/g) || [] : [...s];
    const ops = diff(tokens(x.text), tokens(y.text));
    if (!ops) return toast('These items are too different to diff in the browser');
    // Pair adjacent deletions and insertions as modifications.
    const L = [], R = []; let i = 0, changes = 0;
    while (i < ops.length) {
      if (ops[i][0] === '=') { L.push(['', ops[i][1]]); R.push(['', ops[i][1]]); i++; continue; }
      const del = [], ins = [];
      while (i < ops.length && ops[i][0] !== '=') { (ops[i][0] === '-' ? del : ins).push(ops[i][1]); i++; }
      changes++;
      const cls = del.length && ins.length ? 'd-mod' : del.length ? 'd-del' : 'd-add';
      if (del.length) L.push([cls, del.join(''), changes]); else L.push(['anchor', '', changes]);
      if (ins.length) R.push([cls, ins.join(''), changes]); else R.push(['anchor', '', changes]);
    }
    const paint = (parts) => parts.map(([c, t, n]) => c === 'anchor' ? `<span data-c="${n}"></span>` : c ? `<span class="${c}" data-c="${n}">${esc(t)}</span>` : esc(t)).join('');
    result.replaceChildren(h(`<div class="bar"><b>${mode === 'words' ? 'Word' : 'Byte'} comparison</b><span class="hint">#${x.n} (${x.text.length.toLocaleString()}) vs #${y.n} (${y.text.length.toLocaleString()}) · ${changes} difference${changes === 1 ? '' : 's'}</span>
      <span class="legend"><span class="d-mod">Modified</span><span class="d-del">Deleted</span><span class="d-add">Added</span></span><div class="spacer"></div>
      <label class="chk"><input type="checkbox" checked data-a="sync"> Sync views</label><button class="btn sq" data-a="dprev">↑</button><button class="btn sq" data-a="dnext">↓</button></div>`));
    const view = el('div', 'diff'); const lp = el('pre'), rp = el('pre'); lp.innerHTML = paint(L); rp.innerHTML = paint(R); view.append(lp, rp); result.append(view);
    let lock = false;
    const sync = (src, dst) => src.addEventListener('scroll', () => { if (!$('[data-a=sync]', result).checked || lock) return; lock = true; dst.scrollTop = src.scrollTop * (dst.scrollHeight - dst.clientHeight) / Math.max(1, src.scrollHeight - src.clientHeight); requestAnimationFrame(() => lock = false); });
    sync(lp, rp); sync(rp, lp);
    let at = 0;
    const go = (d) => { if (!changes) return; at = ((at - 1 + d + changes) % changes) + 1; for (const p of [lp, rp]) { const s = p.querySelector(`[data-c="${at}"]`); if (s) { lock = true; p.scrollTop = s.offsetTop - p.clientHeight / 3; requestAnimationFrame(() => lock = false); } } };
    $('[data-a=dprev]', result).onclick = () => go(-1); $('[data-a=dnext]', result).onclick = () => go(1);
    return changes;
  }
  q('words').onclick = () => compare('words'); q('bytes').onclick = () => compare('bytes');
  SEND.comparer = (text, label) => { add(text, label); if (!isMain('comparer')) { flashTab('comparer'); toast('Sent to Comparer', true); } };
  return { add, compare, items, diff };
})();

// ============================ Logger ============================
const Logger = (() => {
  const section = $('#logger');
  const pauseBtn = el('button', 'btn', 'Pause'); const clearBtn = el('button', 'btn', 'Clear view'); const csvBtn = el('button', 'btn', 'Export CSV');
  const filter = new FilterBar(section, 'logger', () => refresh(), [el('span', 'spacer'), pauseBtn, clearBtn, csvBtn]);
  const tw = el('div', 'col'); tw.style.height = '50%'; tw.style.flex = 'none';
  const hs = el('div', 'hsplit'); const row = el('div', 'row'); const rq = el('div', 'row'), rs = el('div', 'row'), ins = el('div', 'insp');
  row.append(rq, rs, ins); section.append(tw, hs, row); splitter(hs, tw, 'h', 'logger');
  const C = FLOW_COLS;
  const grid = new Grid(tw, {
    id: 'logger', sortKey: 'id', rowClass: flowRowClass, empty: 'Every request from every tool is logged here.',
    columns: [C.id, C.time, C.tool, C.method, C.host, C.path, C.query, Object.assign({}, C.params, { t: 'Params' }), C.status, C.length, C.mime, C.ext, C.title, C.rtt, C.notes],
    onSelect: (f) => show(f.id), onContext: (e, rows) => showMenu(e.clientX, e.clientY, flowMenu(rows.map((r) => r.id))), copyText: (f) => f.url,
  });
  const ED_REQ = new MessageEditor(rq, { title: 'Request', id: 'log-req', flowId: () => sel });
  const ED_RESP = new MessageEditor(rs, { title: 'Response', id: 'log-resp', flowId: () => sel, request: () => det?.request });
  const INSP = new Inspector(ins);
  for (const ed of [ED_REQ, ED_RESP]) ed.onselect = (s) => { if (s !== INSP.selection) INSP.update({ selection: s }); };
  let sel = null, det = null, paused = false, hiddenBelow = 0;
  async function show(id) {
    sel = id;
    try { const d = await flowDetail(id); if (sel !== id) return; det = d; ED_REQ.set(d.request); if (d.response) ED_RESP.set(d.response); else ED_RESP.set(null, d.summary.error || 'No response.'); INSP.update({ req: d.request, resp: d.response, selection: '' }); }
    catch (e) { toast(e.message); }
  }
  const refresh = throttle(() => {
    if (paused) return;
    const all = [...FLOWS.values()].filter((f) => f.id > hiddenBelow);
    const shown = all.filter(filter.fn); filter.setCount(shown.length, all.length); grid.setRows(shown);
  }, 300);
  pauseBtn.onclick = () => { paused = !paused; pauseBtn.textContent = paused ? 'Resume' : 'Pause'; pauseBtn.classList.toggle('toggled', !!paused); if (!paused) refresh(); };
  clearBtn.onclick = () => { hiddenBelow = Math.max(0, ...FLOWS.keys()); refresh(); };
  csvBtn.onclick = () => downloadText('logger.csv', grid.toCsv(), 'text/csv');
  bus.on('flow', () => { if (isMain('logger')) refresh(); }); bus.on('flows', refresh); bus.on('show:logger', refresh);
  ED_REQ.set(null, 'Select an item.'); ED_RESP.set(null, '');
  return { refresh, grid };
})();

// ============================ Organizer ============================
const Organizer = (() => {
  const section = $('#organizer');
  const ITEMS = new Map(); const STATUSES = ['New', 'In progress', 'Postponed', 'Done', 'Ignored'];
  section.append(h(`<div class="bar"><input type="search" placeholder="Filter…" style="width:240px" data-a="f"><select data-a="st"><option value="">All statuses</option></select><span class="hint" data-a="cnt"></span><div class="spacer"></div><button class="btn" data-a="del">Delete</button></div>`));
  for (const s of STATUSES) { const o = el('option', null, s); o.value = s; $('[data-a=st]', section).append(o); }
  const tw = el('div', 'col'); tw.style.height = '40%'; tw.style.flex = 'none';
  const hs = el('div', 'hsplit'); const row = el('div', 'row'); const rq = el('div', 'row'), rs = el('div', 'row');
  const notes = el('div', 'col'); notes.style.width = '320px'; notes.style.flex = 'none';
  notes.append(h(`<div class="title">Notes <span class="spacer"></span><button class="mini" data-a="mdtoggle">Preview</button></div>`));
  const noteTa = el('textarea', 'plain'); noteTa.style.cssText = 'flex:1;border:0;border-radius:0;resize:none;font:12.5px/1.5 var(--mono);padding:8px 10px'; noteTa.placeholder = 'Markdown notes for this item…';
  const notePrev = el('div', 'md'); notePrev.style.display = 'none'; notePrev.style.flex = '1';
  notes.append(noteTa, notePrev);
  row.append(rq, rs, notes); section.append(tw, hs, row); splitter(hs, tw, 'h', 'organizer');
  const grid = new Grid(tw, {
    id: 'organizer', sortKey: 'id', empty: 'Right-click any request and choose "Send to Organizer" to keep it here.',
    columns: [
      { k: 'id', t: '#', w: '50px', get: (x) => x.id, cls: () => 'dimc' },
      { k: 'time', t: 'Time', w: '72px', get: (x) => clock(x.ts), sort: (x) => x.ts },
      { k: 'tool', t: 'Tool', w: '64px', get: (x) => x.tool },
      { k: 'method', t: 'Method', w: '68px', get: (x) => x.method },
      { k: 'host', t: 'Host', w: '18%', get: (x) => splitUrl(x.url).origin },
      { k: 'url', t: 'URL', w: '', get: (x) => x.path, title: (x) => x.url },
      { k: 'code', t: 'Status code', w: '88px', get: (x) => x.status_code ?? '', cls: (x) => x.status_code ? 's' + String(x.status_code)[0] : '' },
      { k: 'len', t: 'Length', w: '70px', get: (x) => x.length ?? '', cls: () => 'r' },
      { k: 'status', t: 'Status', w: '96px', get: (x) => x.status },
      { k: 'coll', t: 'Collection', w: '110px', get: (x) => x.collection || '' },
      { k: 'notes', t: 'Notes', w: '20%', get: (x) => x.note.split('\n')[0] },
    ],
    onSelect: (x) => show(x.id),
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, [
      { header: 'Set status' }, ...STATUSES.map((s) => ({ label: s, fn: () => postJson('/api/organizer/update', { ids: rows.map((r) => r.id), status: s }) })),
      { sep: 1 },
      { label: 'Move to collection…', fn: async () => { const names = collectionNames(); const c = await ask('Collection', selColl !== '*' && selColl ? selColl : names[0] || 'Findings', { text: names.length ? 'Existing: ' + names.join(', ') + '. A new name creates a collection.' : 'A new name creates a collection.' }); if (c != null) postJson('/api/organizer/update', { ids: rows.map((r) => r.id), collection: c.trim() }).then(renderColls); } },
      { label: 'Remove from collection', fn: () => postJson('/api/organizer/update', { ids: rows.map((r) => r.id), collection: '' }) },
      { sep: 1 },
      { label: 'Send to Replay', disabled: rows.length !== 1, fn: async () => SEND.replay((await api('/api/organizer/' + rows[0].id)).request) },
      { label: 'Copy URLs', fn: () => copyText(rows.map((r) => r.url).join('\n'), 'URLs') },
      { label: 'Export notes as Markdown', fn: () => downloadText('organizer.md', rows.map((r) => `## #${r.id} ${r.method} ${r.url}\n\nStatus: ${r.status}\n\n${r.note}\n`).join('\n'), 'text/markdown') },
      { sep: 1 },
      { label: 'Delete', fn: () => postJson('/api/organizer/delete', { ids: rows.map((r) => r.id) }) },
    ]),
    onDelete: (rows) => postJson('/api/organizer/delete', { ids: rows.map((r) => r.id) }),
    copyText: (x) => x.url,
  });
  const ED_REQ = new MessageEditor(rq, { title: 'Request', id: 'org-req' });
  const ED_RESP = new MessageEditor(rs, { title: 'Response', id: 'org-resp', request: () => det?.request });
  let sel = null, det = null;
  async function show(id) {
    sel = id;
    try { const d = await api('/api/organizer/' + id); if (sel !== id) return; det = d; ED_REQ.set(d.request); if (d.response) ED_RESP.set(d.response); else ED_RESP.set(null, 'No response.'); noteTa.value = d.summary.note; notePrev.innerHTML = markdown(d.summary.note); }
    catch (e) { toast(e.message); }
  }
  const saveNote = debounce(() => { if (sel != null) postJson('/api/organizer/update', { ids: [sel], note: noteTa.value }); }, 500);
  noteTa.oninput = () => { notePrev.innerHTML = markdown(noteTa.value); saveNote(); };
  $('[data-a=mdtoggle]', notes).onclick = (e) => { const p = notePrev.style.display === 'none'; notePrev.style.display = p ? '' : 'none'; noteTa.style.display = p ? 'none' : ''; e.target.textContent = p ? 'Edit' : 'Preview'; };
  const refresh = throttle(() => {
    const f = $('[data-a=f]', section).value.toLowerCase(), st = $('[data-a=st]', section).value;
    const all = [...ITEMS.values()]; const shown = all.filter((x) => (selColl === '*' || (x.collection || '') === selColl) && (!st || x.status === st) && (!f || `${x.method} ${x.url} ${x.note} ${x.status}`.toLowerCase().includes(f)));
    $('[data-a=cnt]', section).textContent = `${shown.length} of ${all.length} items`; grid.setRows(shown);
  }, 200);
  $('[data-a=f]', section).oninput = refresh; $('[data-a=st]', section).onchange = refresh;
  $('[data-a=del]', section).onclick = () => { const ids = grid.selected().map((r) => r.id); if (ids.length) postJson('/api/organizer/delete', { ids }); };
  async function load() { try { const list = await api('/api/organizer'); ITEMS.clear(); for (const x of list) ITEMS.set(x.id, x); refresh(); } catch (e) {} }
  // ---- collections ----
  let selColl = '*';
  let ABOUT = {};
  const side = el('div', 'col'); side.style.cssText = 'width:230px;flex:none;border-right:1px solid var(--line)';
  const mainCol = el('div', 'col'); mainCol.style.flex = '1';
  while (section.firstChild) mainCol.append(section.firstChild);
  section.append(h('<div class="row"></div>')); section.firstChild.append(side, mainCol);
  side.append(h(`<div class="title">Collections <span class="spacer"></span><button class="mini" data-c="new">+ New</button></div>`));
  const clist = el('div'); clist.style.cssText = 'overflow:auto;max-height:40%'; side.append(clist);
  side.append(h(`<div class="title">About this collection <span class="spacer"></span><button class="mini" data-c="prev">Preview</button></div>`));
  const about = el('textarea', 'plain'); about.style.cssText = 'flex:1;border:0;border-radius:0;resize:none;font:12px/1.5 var(--mono);padding:8px'; about.placeholder = 'Goal, reproduction steps, summary (Markdown)';
  const aboutPrev = el('div', 'md'); aboutPrev.style.cssText = 'flex:1;display:none';
  side.append(about, aboutPrev, h(`<div class="bar" style="flex-wrap:wrap"><button class="btn small" data-c="share">Share (encrypted)…</button><button class="btn small" data-c="import">Import…</button></div>`));
  const collectionNames = () => [...new Set([...ITEMS.values()].map((x) => x.collection).filter(Boolean).concat(Object.keys(ABOUT)))].sort();
  function renderColls() {
    clist.replaceChildren();
    const mk = (key, label, n) => { const d = el('div', 'tn' + (selColl === key ? ' sel' : '')); d.style.paddingLeft = '10px'; d.append(el('span', null, label), el('span', 'cnt', String(n))); d.onclick = () => { selColl = key; renderColls(); refresh(); loadAbout(); }; clist.append(d); };
    const all = [...ITEMS.values()];
    mk('*', 'All items', all.length); mk('', 'Not in a collection', all.filter((x) => !x.collection).length);
    for (const c of collectionNames()) mk(c, '▸ ' + c, all.filter((x) => x.collection === c).length);
    const named = selColl !== '*' && selColl !== '';
    about.disabled = !named; $('[data-c=share]', side).disabled = !named;
  }
  function loadAbout() { const t = selColl !== '*' && selColl !== '' ? ABOUT[selColl] || '' : ''; about.value = t; aboutPrev.innerHTML = markdown(t); }
  const saveAbout = debounce(() => api('/api/ui/org_collections', { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ABOUT) }), 500);
  about.oninput = () => { if (selColl === '*' || selColl === '') return; ABOUT[selColl] = about.value; aboutPrev.innerHTML = markdown(about.value); saveAbout(); };
  $('[data-c=prev]', side).onclick = (e) => { const p = aboutPrev.style.display === 'none'; aboutPrev.style.display = p ? '' : 'none'; about.style.display = p ? 'none' : ''; e.target.textContent = p ? 'Edit' : 'Preview'; };
  $('[data-c=new]', side).onclick = async () => { const n = await ask('New collection', ''); if (!n || !n.trim()) return; ABOUT[n.trim()] = ABOUT[n.trim()] || ''; saveAbout(); selColl = n.trim(); renderColls(); refresh(); loadAbout(); };
  // Encrypted sharing: AES-256-GCM with a key derived from a passphrase (PBKDF2, 210k rounds).
  async function keyFrom(pass, salt) {
    const base = await crypto.subtle.importKey('raw', TE.encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  $('[data-c=share]', side).onclick = async () => {
    const name = selColl; const items = [...ITEMS.values()].filter((x) => x.collection === name);
    if (!items.length) return toast('The collection is empty');
    const pass = await ask('Passphrase for the shared file', '', { text: 'The recipient needs this passphrase to import the collection. Share it separately (at least 10 characters).' });
    if (!pass) return; if (pass.length < 10) return toast('Use a passphrase of at least 10 characters');
    const full = []; for (const x of items) { const d = await api('/api/organizer/' + x.id); full.push({ request: d.request, response: d.response, status: x.status, note: x.note, tool: x.tool }); }
    const plain = TE.encode(JSON.stringify({ collection: name, about: ABOUT[name] || '', items: full }));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await keyFrom(pass, salt), plain));
    downloadText(name.replace(/\W+/g, '-') + '.strobes-share.json', JSON.stringify({ format: 'strobes-share', v: 1, kdf: 'PBKDF2-SHA256-210000', cipher: 'AES-256-GCM', salt: bytesToB64(salt), iv: bytesToB64(iv), data: bytesToB64(ct) }), 'application/json');
    toast(`Exported ${items.length} items (encrypted)`, true);
  };
  $('[data-c=import]', side).onclick = () => {
    const i = el('input'); i.type = 'file'; i.accept = '.json';
    i.onchange = async () => {
      try {
        const f = JSON.parse(await i.files[0].text()); if (f.format !== 'strobes-share') throw new Error('not a Strobes share file');
        const pass = await ask('Passphrase', ''); if (pass == null) return;
        let data;
        try { data = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(f.iv) }, await keyFrom(pass, b64ToBytes(f.salt)), b64ToBytes(f.data)))); }
        catch (e) { throw new Error('wrong passphrase, or the file was modified'); }
        for (const it of data.items) await postJson('/api/organizer', { request: it.request, response: it.response, tool: 'Shared', collection: data.collection, status: it.status, note: it.note });
        ABOUT[data.collection] = data.about || ABOUT[data.collection] || ''; saveAbout();
        selColl = data.collection; renderColls(); refresh(); loadAbout();
        toast(`Imported ${data.items.length} items into ${data.collection}`, true);
      } catch (e) { toast(e.message); }
    };
    i.click();
  };
  api('/api/ui/org_collections').then((v) => { if (v && typeof v === 'object') ABOUT = v; renderColls(); }).catch(() => renderColls());
  bus.on('organizer', () => setTimeout(renderColls, 0)); bus.on('organizer_deleted', () => setTimeout(renderColls, 0));
  bus.on('organizer', (x) => { ITEMS.set(x.id, x); refresh(); if (x.id === sel && document.activeElement !== noteTa) { noteTa.value = x.note; notePrev.innerHTML = markdown(x.note); } });
  bus.on('organizer_deleted', (ids) => { ids.forEach((i) => ITEMS.delete(i)); refresh(); });
  SEND.organizer = async (flowIds) => {
    try { const r = await postJson('/api/organizer', { flow_ids: flowIds }); toast(`Sent ${r.ids.length} item${r.ids.length === 1 ? '' : 's'} to Organizer`, true); flashTab('organizer'); }
    catch (e) { toast(e.message); }
  };
  ED_REQ.set(null, 'Select an item.'); ED_RESP.set(null, '');
  return { load, grid };
})();

// ============================ Dashboard ============================
const Dashboard = (() => {
  const section = $('#dashboard');
  section.append(h(`<div class="dash">
    <div><div class="title">Tasks <span class="spacer"></span><button class="btn small" data-a="newscan">New scan</button><button class="btn small" data-a="newattack">New attack</button><button class="btn small" data-a="browser">Open browser</button></div><div class="cards" data-a="tasks"></div></div>
    <div><div class="title">Issue activity <span class="spacer"></span><select data-a="isev"><option value="">All severities</option><option>High</option><option>Medium</option><option>Low</option><option>Information</option></select></div><div class="col" data-a="issues" style="flex:1"></div></div>
    <div><div class="title">Summary</div><div class="stats" data-a="stats"></div></div>
    <div><div class="title">Event log <span class="spacer"></span><select data-a="lvl"><option value="">All levels</option><option value="error">Errors</option><option value="info">Info</option></select><button class="btn small" data-a="clearlog">Clear</button></div><div class="col" data-a="log" style="flex:1"></div></div>
  </div>`));
  const q = (a) => $(`[data-a=${a}]`, section);
  const LOG = [];
  const igrid = new Grid(q('issues'), {
    id: 'dash-issues', sortKey: 'time', sortDir: -1, stickBottom: false, empty: 'Issues found by passive scanning appear here.',
    columns: [
      { k: 'time', t: 'Time', w: '74px', get: (i) => clock(i.ts), sort: (i) => i.ts },
      { k: 'sev', t: 'Severity', w: '92px', get: (i) => i.severity, cls: (i) => ({ High: 'serr', Medium: 's4', Low: 's4', Information: 's3' })[i.severity] },
      { k: 'name', t: 'Issue', w: '', get: (i) => i.name },
      { k: 'url', t: 'URL', w: '38%', get: (i) => i.origin + i.path },
    ],
    onOpen: (i) => Target.gotoIssue(i.id),
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, [{ label: 'Show in Target › Issues', disabled: rows.length !== 1, fn: () => Target.gotoIssue(rows[0].id) }]),
  });
  const refreshIssues = throttle(() => { const s = q('isev').value; igrid.setRows([...Target.issues.values()].filter((i) => !i.false_positive && (!s || i.severity === s))); }, 500);
  q('isev').onchange = refreshIssues; bus.on('issue', refreshIssues); bus.on('issues_deleted', refreshIssues); bus.on('issues', refreshIssues);
  const lgrid = new Grid(q('log'), {
    id: 'eventlog', key: (e) => e.n, sortKey: 'n', empty: 'No events yet.',
    columns: [
      { k: 'n', t: 'Time', w: '90px', get: (e) => clock(e.ts), sort: (e) => e.n },
      { k: 'level', t: 'Type', w: '70px', get: (e) => e.level, cls: (e) => e.level === 'error' ? 'serr' : 'dimc' },
      { k: 'source', t: 'Source', w: '90px', get: (e) => e.source },
      { k: 'msg', t: 'Message', w: '', get: (e) => e.message, title: (e) => e.message },
    ],
    onContext: (e, rows) => showMenu(e.clientX, e.clientY, [{ label: 'Copy', fn: () => copyText(rows.map((r) => `${clock(r.ts)} ${r.level} ${r.source}: ${r.message}`).join('\n'), 'Events') }]),
    copyText: (e) => `${clock(e.ts)} ${e.level} ${e.source}: ${e.message}`,
  });
  let n = 0;
  const refreshLog = throttle(() => { const l = q('lvl').value; lgrid.setRows(l ? LOG.filter((e) => e.level === l) : LOG); }, 300);
  q('lvl').onchange = refreshLog;
  q('clearlog').onclick = () => { api('/api/log', { method: 'DELETE' }); LOG.length = 0; refreshLog(); };
  q('newscan').onclick = () => Scans.newScan();
  q('newattack').onclick = () => { showMain('fuzzer'); $('#ftabs button:last-child').click(); };
  q('browser').onclick = () => openBrowser();
  function addLog(e) { LOG.push(Object.assign({ n: ++n }, e)); if (LOG.length > 2000) LOG.shift(); refreshLog(); }
  async function loadLog() { try { const list = await api('/api/log'); LOG.length = 0; list.forEach(addLog); } catch (e) {} }
  const renderTasks = throttle(() => {
    const box = q('tasks'); box.replaceChildren();
    for (const t of [...AI.TASKS.values()].sort((a, b) => b.id - a.id)) {
      const c = el('div', 'card'); const head = el('div', 'ch'); head.append(el('span', null, `AI task ${t.id}. ${t.goal.slice(0, 80)}`), el('span', 'spacer'));
      const v = el('button', 'btn small', 'View'); v.onclick = () => AI.view(t.id); head.append(v);
      if (['starting', 'queued', 'pending', 'running', 'in_progress'].includes(t.state)) { const st = el('button', 'btn small', 'Stop'); st.onclick = () => postJson(`/api/ai/task/${t.id}/stop`, {}); head.append(st); }
      const meta = el('div', 'cm'); meta.append(el('span', null, `${t.state} · ${t.findings} findings · target ${t.origin}`));
      c.append(head, meta); box.append(c);
    }
    for (const s of [...Scans.SCANS.values()].sort((a, b) => b.id - a.id)) {
      const c = el('div', 'card');
      const head = el('div', 'ch'); head.append(el('span', null, `Scan ${s.id}. ${s.name}`), el('span', 'spacer'));
      if (s.state === 'running' || s.state === 'paused') {
        const p = el('button', 'btn small', s.state === 'paused' ? 'Resume' : 'Pause'); p.onclick = () => api(`/api/scans/${s.id}/${s.state === 'paused' ? 'resume' : 'pause'}`, { method: 'POST' });
        const st = el('button', 'btn small', 'Stop'); st.onclick = () => api(`/api/scans/${s.id}/stop`, { method: 'POST' });
        head.append(p, st);
      }
      const v = el('button', 'btn small', 'Details'); v.onclick = () => Scans.details(s.id);
      const del = el('button', 'btn small', 'Delete'); del.onclick = () => api('/api/scans/' + s.id, { method: 'DELETE' });
      head.append(v, del);
      const meta = el('div', 'cm'); const prog = el('span', 'prog'); const bar = el('i');
      const frac = s.items_total ? s.items_done / s.items_total : s.state === 'finished' ? 1 : 0; bar.style.width = frac * 100 + '%'; prog.append(bar);
      meta.append(prog, el('span', null, `${s.phase} · ${s.locations} crawled · ${s.items_done}/${s.items_total} audited · ${s.requests.toLocaleString()} requests · `));
      const iss = el('span', s.issues ? 'serr' : null, `${s.issues} issues`); meta.append(iss); if (s.errors) meta.append(el('span', null, ` · ${s.errors} errors`));
      c.append(head, meta); box.append(c);
    }
    const list = [...Fuzzer.attacks.values()].filter((d) => d.attack).map((d) => d.attack).sort((a, b) => b.id - a.id);
    for (const a of list) {
      const c = el('div', 'card');
      const head = el('div', 'ch'); head.append(el('span', null, `${a.id}. ${a.name}`), el('span', 'spacer'));
      if (a.state === 'running' || a.state === 'paused') {
        const p = el('button', 'btn small', a.state === 'paused' ? 'Resume' : 'Pause'); p.onclick = () => api(`/api/attacks/${a.id}/${a.state === 'paused' ? 'resume' : 'pause'}`, { method: 'POST' });
        const s = el('button', 'btn small', 'Stop'); s.onclick = () => api(`/api/attacks/${a.id}/stop`, { method: 'POST' });
        head.append(p, s);
      }
      const v = el('button', 'btn small', 'View'); v.onclick = () => { showMain('fuzzer'); }; head.append(v);
      const meta = el('div', 'cm'); const prog = el('span', 'prog'); const bar = el('i'); bar.style.width = (a.total ? 100 * a.done / a.total : 0) + '%'; prog.append(bar);
      meta.append(prog, el('span', null, `${a.state} · ${a.done.toLocaleString()} of ${a.total.toLocaleString()} requests · ${a.errors} errors`));
      c.append(head, meta); box.append(c);
    }
    if (!list.length && !Scans.SCANS.size) box.append(el('div', 'empty', 'Scans and Fuzzer attacks appear here. Start one with "New scan", or right-click a request › Do active scan.'));
  }, 500);
  const renderStats = throttle(() => {
    const all = [...FLOWS.values()];
    const hosts = new Set(all.map((f) => splitUrl(f.url).origin));
    const stat = (v, l) => { const d = el('div', 'stat'); d.append(el('b', null, v.toLocaleString()), el('span', null, l)); return d; };
    q('stats').replaceChildren(
      stat(all.filter((f) => f.tag === 'proxy').length, 'Proxy requests'), stat(hosts.size, 'Hosts'), stat(all.filter((f) => f.in_scope).length, 'In-scope items'),
      stat(all.filter((f) => f.status >= 500 || f.state === 'error').length, 'Errors and 5xx'), stat(all.filter((f) => f.tag === 'replay' || f.tag === 'fuzzer').length, 'Replay and Fuzzer requests'), stat(all.filter((f) => f.tag === 'scanner').length, 'Scanner requests'));
  }, 1000);
  bus.on('log', addLog); bus.on('attack', renderTasks); bus.on('scans', renderTasks); bus.on('ai_tasks', renderTasks); bus.on('attack_deleted', renderTasks); bus.on('flow', () => { if (isMain('dashboard')) renderStats(); }); bus.on('flows', renderStats);
  bus.on('show:dashboard', () => { renderStats(); renderTasks(); });
  return { loadLog, renderTasks };
})();
