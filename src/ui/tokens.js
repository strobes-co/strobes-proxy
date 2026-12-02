'use strict';
// Token Analyzer: capture session tokens and test their randomness.

// ---- statistics ----
function lgamma(x) {
  const c = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
  let y = x, tmp = x + 5.5; tmp -= (x + 0.5) * Math.log(tmp); let ser = 1.000000000190015;
  for (const v of c) ser += v / ++y;
  return -tmp + Math.log(2.5066282746310005 * ser / x);
}
// Regularised upper incomplete gamma Q(a, x).
function gammaQ(a, x) {
  if (x <= 0) return 1;
  if (x < a + 1) { let sum = 1 / a, del = sum, ap = a; for (let n = 0; n < 500; n++) { ap++; del *= x / ap; sum += del; if (Math.abs(del) < Math.abs(sum) * 1e-12) break; } return 1 - sum * Math.exp(-x + a * Math.log(x) - lgamma(a)); }
  let b = x + 1 - a, c = 1e300, d = 1 / b, hh = d;
  for (let i = 1; i < 500; i++) { const an = -i * (i - a); b += 2; d = an * d + b; if (Math.abs(d) < 1e-300) d = 1e-300; c = b + an / c; if (Math.abs(c) < 1e-300) c = 1e-300; d = 1 / d; const del = d * c; hh *= del; if (Math.abs(del - 1) < 1e-12) break; }
  return Math.exp(-x + a * Math.log(x) - lgamma(a)) * hh;
}
const chiP = (chi2, df) => gammaQ(df / 2, chi2 / 2);
function erfc(x) { const z = Math.abs(x), t = 1 / (1 + 0.5 * z); const r = t * Math.exp(-z * z - 1.26551223 + t * (1.00002368 + t * (0.37409196 + t * (0.09678418 + t * (-0.18628806 + t * (0.27886807 + t * (-1.13520398 + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277))))))))); return x >= 0 ? r : 2 - r; }
const normP = (z) => erfc(Math.abs(z) / Math.SQRT2);

function analyzeTokens(tokens, opts = {}) {
  let list = tokens.map((t) => t.trim()).filter(Boolean);
  if (opts.b64) list = list.map((t) => { try { return bytesToLatin1(b64ToBytes(t)); } catch (e) { return t; } });
  const n = list.length;
  if (n < 100) return { error: `At least 100 tokens are needed; there are ${n}.` };
  const maxLen = Math.max(...list.map((t) => t.length));
  if (opts.pad) list = list.map((t) => t.padEnd(maxLen, opts.padChar || '0'));
  const sig = opts.sig || 0.01;
  const chars = [];
  // character-level: per position, a chi-square test of the character
  // distribution and a test of how often the character changes between samples.
  for (let pos = 0; pos < maxLen; pos++) {
    const col = list.map((t) => t[pos]).filter((c) => c != null);
    if (col.length < n * 0.9) break;
    const counts = new Map(); for (const c of col) counts.set(c, (counts.get(c) || 0) + 1);
    const k = counts.size, m = col.length;
    let pDist = 0, pTrans = 0;
    if (k > 1) {
      const exp = m / k; let chi = 0; for (const v of counts.values()) chi += (v - exp) ** 2 / exp;
      pDist = chiP(chi, k - 1);
      let same = 0; for (let i = 1; i < m; i++) if (col[i] === col[i - 1]) same++;
      const pSame = [...counts.values()].reduce((s, v) => s + (v / m) ** 2, 0);
      const exps = (m - 1) * pSame, sd = Math.sqrt((m - 1) * pSame * (1 - pSame)) || 1;
      pTrans = normP((same - exps) / sd);
    }
    chars.push({ pos, k, pDist, pTrans, pass: k > 1 && pDist >= sig && pTrans >= sig, bits: k > 1 ? Math.log2(k) : 0, alphabet: [...counts.keys()].sort() });
  }
  // bit-level: map each character to its index in that position's alphabet
  // and test every resulting bit across the samples.
  const bits = [];
  for (const c of chars) {
    if (c.k < 2) continue;
    const width = Math.ceil(Math.log2(c.k)); const index = new Map(c.alphabet.map((ch, i) => [ch, i]));
    for (let b = width - 1; b >= 0; b--) {
      const seq = list.map((t) => (index.get(t[c.pos]) >> b) & 1);
      const m = seq.length, ones = seq.reduce((s, v) => s + v, 0);
      const pMono = normP((ones - m / 2) / Math.sqrt(m / 4));
      let runs = 1; for (let i = 1; i < m; i++) if (seq[i] !== seq[i - 1]) runs++;
      // Wald-Wolfowitz runs test.
      const pi = ones / m; const a2 = 2 * m * m * pi * (1 - pi); const er = a2 / m + 1; const vr = (a2 * (a2 - m)) / (m * m * (m - 1));
      const pRuns = vr > 0 ? normP((runs - er) / Math.sqrt(vr)) : 0;
      bits.push({ label: `${c.pos}.${b}`, pos: c.pos, ones: pi, pMono, pRuns, pass: pMono >= sig && pRuns >= sig });
    }
  }
  // FIPS 140-2 tests on the concatenated bit stream (first 20,000 bits).
  const stream = []; outer: for (let i = 0; i < n; i++) for (const c of chars) { if (c.k < 2) continue; const width = Math.ceil(Math.log2(c.k)); const idx = c.alphabet.indexOf(list[i][c.pos]); for (let b = width - 1; b >= 0; b--) { stream.push((idx >> b) & 1); if (stream.length >= 20000) break outer; } }
  let fips = null;
  if (stream.length >= 20000) {
    const ones = stream.reduce((s, v) => s + v, 0);
    const nib = new Array(16).fill(0); for (let i = 0; i < 20000; i += 4) nib[stream[i] * 8 + stream[i + 1] * 4 + stream[i + 2] * 2 + stream[i + 3]]++;
    const poker = (16 / 5000) * nib.reduce((s, v) => s + v * v, 0) - 5000;
    const runCounts = [[0, 0, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0]]; let longest = 0, run = 1;
    for (let i = 1; i <= 20000; i++) { if (i < 20000 && stream[i] === stream[i - 1]) run++; else { runCounts[stream[i - 1]][Math.min(run, 6) - 1]++; longest = Math.max(longest, run); run = 1; } }
    const bounds = [[2315, 2685], [1114, 1386], [527, 723], [240, 384], [103, 209], [103, 209]];
    const runsOk = runCounts.every((rc) => rc.every((v, i) => v >= bounds[i][0] && v <= bounds[i][1]));
    fips = { monobit: { value: ones, pass: ones > 9725 && ones < 10275 }, poker: { value: poker.toFixed(2), pass: poker > 2.16 && poker < 46.17 }, runs: { pass: runsOk }, longRuns: { value: longest, pass: longest < 26 } };
  }
  const charBits = chars.filter((c) => c.pass).reduce((s, c) => s + c.bits, 0);
  const bitBits = bits.filter((b) => b.pass).length;
  const effective = Math.min(charBits, bitBits);
  const quality = effective >= 64 ? 'excellent' : effective >= 40 ? 'reasonable' : effective >= 20 ? 'poor' : 'extremely poor';
  return { n, maxLen, chars, bits, fips, charBits, bitBits, effective, quality, reliability: n >= 20000 ? 'The sample is large enough for reliable results.' : n >= 1000 ? `Based on ${n} tokens. 20,000 give the most reliable result.` : `Only ${n} tokens: treat the result as indicative. 20,000 give the most reliable result.` };
}

const Tokens = (() => {
  const section = $('#tokens');
  section.append(h(`<div class="bar"><div class="tabs modes" style="border:1px solid var(--line);border-radius:4px"><button data-m="live" class="on">Live capture</button><button data-m="manual">Manual load</button></div>
    <span class="hint" data-a="status"></span><div class="spacer"></div>
    <label class="chk"><input type="checkbox" data-a="b64"> Base64-decode tokens first</label>
    <label class="chk"><input type="checkbox" data-a="pad"> Pad short tokens</label>
    <label class="chk"><input type="checkbox" data-a="auto" checked> Auto-analyze</label>
    <button class="btn primary" data-a="analyze">Analyze now</button></div>`));
  const top = el('div', 'row'); top.style.height = '42%'; top.style.flex = 'none';
  const live = h(`<div class="row"><div class="row" data-a="ed"></div>
    <div class="col" style="width:360px;flex:none;padding:10px 14px;overflow:auto;gap:4px">
      <div class="field"><span>Target</span><input type="text" data-a="target" placeholder="https://host"></div>
      <div class="field"><span>Token location in the response</span>
        <label class="chk"><input type="radio" name="tl" value="cookie" checked> Cookie:</label><div class="inline"><input type="text" list="tl-cookies" data-a="cookie" placeholder="cookie name" style="flex:1"><button class="btn small" data-a="detect">Detect</button></div><datalist id="tl-cookies"></datalist>
        <label class="chk"><input type="radio" name="tl" value="regex"> Custom regex (first group):</label><input type="text" data-a="regex" placeholder='name="csrf" value="([^"]+)"'></div>
      <div class="inline"><span>Samples</span><input type="number" data-a="count" value="2000" min="100" max="50000"><span>Threads</span><input type="number" data-a="threads" value="10" min="1" max="50"></div>
      <div class="inline" style="margin-top:8px"><button class="btn primary" data-a="start">Start live capture</button><button class="btn" data-a="stop" disabled>Stop</button></div>
      <div class="hint" data-a="prog"></div></div></div>`);
  const manual = h(`<div class="col" style="flex:1;padding:10px"><p class="hint" style="margin:0 0 6px">Paste tokens, one per line, or load them from a file.</p><textarea class="plain" data-a="manual" style="flex:1;resize:none"></textarea><div class="inline" style="margin-top:6px"><button class="btn" data-a="load">Load file…</button><button class="btn" data-a="clear">Clear</button></div></div>`);
  manual.style.display = 'none';
  top.append(live, manual);
  const hs = el('div', 'hsplit');
  const res = el('div', 'col'); res.style.flex = '1';
  section.append(top, hs, res);
  splitter(hs, top, 'h', 'tokens');
  const q = (a) => $(`[data-a=${a}]`, section);
  const ED = new MessageEditor(q('ed'), { title: 'Request', id: 'tok', editable: true, base: () => q('target').value.trim() });
  ED.setText('GET / HTTP/1.1\nHost: example.com\n\n', 'request');
  let mode = 'live', capture = null, tokens = [];

  $$('[data-m]', section).forEach((b) => b.onclick = () => { mode = b.dataset.m; $$('[data-m]', section).forEach((x) => x.classList.toggle('on', x === b)); live.style.display = mode === 'live' ? '' : 'none'; manual.style.display = mode === 'manual' ? '' : 'none'; bus.emit('refit'); });
  const loc = () => $$('input[name=tl]', section).find((r) => r.checked).value;
  q('detect').onclick = async () => {
    try {
      const msg = ED.parse(q('target').value.trim());
      const d = await postJson('/api/replay', Object.assign({}, msg, { follow: 'never' }));
      const names = (d.response?.headers || []).filter(([k]) => /^set-cookie$/i.test(k)).map(([, v]) => v.split('=')[0].trim());
      $('#tl-cookies').replaceChildren(...names.map((n) => { const o = el('option'); o.value = n; return o; }));
      if (names.length) { q('cookie').value = names[0]; toast(`Found cookies: ${names.join(', ')}`, true); } else toast('The response sets no cookies; use a custom regex', true);
    } catch (e) { toast(e.message); }
  };
  q('start').onclick = async () => {
    let msg; try { msg = ED.parse(q('target').value.trim()); } catch (e) { return toast(e.message); }
    try {
      const r = await postJson('/api/tokens/capture', { request: msg, location: { kind: loc(), name: q('cookie').value, regex: q('regex').value }, count: +q('count').value, concurrency: +q('threads').value });
      capture = r.id; tokens = []; q('start').disabled = true; q('stop').disabled = false; q('prog').textContent = 'Starting…';
    } catch (e) { toast(e.message); }
  };
  q('stop').onclick = () => { if (capture != null) api(`/api/tokens/${capture}/stop`, { method: 'POST' }); };
  const pull = throttle(async () => {
    if (capture == null) return;
    const d = await api(`/api/tokens/${capture}?from=${tokens.length}`); tokens.push(...d.tokens);
    const c = d.capture; q('prog').textContent = `${c.count.toLocaleString()} of ${c.target.toLocaleString()} tokens · ${c.requests} requests · ${c.errors} without a token${c.done ? ' · finished' : ''}`;
    if (c.done) { q('start').disabled = false; q('stop').disabled = true; capture = null; }
    if (q('auto').checked && (c.done || tokens.length % 500 < 50) && tokens.length >= 100) analyze();
  }, 500);
  bus.on('tokens', (c) => { if (c.id === capture) pull(); });
  q('load').onclick = () => { const i = el('input'); i.type = 'file'; i.onchange = async () => { q('manual').value = await i.files[0].text(); }; i.click(); };
  q('clear').onclick = () => { q('manual').value = ''; };
  q('analyze').onclick = () => analyze();

  // ---- results ----
  const rtabs = h(`<div class="tabs subtabs"><button data-r="summary" class="on">Summary</button><button data-r="char">Character-level analysis</button><button data-r="bit">Bit-level analysis</button><button data-r="list">Tokens</button></div>`);
  const rbody = el('div'); rbody.style.cssText = 'flex:1;overflow:auto;padding:12px 16px';
  res.append(rtabs, rbody);
  let view = 'summary', last = null;
  $$('[data-r]', rtabs).forEach((b) => b.onclick = () => { view = b.dataset.r; $$('[data-r]', rtabs).forEach((x) => x.classList.toggle('on', x === b)); render(); });
  function analyze() {
    const list = mode === 'manual' ? q('manual').value.split('\n') : tokens;
    last = analyzeTokens(list, { b64: q('b64').checked, pad: q('pad').checked });
    last.tokens = list.filter((t) => t.trim());
    q('status').textContent = last.error ? '' : `${last.n.toLocaleString()} tokens analysed`;
    render();
  }
  function chart(items, label, values, height = 150) {
    const c = el('canvas'); const w = Math.max(400, Math.min(1400, items.length * 14)); c.width = w * devicePixelRatio; c.height = height * devicePixelRatio; c.style.width = w + 'px'; c.style.height = height + 'px';
    const g = c.getContext('2d'); g.scale(devicePixelRatio, devicePixelRatio);
    const css = getComputedStyle(document.documentElement);
    const bw = (w - 40) / Math.max(1, items.length);
    g.fillStyle = css.getPropertyValue('--dim'); g.font = '10px system-ui'; g.fillText('p', 2, 10);
    items.forEach((it, i) => {
      const p = Math.max(1e-6, Math.min(1, values(it)));
      const hgt = (Math.log10(p) + 6) / 6 * (height - 24);
      g.fillStyle = it.pass ? css.getPropertyValue('--ok') : css.getPropertyValue('--bad');
      g.fillRect(30 + i * bw + 1, height - 14 - hgt, Math.max(1, bw - 2), hgt);
      if (items.length <= 64 || i % Math.ceil(items.length / 64) === 0) { g.fillStyle = css.getPropertyValue('--dim'); g.fillText(label(it), 30 + i * bw, height - 2); }
    });
    const y = height - 14 - (Math.log10(0.01) + 6) / 6 * (height - 24);
    g.strokeStyle = css.getPropertyValue('--warn'); g.setLineDash([4, 3]); g.beginPath(); g.moveTo(28, y); g.lineTo(w, y); g.stroke();
    g.fillStyle = css.getPropertyValue('--warn'); g.fillText('1%', 2, y + 3);
    return c;
  }
  function render() {
    rbody.replaceChildren();
    if (!last) { rbody.append(el('div', 'empty', 'Capture or load tokens, then analyze. At least 100 are needed; 20,000 give a reliable result.')); return; }
    if (last.error) { rbody.append(el('div', 'empty', last.error)); return; }
    const L = last;
    if (view === 'summary') {
      const color = L.quality === 'excellent' ? 'var(--ok)' : L.quality === 'reasonable' ? 'var(--warn)' : 'var(--bad)';
      rbody.append(h(`<div><h2 style="margin:0 0 6px;font-size:18px">Overall result</h2><p style="font-size:15px">The quality of randomness within the sample is estimated to be <b data-x="q"></b>.</p>
        <p>At a significance level of 1%, the effective entropy is estimated at <b data-x="e"></b> bits (character-level: <span data-x="c"></span> bits, bit-level: <span data-x="b"></span> bits).</p><p class="hint" data-x="r"></p>
        <h3 style="font-size:13px;color:var(--accent);margin-top:18px">FIPS 140-2 tests on the first 20,000 bits</h3><div data-x="f"></div>
        <h3 style="font-size:13px;color:var(--accent);margin-top:18px">Sample</h3><p data-x="s"></p></div>`));
      $('[data-x=q]', rbody).textContent = L.quality; $('[data-x=q]', rbody).style.color = color;
      $('[data-x=e]', rbody).textContent = Math.round(L.effective); $('[data-x=c]', rbody).textContent = L.charBits.toFixed(1); $('[data-x=b]', rbody).textContent = L.bitBits;
      $('[data-x=r]', rbody).textContent = L.reliability;
      $('[data-x=s]', rbody).textContent = `${L.n.toLocaleString()} tokens, up to ${L.maxLen} characters, ${L.chars.length} character positions analysed, ${L.bits.length} bits.`;
      const f = $('[data-x=f]', rbody);
      if (!L.fips) f.textContent = 'Not enough bits yet (needs 20,000).';
      else { const t = el('table', 'rules'); t.style.maxWidth = '520px'; t.append(h('<tr><th>Test</th><th>Value</th><th>Result</th></tr>')); for (const [k, v] of Object.entries({ 'Monobit': L.fips.monobit, 'Poker': L.fips.poker, 'Runs': L.fips.runs, 'Long runs': L.fips.longRuns })) { const tr = el('tr'); tr.append(el('td', null, k), el('td', null, v.value ?? ''), el('td', v.pass ? 's2' : 'serr', v.pass ? 'Pass' : 'Fail')); t.append(tr); } f.append(t); }
    } else if (view === 'char') {
      rbody.append(el('p', 'hint', 'Per character position: chi-square test of the character distribution, and a test of how often the character changes between consecutive tokens. Bars show the lower of the two p-values (log scale); green passed at 1%.'));
      rbody.append(chart(L.chars, (c) => String(c.pos), (c) => Math.min(c.pDist, c.pTrans)));
      const t = el('table', 'rules'); t.append(h('<tr><th>Position</th><th>Characters seen</th><th>Distribution p</th><th>Transitions p</th><th>Bits</th><th>Result</th></tr>'));
      for (const c of L.chars) { const tr = el('tr'); tr.append(el('td', null, c.pos), el('td', null, c.k), el('td', null, c.pDist.toFixed(4)), el('td', null, c.pTrans.toFixed(4)), el('td', null, c.bits.toFixed(2)), el('td', c.pass ? 's2' : 'serr', c.pass ? 'Pass' : 'Fail')); t.append(tr); }
      rbody.append(t);
    } else if (view === 'bit') {
      rbody.append(el('p', 'hint', 'Each character is mapped to its index in that position\'s alphabet; each resulting bit is tested across all tokens with a monobit (frequency) test and a runs test. Labels are position.bit.'));
      rbody.append(chart(L.bits, (b) => b.label, (b) => Math.min(b.pMono, b.pRuns)));
      const t = el('table', 'rules'); t.append(h('<tr><th>Bit</th><th>Ones</th><th>Monobit p</th><th>Runs p</th><th>Result</th></tr>'));
      for (const b of L.bits) { const tr = el('tr'); tr.append(el('td', null, b.label), el('td', null, (b.ones * 100).toFixed(1) + '%'), el('td', null, b.pMono.toFixed(4)), el('td', null, b.pRuns.toFixed(4)), el('td', b.pass ? 's2' : 'serr', b.pass ? 'Pass' : 'Fail')); t.append(tr); }
      rbody.append(t);
    } else {
      const ta = el('textarea', 'plain'); ta.readOnly = true; ta.style.height = '100%'; ta.value = L.tokens.join('\n'); rbody.append(ta);
      const b = el('button', 'btn', 'Save tokens'); b.onclick = () => downloadText('tokens.txt', ta.value); rbody.prepend(b);
    }
  }
  render();
  SEND.tokens = (req) => {
    if (!req) return toast('Select a request first');
    q('target').value = splitUrl(req.url).origin; ED.setText(toRaw(req), 'request', req);
    $$('[data-m]', section)[0].click();
    if (isMain('tokens')) return; flashTab('tokens'); toast('Sent to Token Analyzer', true);
  };
  return { analyze: (list) => analyzeTokens(list) };
})();
