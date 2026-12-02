'use strict';
// Shared building blocks: DOM helpers, API client, message formatting, the
// message editor, inspector, virtualised table, menus, modals, actions,
// hotkeys and the command palette.

// ============================ DOM & utilities ============================
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
// Build a DOM fragment from a static template (never pass user data in here).
function h(html) { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstElementChild; }
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const store = {
  get(k, d) { try { const v = localStorage.getItem('sp:' + k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem('sp:' + k, JSON.stringify(v)); } catch (e) {} },
};
const bus = { h: {}, on(t, f) { (this.h[t] ||= []).push(f); }, emit(t, ...a) { (this.h[t] || []).forEach((f) => { try { f(...a); } catch (e) { console.error(e); } }); } };
const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
function throttle(fn, ms) {
  let t = null, again = false;
  const run = () => { if (t) { again = true; return; } fn(); t = setTimeout(() => { t = null; if (again) { again = false; run(); } }, ms); };
  return run;
}
const fmtSize = (n) => n == null ? '' : n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' kB' : (n / 1048576).toFixed(1) + ' MB';
const clock = (ts) => new Date(ts).toTimeString().slice(0, 8);
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function toast(msg, info) {
  const t = $('#toast'); t.textContent = msg; t.className = info ? 'info' : ''; t.style.display = 'block';
  clearTimeout(toast.timer); toast.timer = setTimeout(() => t.style.display = 'none', info ? 1800 : 4500);
}
async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(await r.text() || r.statusText);
  const ct = r.headers.get('content-type') || '';
  return ct.includes('json') ? r.json() : r.text();
}
const postJson = (path, body, method = 'POST') => api(path, { method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const copyText = (text, what) => navigator.clipboard.writeText(text).then(() => toast((what || 'Text') + ' copied', true), () => toast('Clipboard is not available'));
function download(url) { const a = el('a'); a.href = url; a.download = ''; document.body.append(a); a.click(); a.remove(); }
function downloadText(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type: type || 'text/plain' }));
  const a = el('a'); a.href = url; a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ============================ encodings ============================
const TE = new TextEncoder();
function bytesToLatin1(b) { let s = ''; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192)); return s; }
const latin1ToBytes = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 255);
function bytesToText(b) { try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch (e) { return bytesToLatin1(b); } }
const isUtf8 = (b) => { try { new TextDecoder('utf-8', { fatal: true }).decode(b); return true; } catch (e) { return false; } };
const bytesToB64 = (b) => btoa(bytesToLatin1(b));
function b64ToBytes(s) {
  s = s.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return latin1ToBytes(atob(s));
}
const hexOf = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
function pctDecodeBytes(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '%' && /^[0-9a-fA-F]{2}$/.test(s.substr(i + 1, 2))) { out.push(parseInt(s.substr(i + 1, 2), 16)); i += 2; }
    else if (c === '+') out.push(32);
    else out.push(...TE.encode(c));
  }
  return Uint8Array.from(out);
}
const HTML_NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®' };
const CODEC = {
  urlAll: (s) => [...TE.encode(s)].map((b) => '%' + b.toString(16).padStart(2, '0')).join(''),
  urlKey: (s) => s.replace(/[\s%&=?#+;:/\\"'<>{}|^`[\]]/g, (c) => [...TE.encode(c)].map((b) => '%' + b.toString(16).toUpperCase().padStart(2, '0')).join('')),
  urlDec: (s) => bytesToText(pctDecodeBytes(s)),
  htmlKey: (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#x27;' })[c]),
  htmlAll: (s) => [...s].map((c) => '&#x' + c.codePointAt(0).toString(16) + ';').join(''),
  htmlDec: (s) => s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === '#') { const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); try { return String.fromCodePoint(n); } catch (x) { return m; } }
    return HTML_NAMED[e.toLowerCase()] ?? m;
  }),
  b64Enc: (s) => bytesToB64(TE.encode(s)),
  b64Dec: (s) => bytesToText(b64ToBytes(s)),
};

// Compact MD5 (crypto.subtle has no MD5).
function md5(bytes) {
  const K = new Uint32Array(64), S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0;
  const len = bytes.length, n = ((len + 8) >> 6) + 1, w = new Uint32Array(n * 16);
  for (let i = 0; i < len; i++) w[i >> 2] |= bytes[i] << ((i % 4) * 8);
  w[len >> 2] |= 0x80 << ((len % 4) * 8);
  w[n * 16 - 2] = (len * 8) >>> 0; w[n * 16 - 1] = Math.floor(len / 0x20000000);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  for (let j = 0; j < n * 16; j += 16) {
    let a = a0, b = b0, c = c0, d = d0;
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (b & c) | (~b & d); g = i; }
      else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
      else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
      else { f = c ^ (b | ~d); g = (7 * i) % 16; }
      const t = d; d = c; c = b;
      const x = (a + f + K[i] + w[j + g]) >>> 0, s = S[(i >> 4) * 4 + (i % 4)];
      b = (b + ((x << s) | (x >>> (32 - s)))) >>> 0; a = t;
    }
    a0 = (a0 + a) >>> 0; b0 = (b0 + b) >>> 0; c0 = (c0 + c) >>> 0; d0 = (d0 + d) >>> 0;
  }
  const out = new Uint8Array(16);
  [a0, b0, c0, d0].forEach((v, i) => { for (let k = 0; k < 4; k++) out[i * 4 + k] = (v >>> (8 * k)) & 255; });
  return out;
}
async function hashBytes(alg, bytes) {
  if (alg === 'MD5') return md5(bytes);
  return new Uint8Array(await crypto.subtle.digest(alg, bytes));
}

// ============================ HTTP message text ============================
const REASON = { 100: 'Continue', 101: 'Switching Protocols', 200: 'OK', 201: 'Created', 202: 'Accepted', 204: 'No Content', 206: 'Partial Content',
  301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect',
  400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 409: 'Conflict', 418: "I'm a teapot",
  422: 'Unprocessable Entity', 429: 'Too Many Requests', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout' };
// "https://host:1/a?b" -> { origin: "https://host:1", path: "/a?b" } without normalising the path.
function splitUrl(url) {
  const s = url.indexOf('://'); const from = s < 0 ? 0 : s + 3;
  let i = from; while (i < url.length && url[i] !== '/' && url[i] !== '?' && url[i] !== '#') i++;
  const rest = url.slice(i);
  return { origin: url.slice(0, i), path: rest === '' ? '/' : (rest[0] === '/' ? rest : '/' + rest) };
}
const binNote = (m) => `[binary body, ${m.body_size} bytes: left unchanged unless you edit this line]`;
function toRaw(m) {
  if (!m) return '';
  if (m.kind === 'ws') return m.body_b64 != null ? binNote(m) : (m.body_text || '');
  const first = m.kind === 'request' ? `${m.method} ${splitUrl(m.url).path} HTTP/1.1`
    : `HTTP/1.1 ${m.status}${REASON[m.status] ? ' ' + REASON[m.status] : ''}`;
  const body = m.body_b64 != null ? binNote(m) : (m.body_text || '');
  return [first, ...m.headers.map(([k, v]) => `${k}: ${v}`), '', body].join('\n');
}
function splitHead(text) {
  const cut = text.indexOf('\n\n');
  return cut < 0 ? [text, null] : [text.slice(0, cut), text.slice(cut + 2)];
}
// base: origin ("https://host") that a relative request target is resolved against.
function fromRaw(text, kind, orig, base) {
  if (kind === 'ws') {
    const m = { kind: 'ws', method: orig && orig.method, url: orig && orig.url, headers: [] };
    if (orig && orig.body_b64 != null && text === binNote(orig)) m.body_b64 = orig.body_b64; else m.body_text = text;
    return m;
  }
  text = text.replace(/\r\n/g, '\n');
  const [head, body] = splitHead(text);
  const lines = head.split('\n');
  const first = (lines.shift() || '').trim();
  const m = { kind, headers: [] };
  for (const line of lines) {
    if (!line.trim()) continue;
    const c = line.indexOf(':');
    if (c < 1) throw new Error('Bad header line: ' + line);
    m.headers.push([line.slice(0, c).trim(), line.slice(c + 1).trim()]);
  }
  if (kind === 'request') {
    const parts = first.split(/\s+/);
    if (parts.length < 2) throw new Error('First line must be: METHOD /path HTTP/1.1');
    m.method = parts[0];
    const target = parts[1];
    if (/^https?:\/\//i.test(target)) m.url = target;
    else {
      // Without an explicit target, use the original message's origin, then the Host header.
      if (!base && orig && orig.url && /^https?:\/\//i.test(orig.url)) base = splitUrl(orig.url).origin;
      if (!base) { const host = (m.headers.find(([k]) => k.toLowerCase() === 'host') || [])[1]; if (host) base = (/:80$/.test(host) ? 'http://' : 'https://') + host; }
      if (!base || !/^https?:\/\/[^/]+/i.test(base)) throw new Error('Target must look like https://host[:port]');
      m.url = base.replace(/\/+$/, '') + (target[0] === '/' ? '' : '/') + target;
    }
  } else {
    const code = first.match(/\b(\d{3})\b/);
    if (!code) throw new Error('First line must contain a status code, e.g. HTTP/1.1 200 OK');
    m.status = Number(code[1]);
  }
  if (orig && orig.body_b64 != null && body === binNote(orig)) m.body_b64 = orig.body_b64;
  else m.body_text = body || '';
  return m;
}
const hdr = (m, name) => { const x = m && m.headers.find(([k]) => k.toLowerCase() === name); return x ? x[1] : ''; };

// Re-indent JSON without re-serialising values, so numbers and key order are untouched.
function formatJson(src) {
  let out = '', depth = 0, inStr = false;
  const nl = () => '\n' + '  '.repeat(depth);
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inStr) { out += c; if (c === '\\') out += src[++i] ?? ''; else if (c === '"') inStr = false; continue; }
    if (c === '"') { inStr = true; out += c; }
    else if (c === '{' || c === '[') {
      let j = i + 1; while (j < src.length && /\s/.test(src[j])) j++;
      if (src[j] === (c === '{' ? '}' : ']')) { out += c + src[j]; i = j; } else { depth++; out += c + nl(); }
    }
    else if (c === '}' || c === ']') { depth = Math.max(0, depth - 1); out += nl() + c; }
    else if (c === ',') out += c + nl();
    else if (c === ':') out += ': ';
    else if (!/\s/.test(c)) out += c;
  }
  return out;
}
function formatXml(src) {
  if (src.length > 500000) return src;
  let depth = 0;
  const parts = src.replace(/>\s*</g, '><').split(/(?=<)|(?<=>)/);
  return parts.map((p) => {
    const t = p.trim(); if (!t) return '';
    if (/^<\//.test(t)) depth = Math.max(0, depth - 1);
    const line = '  '.repeat(depth) + t;
    if (/^<[^!?/][^>]*[^/]>$/.test(t) && !/^<(br|hr|img|input|meta|link|area|base|col|embed|source|track|wbr)\b/i.test(t)) depth++;
    return line;
  }).filter(Boolean).join('\n');
}
function prettyWs(text) {
  const t = text.trim();
  if (t[0] === '{' || t[0] === '[') { try { JSON.parse(t); return formatJson(t); } catch (e) {} }
  return text;
}
function prettify(text) {
  const [head, body] = splitHead(text);
  if (body == null) return text;
  const t = body.trim();
  if (!t) return text;
  if (t[0] === '{' || t[0] === '[') { try { JSON.parse(t); return head + '\n\n' + formatJson(t); } catch (e) { return text; } }
  const ct = (head.match(/^content-type:(.*)$/im) || [])[1] || '';
  if (/xml/i.test(ct) && t[0] === '<') return head + '\n\n' + formatXml(t);
  return text;
}

// ---- syntax colouring (returns HTML; everything not wrapped in a span is escaped) ----
function tok(text, re, fn) {
  let out = '', last = 0, m;
  re.lastIndex = 0;
  while ((m = re.exec(text))) {
    if (m[0] === '') { re.lastIndex++; continue; }
    out += esc(text.slice(last, m.index)) + fn(m);
    last = m.index + m[0].length;
  }
  return out + esc(text.slice(last));
}
const span = (cls, s) => s ? `<span class="${cls}">${esc(s)}</span>` : '';
function hlPairs(s, sep) {
  return s.split(sep).map((p) => {
    const eq = p.indexOf('=');
    return eq < 0 ? span('t-pn', p) : span('t-pn', p.slice(0, eq)) + '=' + span('t-pv', p.slice(eq + 1));
  }).join(esc(sep));
}
function hlBody(body, ctype) {
  const t = body.trimStart();
  if (ctype.includes('json') || t[0] === '{' || t[0] === '[')
    return tok(body, /("(?:\\.|[^"\\\n])*")(\s*:)?|\b(true|false|null)\b|-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/g,
      (m) => m[1] ? span(m[2] ? 't-pn' : 't-str', m[1]) + esc(m[2] || '') : span(m[3] ? 't-kw' : 't-num', m[0]));
  if (ctype.includes('x-www-form-urlencoded')) return hlPairs(body, '&');
  if (t[0] === '<') return tok(body, /(<\/?)([\w:.-]+)|<!--[\s\S]*?-->|("[^"\n]*")/g, (m) => m[2] ? esc(m[1]) + span('t-hn', m[2]) : m[3] ? span('t-str', m[3]) : span('t-dim', m[0]));
  return esc(body);
}
function highlight(text, kind) {
  if (kind === 'ws') return hlBody(text, '');
  const [head, body] = splitHead(text);
  const lines = head.split('\n');
  const out = [];
  const first = lines[0] || '';
  let m;
  if (kind === 'request' && (m = first.match(/^(\S+)(\s+)(\S*)(.*)$/))) {
    const q = m[3].indexOf('?');
    const target = q < 0 ? esc(m[3]) : esc(m[3].slice(0, q)) + '?' + hlPairs(m[3].slice(q + 1), '&');
    out.push(span('t-kw', m[1]) + esc(m[2]) + target + span('t-dim', m[4]));
  } else if (kind === 'response' && (m = first.match(/^(\S+\s+)(\d{3})(.*)$/))) {
    out.push(span('t-dim', m[1]) + span('s' + m[2][0], m[2]) + esc(m[3]));
  } else out.push(esc(first));
  let ctype = '';
  for (let i = 1; i < lines.length; i++) {
    const l = lines[i]; const c = l.indexOf(':');
    if (c < 1) { out.push(esc(l)); continue; }
    const name = l.slice(0, c), val = l.slice(c + 1);
    if (/^content-type$/i.test(name)) ctype = val.toLowerCase();
    out.push(span('t-hn', name) + ':' + (/^cookie$/i.test(name) ? hlPairs(val, ';') : esc(val)));
  }
  return out.join('\n') + (body == null ? '' : '\n\n' + hlBody(body, ctype));
}
const highlightPositions = (text) => tok(text, /§[^§]*§/g, (m) => `<span class="pos">${esc(m[0])}</span>`);

// ---- hex view ----
function msgBytes(text, orig) {
  const [head, body] = splitHead(text);
  const h1 = TE.encode(head.replace(/\n/g, '\r\n') + (body == null ? '' : '\r\n\r\n'));
  let b;
  if (orig && orig.body_b64 != null && body === binNote(orig)) b = b64ToBytes(orig.body_b64);
  else b = TE.encode(body || '');
  const all = new Uint8Array(h1.length + b.length); all.set(h1); all.set(b, h1.length);
  return all;
}
function hexdump(bytes) {
  const LIMIT = 64 * 1024, n = Math.min(bytes.length, LIMIT), rows = [];
  for (let o = 0; o < n; o += 16) {
    let hex = '', asc = '';
    for (let i = 0; i < 16; i++) {
      if (o + i < n) { const v = bytes[o + i]; hex += v.toString(16).padStart(2, '0') + ' '; asc += v >= 32 && v < 127 ? String.fromCharCode(v) : '.'; }
      else hex += '   ';
      if (i === 7) hex += ' ';
    }
    rows.push(o.toString(16).padStart(8, '0') + '  ' + hex + ' ' + asc);
  }
  if (bytes.length > LIMIT) rows.push('', `… ${bytes.length - LIMIT} more bytes not shown`);
  return rows.join('\n');
}

// Change GET <-> POST, moving parameters between the query string and body.
function toggleMethod(text) {
  const [head, body] = splitHead(text.replace(/\r\n/g, '\n'));
  const lines = head.split('\n');
  const m = lines[0].match(/^(\S+)\s+(\S+)(.*)$/);
  if (!m) return text;
  const drop = (re) => { for (let i = lines.length - 1; i > 0; i--) if (re.test(lines[i])) lines.splice(i, 1); };
  if (m[1].toUpperCase() === 'GET') {
    const q = m[2].indexOf('?');
    const path = q < 0 ? m[2] : m[2].slice(0, q), query = q < 0 ? '' : m[2].slice(q + 1);
    lines[0] = `POST ${path}${m[3]}`;
    drop(/^content-(type|length):/i);
    lines.push('Content-Type: application/x-www-form-urlencoded', `Content-Length: ${TE.encode(query).length}`);
    return lines.join('\n') + '\n\n' + query;
  }
  const params = (body || '').trim();
  const sep = m[2].includes('?') ? '&' : '?';
  lines[0] = `GET ${m[2]}${params ? sep + params : ''}${m[3]}`;
  drop(/^content-(type|length):/i);
  return lines.join('\n') + '\n\n';
}

// ============================ MessageEditor ============================
let ACTIVE_ED = null;
const ALL_EDITORS = [];
class MessageEditor {
  constructor(host, o) {
    ALL_EDITORS.push(this); this.extViews = {};
    this.o = Object.assign({ title: 'Message', id: 'msg', editable: false, positions: false }, o);
    this.editable = this.o.editable;
    this.kind = 'request'; this.orig = null; this.text = ''; this.isMsg = false;
    this.versions = null; this.ver = 'edited'; this.hits = []; this.cur = 0;
    this.mode = this.o.positions ? 'raw' : store.get('mode:' + this.o.id, 'pretty');
    this.prettyDirty = false; this.dirty = false; this.onchange = null; this.onselect = null;
    const root = el('div', 'me'); this.root = root;
    const bar = el('div', 'mebar');
    const modes = el('div', 'tabs modes'); this.modeBtns = {}; this.modesEl = modes;
    for (const m of this.o.positions ? [] : ['pretty', 'raw', 'hex', 'render']) {
      const b = el('button', null, m[0].toUpperCase() + m.slice(1)); b.onclick = () => this.setMode(m);
      this.modeBtns[m] = b; modes.append(b);
    }
    this.verBox = el('div', 'tabs modes vers'); this.verBox.style.display = 'none'; this.verBtns = {};
    for (const v of ['original', 'edited']) {
      const b = el('button', null, v[0].toUpperCase() + v.slice(1)); b.onclick = () => this.showVersion(v);
      this.verBtns[v] = b; this.verBox.append(b);
    }
    this.info = el('span', 'meinfo');
    this.wrapBtn = el('button', 'mini', '↵'); this.wrapBtn.title = 'Toggle line wrap';
    this.wrapBtn.onclick = () => { const nw = !this.ed.classList.contains('nowrap'); this.ed.classList.toggle('nowrap', nw); store.set('nowrap', nw); this.wrapBtn.classList.toggle('on', !nw); this.fit(); };
    bar.append(el('span', 'metitle', this.o.title), modes, this.verBox, el('span', 'spacer'), this.info, this.wrapBtn);
    this.ed = el('div', 'ed'); this.hl = el('pre', 'hl'); this.mk = el('pre', 'mk'); this.ta = el('textarea');
    this.hex = el('pre', 'hex'); this.frame = el('iframe', 'rframe'); this.frame.setAttribute('sandbox', '');
    // Editable hex (request/response bytes) for editable editors.
    this.hexTa = el('textarea', 'hexta'); this.hexTa.spellcheck = false;
    this.hexTa.addEventListener('input', debounce(() => this.applyHex(), 400));
    this.ta.spellcheck = false; this.ta.readOnly = !this.editable; this.ta.setAttribute('autocomplete', 'off');
    const nowrap = store.get('nowrap', false); this.ed.classList.toggle('nowrap', nowrap); this.wrapBtn.classList.toggle('on', !nowrap);
    this.ed.append(this.hl, this.mk, this.ta, this.hex, this.hexTa, this.frame);
    // search bar
    const sb = el('div', 'edsearch');
    this.sIn = el('input'); this.sIn.type = 'text'; this.sIn.placeholder = 'Search…';
    this.sCase = el('button', 'mini', 'Aa'); this.sCase.title = 'Case sensitive';
    this.sRe = el('button', 'mini', '.*'); this.sRe.title = 'Regex';
    this.sCount = el('span', 'cnt', '');
    const prev = el('button', 'mini', '↑'), next = el('button', 'mini', '↓'); prev.title = 'Previous match'; next.title = 'Next match (Enter)';
    sb.append(this.sIn, this.sCase, this.sRe, this.sCount, prev, next);
    root.append(bar, this.ed, sb); host.append(root);

    this.sCase.onclick = () => { this.sCase.classList.toggle('on'); this.cur = 0; this.paintMarks(true); };
    this.sRe.onclick = () => { this.sRe.classList.toggle('on'); this.cur = 0; this.paintMarks(true); };
    this.sIn.oninput = () => { this.cur = 0; this.paintMarks(true); };
    this.sIn.onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); this.gotoHit(e.shiftKey ? -1 : 1); } if (e.key === 'Escape') { this.sIn.value = ''; this.paintMarks(); this.ta.focus(); } };
    prev.onclick = () => this.gotoHit(-1); next.onclick = () => this.gotoHit(1);
    this.ta.addEventListener('input', () => {
      this.dirty = true; if (this.mode === 'pretty') this.prettyDirty = true;
      this.paint(); if (this.onchange) this.onchange();
    });
    this.ta.addEventListener('scroll', () => this.syncScroll());
    this.ta.addEventListener('focus', () => { ACTIVE_ED = this; });
    const sel = () => { if (this.onselect) this.onselect(this.ta.value.slice(this.ta.selectionStart, this.ta.selectionEnd)); };
    this.ta.addEventListener('select', sel); this.ta.addEventListener('mouseup', sel); this.ta.addEventListener('keyup', sel);
    this.ta.addEventListener('contextmenu', (e) => { e.preventDefault(); ACTIVE_ED = this; showMenu(e.clientX, e.clientY, editorMenu(this)); });
    new ResizeObserver(() => this.fit()).observe(this.ed);
    this.show();
  }
  // Show a message object ({kind, …}) or, with msg == null, a dimmed note.
  set(msg, note, keepVersions) {
    if (!keepVersions) { this.versions = null; this.verBox.style.display = 'none'; }
    this.orig = msg; this.isMsg = !!msg; if (msg) this.kind = msg.kind;
    this.text = msg ? toRaw(msg) : (note || '');
    this.dirty = false; this.prettyDirty = false; this.show(); this.ta.scrollTop = 0; this.hex.scrollTop = 0; this.fit();
    // Re-measure once laid out, so the highlight layer always lines up.
    requestAnimationFrame(() => this.fit());
    if (this.sIn.value) { this.cur = 0; this.gotoHit(0, true); }
  }
  // Original/Edited toggle for messages modified in flight.
  setVersions(original, edited) {
    if (!original) return this.set(edited);
    this.versions = { original, edited }; this.verBox.style.display = '';
    this.showVersion(this.ver || 'edited');
  }
  showVersion(v) {
    this.ver = v; for (const k in this.verBtns) this.verBtns[k].classList.toggle('on', k === v);
    this.set(this.versions[v], null, true);
  }
  // Show already-rendered message text.
  setText(text, kind, orig) {
    this.orig = orig || null; this.isMsg = true; this.kind = kind; this.text = text;
    this.dirty = false; this.prettyDirty = false; this.show(); this.ta.scrollTop = 0;
  }
  // The message text as it should be sent: the original unless the user typed.
  current() { return (this.mode === 'raw' || this.mode === 'render' || (this.mode === 'pretty' && this.prettyDirty)) ? (this.mode === 'render' ? this.text : this.ta.value) : this.text; }
  parse(base) { return fromRaw(this.current(), this.kind, this.orig, base); }
  // Bytes edited in the hex view become the message text (binary bodies
  // are kept as base64 behind the usual placeholder line).
  applyHex() {
    const hx = this.hexTa.value.replace(/[^0-9a-f]/gi, '');
    if (hx.length % 2) return;
    const b = Uint8Array.from(hx.match(/../g) || [], (x) => parseInt(x, 16));
    let cut = -1; for (let i = 0; i + 3 < b.length; i++) if (b[i] === 13 && b[i + 1] === 10 && b[i + 2] === 13 && b[i + 3] === 10) { cut = i; break; }
    const head = bytesToLatin1(cut < 0 ? b : b.subarray(0, cut)).replace(/\r\n/g, '\n');
    const body = cut < 0 ? new Uint8Array() : b.subarray(cut + 4);
    let bodyText;
    if (isUtf8(body)) bodyText = new TextDecoder().decode(body);
    else { this.orig = Object.assign({}, this.orig || {}, { body_b64: bytesToB64(body), body_size: body.length }); bodyText = binNote(this.orig); }
    this.text = head + (cut < 0 ? '' : '\n\n' + bodyText);
    this.dirty = true; this.prettyDirty = false;
    this.hex.textContent = hexdump(b);
    if (this.onchange) this.onchange();
  }
  // Extra read-only view (from an extension): fn(text, kind) -> string.
  addView(name, fn) {
    if (this.o.positions || this.modeBtns[name]) return;
    this.extViews[name] = fn;
    const b = el('button', null, name); b.onclick = () => this.setMode(name); this.modeBtns[name] = b; this.modesEl.append(b);
    if (this.mode === name) this.show();
  }
  setMode(m) {
    if (m === 'render' && this.kind !== 'response') return toast('Render is available for responses', true);
    this.text = this.current(); this.prettyDirty = false; this.mode = m; store.set('mode:' + this.o.id, m); this.show();
  }
  show() {
    for (const m in this.modeBtns) this.modeBtns[m].classList.toggle('on', m === this.mode);
    if (this.modeBtns.render) this.modeBtns.render.style.display = this.kind === 'response' ? '' : 'none';
    let mode = this.mode === 'render' && this.kind !== 'response' ? 'pretty' : this.mode;
    if (!['pretty', 'raw', 'hex', 'render'].includes(mode) && !this.extViews[mode]) mode = 'pretty';
    // Booleans only: classList.toggle(name, undefined) flips the class instead of clearing it.
    const extView = !!this.extViews[mode] && !!this.isMsg;
    const hex = (mode === 'hex' || extView) && !!this.isMsg, render = mode === 'render' && !!this.isMsg;
    this.ed.classList.toggle('hexmode', hex); this.ed.classList.toggle('rendermode', render);
    if (extView) { let out; try { out = String(this.extViews[mode](this.text, this.kind)); } catch (e) { out = 'View error: ' + e.message; } this.hex.textContent = out; this.hex.style.whiteSpace = 'pre-wrap'; }
    else this.hex.style.whiteSpace = '';
    const hexEdit = mode === 'hex' && !!this.isMsg && !!this.editable && this.kind !== 'ws';
    this.ed.classList.toggle('hexedit', hexEdit);
    if (hexEdit) { const b = msgBytes(this.text, this.orig); this.hexTa.value = [...b].map((x, i) => x.toString(16).padStart(2, '0') + ((i + 1) % 16 === 0 ? '\n' : ' ')).join('').trim(); }
    if (mode === 'hex' && this.isMsg) this.hex.textContent = hexdump(this.kind === 'ws' ? (this.orig && this.orig.body_b64 != null && this.text === binNote(this.orig) ? b64ToBytes(this.orig.body_b64) : TE.encode(this.text)) : msgBytes(this.text, this.orig));
    if (render) this.renderFrame();
    const keep = this.ta.scrollTop;
    this.ta.value = mode === 'pretty' && this.isMsg ? (this.kind === 'ws' ? prettyWs(this.text) : prettify(this.text)) : this.text;
    this.paint(); this.ta.scrollTop = keep;
  }
  renderFrame() {
    const [head, body] = splitHead(this.text);
    const ct = ((head.match(/^content-type:(.*)$/im) || [])[1] || '').trim();
    const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">`;
    let doc;
    if (this.orig && this.orig.body_b64 != null && /^image\//i.test(ct)) doc = `${csp}<body style="margin:0;display:grid;place-items:center;min-height:100vh;background:#eee"><img src="data:${esc(ct.split(';')[0])};base64,${this.orig.body_b64}">`;
    else if (/html/i.test(ct)) doc = csp + (body || '');
    else doc = `${csp}<pre style="white-space:pre-wrap;font:12px monospace;margin:10px">${esc(body || '')}</pre>`;
    this.frame.srcdoc = doc;
  }
  paint() {
    const v = this.ta.value;
    const plain = !this.isMsg || v.length > 200000;
    this.ed.classList.toggle('plain', plain); this.ed.classList.toggle('note', !this.isMsg);
    if (plain) this.hl.textContent = '';
    else this.hl.innerHTML = (this.o.positions ? highlightPositions(v) : highlight(v, this.kind)) + '\n';
    this.paintMarks();
    this.fit();
  }
  matches() {
    const q = this.sIn.value;
    if (!q || this.mode === 'hex') return [];
    let re;
    try { re = new RegExp(this.sRe.classList.contains('on') ? q : escRe(q), this.sCase.classList.contains('on') ? 'g' : 'gi'); } catch (e) { return null; }
    const v = this.ta.value, out = []; let m;
    while ((m = re.exec(v)) && out.length < 5000) { if (m[0] === '') { re.lastIndex++; continue; } out.push([m.index, m.index + m[0].length]); }
    return out;
  }
  paintMarks(jump) {
    const ms = this.matches(); this.hits = ms || [];
    const n = this.hits.length;
    if (this.cur >= n) this.cur = 0;
    this.sCount.textContent = !this.sIn.value ? '' : ms === null ? 'bad regex' : n ? `${this.cur + 1} of ${n}${n >= 5000 ? '+' : ''}` : 'No matches';
    if (!n) { this.mk.textContent = ''; return; }
    const v = this.ta.value; let out = '', last = 0;
    this.hits.forEach(([a, b], i) => { out += esc(v.slice(last, a)) + `<mark${i === this.cur ? ' class="cur"' : ''}>` + esc(v.slice(a, b)) + '</mark>'; last = b; });
    this.mk.innerHTML = out + esc(v.slice(last)) + '\n';
    this.syncScroll();
    if (jump) this.scrollToCur();
  }
  gotoHit(d, quiet) {
    if (!this.hits.length) this.paintMarks();
    const n = this.hits.length; if (!n) return;
    this.cur = ((this.cur + d) % n + n) % n;
    this.paintMarks(); this.scrollToCur();
    if (!quiet) { const [a, b] = this.hits[this.cur]; this.ta.setSelectionRange(a, b); }
  }
  scrollToCur() {
    const m = this.mk.querySelector('mark.cur'); if (!m) return;
    const top = m.offsetTop - this.ta.clientHeight / 3;
    if (m.offsetTop < this.ta.scrollTop + 10 || m.offsetTop > this.ta.scrollTop + this.ta.clientHeight - 30) this.ta.scrollTop = Math.max(0, top);
    this.syncScroll();
  }
  syncScroll() {
    this.hl.scrollTop = this.mk.scrollTop = this.ta.scrollTop;
    this.hl.scrollLeft = this.mk.scrollLeft = this.ta.scrollLeft;
  }
  fit() {
    const w = this.ta.clientWidth + 'px', hh = this.ta.clientHeight + 'px';
    this.hl.style.width = this.mk.style.width = w; this.hl.style.height = this.mk.style.height = hh;
    this.syncScroll();
  }
  focusSearch() { this.sIn.focus(); this.sIn.select(); }
  selection() { return this.ta.value.slice(this.ta.selectionStart, this.ta.selectionEnd); }
  // Replace the selection in place, keeping undo history.
  replaceSelection(fn) {
    if (!this.editable) return toast('This message is read-only');
    const ta = this.ta, a = ta.selectionStart, b = ta.selectionEnd;
    if (a === b) return toast('Select some text first');
    let out; try { out = fn(ta.value.slice(a, b)); } catch (e) { return toast('Could not convert: ' + e.message); }
    ta.focus(); ta.setSelectionRange(a, b);
    if (!document.execCommand('insertText', false, out)) { ta.setRangeText(out, a, b, 'select'); ta.dispatchEvent(new Event('input')); }
    ta.setSelectionRange(a, a + out.length);
  }
  replaceAll(text) {
    const ta = this.ta; ta.focus(); ta.select();
    if (!document.execCommand('insertText', false, text)) { ta.value = text; ta.dispatchEvent(new Event('input')); }
  }
}

// ============================ Inspector ============================
const safeDecode = (s) => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch (e) { return s; } };
function pairs(s, sep) {
  return s.split(sep).map((p) => p.trim()).filter(Boolean).map((p) => { const eq = p.indexOf('='); return eq < 0 ? [p, ''] : [p.slice(0, eq), p.slice(eq + 1)]; });
}
function flattenJson(v, prefix, out) {
  if (out.length > 300) return out;
  if (v && typeof v === 'object') { for (const k of Object.keys(v)) flattenJson(v[k], prefix ? (Array.isArray(v) ? `${prefix}[${k}]` : `${prefix}.${k}`) : k, out); }
  else out.push([prefix, v === null ? 'null' : String(v)]);
  return out;
}
// Layered decoding of a selection: URL, Base64, JSON…
function decodeLayers(sel) {
  const rows = []; let cur = sel;
  for (let i = 0; i < 5; i++) {
    let next = null, how = '';
    if (/%[0-9a-f]{2}/i.test(cur)) { const d = safeDecode(cur); if (d !== cur) { next = d; how = 'URL decoded'; } }
    if (!next && /^[A-Za-z0-9+/_-]{8,}={0,2}$/.test(cur.trim())) {
      try { const b = b64ToBytes(cur.trim()); if (isUtf8(b)) { const t = bytesToText(b); if (/^[\x09\x0a\x0d\x20-\x7e -￿]+$/.test(t)) { next = t; how = 'Base64 decoded'; } } } catch (e) {}
    }
    if (!next && /&(#x?[0-9a-f]+|[a-z]+);/i.test(cur)) { const d = CODEC.htmlDec(cur); if (d !== cur) { next = d; how = 'HTML decoded'; } }
    if (!next && /^eyJ[\w-]+\.[\w-]+\.?[\w-]*$/.test(cur.trim())) {
      try { const [a, b] = cur.trim().split('.'); next = bytesToText(b64ToBytes(a)) + '\n' + bytesToText(b64ToBytes(b)); how = 'JWT header and payload'; } catch (e) {}
    }
    if (!next) break;
    rows.push([how, next]); cur = next;
  }
  return rows;
}
// ---- raw request rewriting used by the editable Inspector ----
function rawSplit(text) {
  text = text.replace(/\r\n/g, '\n'); const [head, body] = splitHead(text);
  return { lines: head.split('\n'), body };
}
const rawJoin = (p) => p.lines.join('\n') + '\n\n' + (p.body || '');
const encVal = (v) => CODEC.urlKey(v);
function editRaw(text, section, op, i, name, value) {
  const p = rawSplit(text);
  const m = p.lines[0].match(/^(\S+)\s+(\S+)(.*)$/) || [null, 'GET', '/', ' HTTP/1.1'];
  if (section === 'query') {
    const t = m[2], qi = t.indexOf('?');
    const path = qi < 0 ? t : t.slice(0, qi);
    const pairs = qi < 0 || !t.slice(qi + 1) ? [] : t.slice(qi + 1).split('&');
    if (op === 'set') pairs[i] = encVal(name) + '=' + encVal(value); else if (op === 'del') pairs.splice(i, 1); else pairs.push(encVal(name) + '=' + encVal(value));
    p.lines[0] = `${m[1]} ${path}${pairs.length ? '?' + pairs.join('&') : ''}${m[3]}`;
  } else if (section === 'body') {
    const pairs = (p.body || '').split('&').filter((x) => x !== '');
    if (op === 'set') pairs[i] = encVal(name) + '=' + encVal(value); else if (op === 'del') pairs.splice(i, 1); else pairs.push(encVal(name) + '=' + encVal(value));
    p.body = pairs.join('&');
    const cl = p.lines.findIndex((l) => /^content-length:/i.test(l)); if (cl > 0) p.lines[cl] = 'Content-Length: ' + TE.encode(p.body).length;
  } else if (section === 'headers') {
    const idx = []; p.lines.forEach((l, k) => { if (k > 0 && l.indexOf(':') > 0) idx.push(k); });
    if (op === 'set') p.lines[idx[i]] = `${name}: ${value}`; else if (op === 'del') p.lines.splice(idx[i], 1); else p.lines.push(`${name}: ${value}`);
  } else if (section === 'cookies') {
    let k = p.lines.findIndex((l, j) => j > 0 && /^cookie:/i.test(l));
    if (k < 0) { p.lines.push('Cookie: '); k = p.lines.length - 1; }
    const pairs = p.lines[k].slice(p.lines[k].indexOf(':') + 1).split(';').map((x) => x.trim()).filter(Boolean);
    if (op === 'set') pairs[i] = `${name}=${value}`; else if (op === 'del') pairs.splice(i, 1); else pairs.push(`${name}=${value}`);
    if (pairs.length) p.lines[k] = 'Cookie: ' + pairs.join('; '); else p.lines.splice(k, 1);
  }
  return rawJoin(p);
}
class Inspector {
  // opts.editor: an editable request MessageEditor whose text the Inspector may rewrite.
  constructor(host, opts = {}) {
    this.editor = opts.editor || null;
    this.host = host; this.open = new Set(store.get('insp:open', ['Request attributes', 'Request query parameters', 'Selection']));
    this.head = el('div', 'ihead', 'Inspector'); this.body = el('div', 'ibody');
    host.append(this.head, this.body);
    host.classList.toggle('closed', !!store.get('insp:closed', false));
    this.head.onclick = () => { const c = !host.classList.contains('closed'); store.set('insp:closed', c); $$('.insp').forEach((i) => i.classList.toggle('closed', c)); bus.emit('refit'); };
    this.req = null; this.resp = null; this.selection = ''; this.render();
  }
  update(part) { Object.assign(this, part); this.render(); }
  canEdit() { return this.editor && this.editor.editable && this.editor.isMsg && this.editor.kind === 'request' && this.req; }
  async edit(section, op, i, k, v) {
    if (op === 'del') return this.editor.replaceAll(editRaw(this.editor.current(), section, 'del', i));
    const r = await askPair(op === 'add' ? 'Add item' : 'Edit item', k || '', v || '', section === 'query' || section === 'body' ? 'Enter decoded text; it is URL-encoded for you.' : '');
    if (!r || !r.name.trim()) return;
    this.editor.replaceAll(editRaw(this.editor.current(), section, op, i, r.name.trim(), r.value));
  }
  section(title, rows, count, editKey) {
    const d = el('details'); d.open = this.open.has(title);
    const s = el('summary', null, title); s.append(el('span', 'n', String(count == null ? rows.length : count)));
    const editable = editKey && this.canEdit();
    if (editable) { const add = el('button', 'mini', '+'); add.title = 'Add'; add.onclick = (e) => { e.preventDefault(); this.edit(editKey, 'add', rows.length); }; s.append(add); }
    d.addEventListener('toggle', () => { if (d.open) this.open.add(title); else this.open.delete(title); store.set('insp:open', [...this.open]); });
    const t = el('table', 'kv');
    rows.forEach(([k, v], i) => {
      const tr = el('tr'); const vd = el('td', null, v); tr.append(el('td', null, k), vd);
      if (editable) {
        tr.title = 'Double-click to edit'; tr.style.cursor = 'pointer';
        tr.ondblclick = () => this.edit(editKey, 'set', i, k, v);
        const x = el('button', 'mini', '×'); x.title = 'Remove'; x.style.float = 'right'; x.onclick = () => this.edit(editKey, 'del', i); vd.prepend(x);
      }
      t.append(tr);
    });
    d.append(s, t); this.body.append(d);
  }
  render() {
    this.body.replaceChildren();
    const sel = this.selection;
    if (sel && sel.length <= 20000) this.section('Selection', [['Selected text', sel], ...decodeLayers(sel)], sel.length);
    const r = this.req;
    if (r) {
      const u = splitUrl(r.url); const q = u.path.indexOf('?');
      this.section('Request attributes', [['Method', r.method], ['Path', q < 0 ? u.path : u.path.slice(0, q)], ['Protocol', 'HTTP/1.1'], ['Target', u.origin]], 4);
      this.section('Request query parameters', q < 0 ? [] : pairs(u.path.slice(q + 1).split('#')[0], '&').map(([k, v]) => [safeDecode(k), safeDecode(v)]), null, 'query');
      const ct = hdr(r, 'content-type');
      if (r.body_text || ct.includes('x-www-form-urlencoded')) {
        if (ct.includes('x-www-form-urlencoded')) this.section('Request body parameters', pairs(r.body_text || '', '&').map(([k, v]) => [safeDecode(k), safeDecode(v)]), null, 'body');
        else if (ct.includes('json') || /^\s*[{[]/.test(r.body_text)) { try { this.section('Request body parameters', flattenJson(JSON.parse(r.body_text), '', [])); } catch (e) {} }
      }
      this.section('Request cookies', pairs(hdr(r, 'cookie'), ';'), null, 'cookies');
      this.section('Request headers', r.headers, null, 'headers');
    }
    if (this.resp) {
      const ck = this.resp.headers.filter(([k]) => k.toLowerCase() === 'set-cookie').map(([, v]) => { const p = v.split(';')[0]; const eq = p.indexOf('='); return [p.slice(0, eq), p.slice(eq + 1)]; });
      if (ck.length) this.section('Response cookies', ck);
      this.section('Response headers', this.resp.headers);
    }
    if (!this.body.children.length) this.body.append(el('div', 'empty', 'Select a message to inspect it.'));
  }
}

// ============================ Grid (virtualised table) ============================
const RH = 23;
class Grid {
  constructor(host, o) {
    this.o = Object.assign({ key: (r) => r.id, sortKey: 'id', sortDir: 1, stickBottom: true }, o);
    this.cols = o.columns; this.rows = []; this.view = []; this.sel = new Set(); this.focusKey = null; this.anchor = null;
    const saved = store.get('grid:' + o.id, null);
    this.sortKey = saved?.sortKey ?? this.o.sortKey; this.sortDir = saved?.sortDir ?? this.o.sortDir;
    if (!this.cols.some((c) => c.k === this.sortKey)) { this.sortKey = this.o.sortKey; this.sortDir = this.o.sortDir; }
    this.hidden = new Set(saved?.hidden ?? this.cols.filter((c) => c.hidden).map((c) => c.k));
    this.wrap = el('div', 'tw'); this.wrap.tabIndex = 0;
    this.table = el('table', 'grid'); this.cg = el('colgroup'); this.thead = el('thead'); this.tbody = el('tbody');
    this.table.append(this.cg, this.thead, this.tbody); this.wrap.append(this.table);
    this.emptyEl = el('div', 'empty', o.empty || ''); this.wrap.append(this.emptyEl);
    host.append(this.wrap);
    this.wrap.addEventListener('scroll', () => this.paint());
    new ResizeObserver(() => this.paint()).observe(this.wrap);
    this.wrap.addEventListener('keydown', (e) => this.key(e));
    this.tbody.addEventListener('mousedown', (e) => this.mouse(e));
    this.tbody.addEventListener('dblclick', (e) => { const r = this.rowAt(e); if (r && this.o.onOpen) this.o.onOpen(r); });
    this.tbody.addEventListener('contextmenu', (e) => { e.preventDefault(); if (this.o.onContext && this.sel.size) this.o.onContext(e, this.selected()); });
    this.lazy = throttle(() => this.refresh(), 250);
    this.head();
  }
  save() { store.set('grid:' + this.o.id, { sortKey: this.sortKey, sortDir: this.sortDir, hidden: [...this.hidden] }); }
  visibleCols() { return this.cols.filter((c) => !this.hidden.has(c.k)); }
  head() {
    const vc = this.visibleCols();
    this.cg.replaceChildren(...vc.map((c) => { const e = el('col'); if (c.w) e.style.width = c.w; return e; }));
    // Fixed layout gives auto-width columns whatever is left; keep them
    // readable by scrolling horizontally instead of squeezing them to zero.
    const min = vc.reduce((n, c) => n + (/px$/.test(c.w || '') ? parseFloat(c.w) : /%$/.test(c.w || '') ? 110 : 260), 0);
    this.table.style.minWidth = min + 'px';
    const tr = el('tr');
    for (const c of vc) {
      const th = el('th', c.cls && c.center ? 'c' : null, c.t + (c.k === this.sortKey ? (this.sortDir > 0 ? ' ▴' : ' ▾') : ''));
      th.title = c.tip || c.t;
      th.onclick = () => { if (this.sortKey === c.k) this.sortDir = -this.sortDir; else { this.sortKey = c.k; this.sortDir = 1; } this.save(); this.head(); this.refresh(); };
      th.oncontextmenu = (e) => {
        e.preventDefault();
        showMenu(e.clientX, e.clientY, [{ header: 'Columns' }, ...this.cols.map((col) => ({
          label: (this.hidden.has(col.k) ? '   ' : '✓ ') + col.t,
          fn: () => { if (this.hidden.has(col.k)) this.hidden.delete(col.k); else if (this.visibleCols().length > 1) this.hidden.add(col.k); this.save(); this.head(); this.paint(); },
        }))]);
      };
      tr.append(th);
    }
    this.thead.replaceChildren(tr);
  }
  setRows(rows) { this.rows = rows; this.refresh(); }
  // Replace the dynamic columns (keys starting with "x:").
  setExtraColumns(cols) {
    this.cols = this.cols.filter((c) => !c.k.startsWith('x:')).concat(cols);
    this.head(); this.paint();
  }
  refresh() {
    const w = this.wrap;
    const atBottom = w.scrollTop + w.clientHeight >= w.scrollHeight - RH * 1.5;
    const col = this.cols.find((c) => c.k === this.sortKey) || this.cols[0];
    const key = col.sort || col.get;
    const dir = this.sortDir;
    const keyed = this.rows.map((r) => [key(r), r]);
    keyed.sort((a, b) => {
      let x = a[0], y = b[0];
      if (x == null || x === '') x = typeof y === 'number' ? -Infinity : ''; if (y == null || y === '') y = typeof x === 'number' ? -Infinity : '';
      const c = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
      return c * dir || (this.o.key(a[1]) > this.o.key(b[1]) ? 1 : -1);
    });
    this.view = keyed.map((x) => x[1]);
    this.index = new Map(this.view.map((r, i) => [this.o.key(r), i]));
    this.paint();
    if (atBottom && this.o.stickBottom && this.view.length) w.scrollTop = w.scrollHeight;
  }
  paint() {
    const n = this.view.length;
    this.emptyEl.style.display = n ? 'none' : '';
    const th = this.thead.offsetHeight || 26;
    const top = Math.max(0, this.wrap.scrollTop), hgt = this.wrap.clientHeight - th;
    const start = Math.max(0, Math.floor(top / RH) - 4), end = Math.min(n, Math.ceil((top + hgt) / RH) + 4);
    const vc = this.visibleCols();
    const frag = document.createDocumentFragment();
    const spacer = (px) => { const tr = el('tr', 'spacer'); const td = el('td'); td.colSpan = vc.length; td.style.height = px + 'px'; tr.append(td); return tr; };
    if (start > 0) frag.append(spacer(start * RH));
    for (let i = start; i < end; i++) {
      const r = this.view[i]; const k = this.o.key(r);
      const tr = el('tr', (i % 2 ? 'odd ' : '') + (this.o.rowClass ? this.o.rowClass(r) || '' : '') + (this.sel.has(k) ? ' sel' : '') + (k === this.focusKey ? ' focus' : ''));
      tr.dataset.i = i;
      for (const c of vc) {
        const v = c.get(r);
        const td = el('td', c.cls ? c.cls(r) : null, v == null ? '' : v);
        if (c.title) td.title = c.title(r);
        tr.append(td);
      }
      frag.append(tr);
    }
    if (end < n) frag.append(spacer((n - end) * RH));
    this.tbody.replaceChildren(frag);
  }
  rowAt(e) { const tr = e.target.closest('tr'); if (!tr || tr.dataset.i == null) return null; return this.view[+tr.dataset.i]; }
  mouse(e) {
    if (e.button !== 0 && e.button !== 2) return;
    const r = this.rowAt(e); if (!r) return;
    const k = this.o.key(r), i = this.index.get(k);
    if (e.button === 2 && this.sel.has(k)) return;
    if (e.shiftKey && this.anchor != null && this.index.has(this.anchor)) {
      const a = this.index.get(this.anchor); this.sel = new Set(this.view.slice(Math.min(a, i), Math.max(a, i) + 1).map(this.o.key));
    } else if (e.metaKey || e.ctrlKey) { if (this.sel.has(k)) this.sel.delete(k); else this.sel.add(k); this.anchor = k; }
    else { this.sel = new Set([k]); this.anchor = k; }
    this.focusKey = k; this.paint(); this.wrap.focus({ preventScroll: true });
    if (this.o.onSelect) this.o.onSelect(r, this.selected());
  }
  selected() { return this.view.filter((r) => this.sel.has(this.o.key(r))); }
  focused() { const i = this.index?.get(this.focusKey); return i == null ? null : this.view[i]; }
  select(k, scroll = true) {
    if (!this.index || !this.index.has(k)) return false;
    this.sel = new Set([k]); this.anchor = k; this.focusKey = k;
    if (scroll) this.ensureVisible(this.index.get(k));
    this.paint(); if (this.o.onSelect) this.o.onSelect(this.view[this.index.get(k)], this.selected());
    return true;
  }
  ensureVisible(i) {
    const th = this.thead.offsetHeight || 26, w = this.wrap, vis = w.clientHeight - th;
    if (i * RH < w.scrollTop) w.scrollTop = i * RH;
    else if ((i + 1) * RH > w.scrollTop + vis) w.scrollTop = (i + 1) * RH - vis;
  }
  goto(i) { if (!this.view.length) return; i = Math.max(0, Math.min(this.view.length - 1, i)); this.select(this.o.key(this.view[i])); }
  key(e) {
    const n = this.view.length; if (!n) return;
    const i = this.index.get(this.focusKey) ?? -1, page = Math.max(1, Math.floor(this.wrap.clientHeight / RH) - 2);
    const mod = e.ctrlKey || e.metaKey;
    const move = { ArrowDown: i + 1, ArrowUp: Math.max(0, i - 1), PageDown: i + page, PageUp: i - page, Home: 0, End: n - 1 }[e.key];
    if (move != null && !mod) { e.preventDefault(); this.goto(move); return; }
    if (mod && e.key.toLowerCase() === 'a') { e.preventDefault(); this.sel = new Set(this.view.map(this.o.key)); this.paint(); if (this.o.onSelect) this.o.onSelect(this.focused(), this.selected()); return; }
    if (mod && e.key.toLowerCase() === 'c' && this.o.copyText) { e.preventDefault(); copyText(this.selected().map(this.o.copyText).join('\n'), 'Rows'); return; }
    if ((e.key === 'Delete' || e.key === 'Backspace') && this.o.onDelete && this.sel.size) { e.preventDefault(); this.o.onDelete(this.selected()); return; }
    if (e.key === 'Enter' && this.o.onOpen && this.focused()) { e.preventDefault(); this.o.onOpen(this.focused()); }
  }
  toCsv() {
    const vc = this.visibleCols(); const q = (v) => { const s = v == null ? '' : String(v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    return [vc.map((c) => q(c.t)).join(','), ...this.view.map((r) => vc.map((c) => q(c.get(r))).join(','))].join('\n');
  }
}

// Drag handle that resizes `target` (height for 'h', width for 'v').
function splitter(handle, target, dir, storeKey) {
  const saved = store.get('split:' + storeKey, null); if (saved) target.style[dir === 'h' ? 'height' : 'width'] = saved;
  handle.onpointerdown = (e) => {
    const r = target.getBoundingClientRect();
    const move = (ev) => {
      const v = dir === 'h' ? Math.max(60, ev.clientY - r.top) : Math.max(120, ev.clientX - r.left);
      target.style[dir === 'h' ? 'height' : 'width'] = v + 'px'; bus.emit('refit');
    };
    const up = () => { removeEventListener('pointermove', move); removeEventListener('pointerup', up); store.set('split:' + storeKey, target.style[dir === 'h' ? 'height' : 'width']); };
    addEventListener('pointermove', move); addEventListener('pointerup', up); e.preventDefault();
  };
}

// ============================ menus & modals ============================
function showMenu(x, y, items) {
  const m = $('#menu'); m.replaceChildren();
  let lastSep = true;
  for (const it of items) {
    if (!it) continue;
    if (it.sep) { if (!lastSep) m.append(el('div', 'sep')); lastSep = true; continue; }
    lastSep = false;
    if (it.header) { m.append(el('div', 'mh', it.header)); continue; }
    if (it.swatches) {
      const row = el('div', 'sw');
      for (const c of it.swatches) {
        const s = el('span'); s.title = c || 'None'; s.style.background = c ? `var(--h-${c})` : 'var(--bg)';
        if (!c) s.textContent = '×', s.style.cssText += ';font-size:11px;text-align:center;line-height:16px';
        s.onclick = () => { hideMenu(); it.fn(c); }; row.append(s);
      }
      m.append(row); continue;
    }
    const d = el('div', 'mi' + (it.disabled ? ' off' : ''), it.label);
    if (it.hint) d.append(el('span', 'k', it.hint));
    d.onclick = () => { hideMenu(); try { const r = it.fn(); if (r && r.catch) r.catch((e) => toast(e.message)); } catch (e) { toast(e.message); } };
    m.append(d);
  }
  if (m.lastChild && m.lastChild.className === 'sep') m.lastChild.remove();
  m.style.display = 'block'; m.style.left = '0px'; m.style.top = '0px';
  m.style.left = Math.max(4, Math.min(x, innerWidth - m.offsetWidth - 6)) + 'px';
  m.style.top = Math.max(4, Math.min(y, innerHeight - m.offsetHeight - 6)) + 'px';
}
const hideMenu = () => { $('#menu').style.display = 'none'; };
document.addEventListener('mousedown', (e) => { if (!$('#menu').contains(e.target)) hideMenu(); });
window.addEventListener('blur', hideMenu);
function menuAt(btn, items) { const r = btn.getBoundingClientRect(); showMenu(r.left, r.bottom + 2, items); }

// Length of exit animations (0 when the user prefers reduced motion).
const MOTION_MS = matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 140;
function modal(title, body, buttons, opts = {}) {
  const back = el('div', 'modal-back'); const box = el('div', 'modal' + (opts.wide ? ' wide' : '') + (opts.cls ? ' ' + opts.cls : ''));
  const head = el('div', 'modal-h'); head.append(el('span', null, title));
  const content = el('div', 'modal-b'); if (body) content.append(body);
  box.append(head, content);
  let closed = false;
  const close = () => {
    if (closed) return; closed = true;
    document.removeEventListener('keydown', onKey, true);
    // Fade out, inert, then remove; selectors skip dialogs that are closing.
    back.classList.add('closing'); back.setAttribute('inert', '');
    box.classList.replace('modal', 'mghost'); // same look, but no longer matches .modal
    setTimeout(() => back.remove(), MOTION_MS);
    if (opts.onclose) opts.onclose();
  };
  const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
  document.addEventListener('keydown', onKey, true);
  if (buttons && buttons.length) {
    const foot = el('div', 'modal-f');
    for (const b of buttons) {
      const btn = el('button', 'btn' + (b.primary ? ' primary' : ''), b.label);
      btn.onclick = async () => { try { if ((await (b.fn ? b.fn() : true)) !== false) close(); } catch (e) { toast(e.message); } };
      foot.append(btn);
    }
    box.append(foot);
  }
  back.onmousedown = (e) => { if (e.target === back) close(); };
  back.append(box); document.body.append(back);
  return { close, box, body: content, head };
}
// Prompt for a value; resolves to the string or null.
function ask(title, value = '', opts = {}) {
  return new Promise((resolve) => {
    const wrap = el('div');
    if (opts.text) wrap.append(el('p', 'hint', opts.text));
    const input = opts.multiline ? el('textarea', 'plain') : el('input');
    if (!opts.multiline) input.type = 'text'; else input.rows = opts.rows || 8;
    input.value = value; input.style.width = '100%'; if (opts.placeholder) input.placeholder = opts.placeholder;
    wrap.append(input);
    let done = false;
    const m = modal(title, wrap, [{ label: 'Cancel', fn: () => true }, { label: opts.ok || 'OK', primary: true, fn: () => { done = true; resolve(input.value); } }],
      { onclose: () => { if (!done) resolve(null); } });
    input.onkeydown = (e) => { if (e.key === 'Enter' && (!opts.multiline || e.ctrlKey || e.metaKey)) { e.preventDefault(); done = true; resolve(input.value); m.close(); } };
    setTimeout(() => { input.focus(); if (!opts.multiline) input.select(); }, 0);
  });
}

// Prompt for a name/value pair; resolves to {name, value} or null.
function askPair(title, name, value, text) {
  return new Promise((resolve) => {
    const w = h(`<div><p class="hint" style="margin-top:0"></p><div class="field"><span>Name</span><input type="text"></div><div class="field"><span>Value</span><textarea class="plain" rows="3"></textarea></div></div>`);
    $('p', w).textContent = text || ''; const [n] = $$('input', w); const val = $('textarea', w); n.value = name; val.value = value;
    let done = false;
    const m = modal(title, w, [{ label: 'Cancel' }, { label: 'Apply', primary: true, fn: () => { done = true; resolve({ name: n.value, value: val.value }); } }], { onclose: () => { if (!done) resolve(null); } });
    val.onkeydown = n.onkeydown = (e) => { if (e.key === 'Enter' && (e.target === n || e.ctrlKey || e.metaKey)) { e.preventDefault(); done = true; resolve({ name: n.value, value: val.value }); m.close(); } };
    setTimeout(() => (name ? val : n).focus(), 0);
  });
}

// ============================ app state shared by modules ============================
const FLOWS = new Map();         // id -> summary
const SETTINGS = { cur: null };  // current proxy settings
const INFO = { cur: {} };
const detailCache = new Map();
async function flowDetail(id) {
  if (detailCache.has(id)) return detailCache.get(id);
  const d = await api('/api/flows/' + id);
  if (['done', 'error', 'dropped'].includes(d.summary.state)) {
    detailCache.set(id, d); if (detailCache.size > 300) detailCache.delete(detailCache.keys().next().value);
  }
  return d;
}
bus.on('flow', (f) => detailCache.delete(f.id));

// Settings saves go out one at a time, in order; server echoes are ignored
// while any are in flight so a stale echo cannot undo a newer change.
let settingsSaving = 0, settingsChain = Promise.resolve();
function saveSettings(patch) {
  const body = Object.assign({}, SETTINGS.cur, patch);
  SETTINGS.cur = body; bus.emit('settings', body);
  settingsSaving++;
  const p = settingsChain.then(() => postJson('/api/settings', body));
  settingsChain = p.catch((e) => { toast(e.message); api('/api/settings').then((s) => { SETTINGS.cur = s; bus.emit('settings', s); }); }).finally(() => { settingsSaving--; });
  return p;
}

// Highlights and notes.
const HL_COLORS = ['red', 'orange', 'yellow', 'green', 'cyan', 'blue', 'pink', 'magenta', 'gray'];
const annotate = (ids, patch) => postJson('/api/flows/annotate', Object.assign({ ids }, patch)).catch((e) => toast(e.message));
async function editNote(ids) {
  const cur = ids.length === 1 ? (FLOWS.get(ids[0])?.note || '') : '';
  const v = await ask(ids.length > 1 ? `Note for ${ids.length} items` : 'Note', cur, { multiline: true, rows: 5, text: 'Markdown is supported. Ctrl+Enter saves.' });
  if (v != null) annotate(ids, { note: v });
}

// Scope helpers.
function addToScope(urls, exclude) {
  const s = JSON.parse(JSON.stringify(SETTINGS.cur.scope));
  const list = exclude ? s.exclude : s.include;
  for (const u of urls) {
    const { origin, path } = splitUrl(u);
    const p = path.split('?')[0];
    if (s.advanced) {
      const host = origin.replace(/^https?:\/\//, '').replace(/:\d+$/, '');
      const port = (origin.match(/:(\d+)$/) || [])[1] || (origin.startsWith('https') ? '443' : '80');
      list.push({ enabled: true, prefix: '', protocol: origin.split(':')[0], host: '^' + escRe(host) + '$', port: '^' + port + '$', file: p === '/' ? '' : '^' + escRe(p) + '.*' });
    } else if (!list.some((r) => r.prefix === origin + p)) list.push({ enabled: true, prefix: origin + (p === '/' ? '/' : p), protocol: 'any', host: '', port: '', file: '' });
  }
  return saveSettings({ scope: s }).then(() => toast(exclude ? 'Excluded from scope' : 'Added to scope', true));
}

// "Send to" targets and engagement tools, filled in by the tool modules.
const SEND = {};
const ENGAGE = {};
function curlFor(r) {
  const shq = (s) => "'" + s.replace(/'/g, "'\\''") + "'";
  let c = `curl -i -s -k -X ${shq(r.method)}`;
  for (const [k, v] of r.headers) if (!/^(host|content-length)$/i.test(k)) c += ` \\\n    -H ${shq(k + ': ' + v)}`;
  if (r.body_text) c += ` \\\n    --data-binary ${shq(r.body_text)}`;
  return c + ` \\\n    ${shq(r.url)}`;
}
// Standard context menu for one or more flows (history, site map, logger…).
function flowMenu(ids, opts = {}) {
  const one = ids.length === 1;
  const first = async () => flowDetail(ids[0]);
  const urls = ids.map((id) => FLOWS.get(id)?.url).filter(Boolean);
  return [
    { label: 'Send to Replay', hint: 'Ctrl+R', disabled: !one, fn: async () => SEND.replay((await first()).request) },
    { label: 'Send to Fuzzer', hint: 'Ctrl+I', disabled: !one, fn: async () => SEND.fuzzer((await first()).request) },
    { label: 'Send to Organizer', hint: 'Ctrl+O', fn: () => SEND.organizer(ids) },
    { label: 'Send to Comparer (request)', fn: async () => { for (const id of ids.slice(0, 20)) { const d = await flowDetail(id); SEND.comparer(toRaw(d.request), `#${id} request`); } } },
    { label: 'Send to Comparer (response)', fn: async () => { for (const id of ids.slice(0, 20)) { const d = await flowDetail(id); if (d.response) SEND.comparer(toRaw(d.response), `#${id} response`); } } },
    { label: 'Send to Token Analyzer', disabled: !one, fn: async () => SEND.tokens((await first()).request) },
    { sep: 1 },
    { header: 'Engagement tools' },
    { label: 'Search…', fn: () => ENGAGE.search() },
    { label: 'Find comments', fn: () => ENGAGE.comments(ids) },
    { label: 'Find scripts', fn: () => ENGAGE.scripts(ids) },
    { label: 'Find references', fn: () => ENGAGE.references(ids) },
    { label: 'Analyze target', fn: () => ENGAGE.analyze(ids) },
    { label: 'Discover content', disabled: !one, fn: async () => ENGAGE.discover((await first()).request) },
    { label: 'Generate CSRF PoC', disabled: !one, fn: async () => ENGAGE.csrf((await first()).request) },
    { label: 'Generate clickjacking PoC', disabled: !one, fn: () => ENGAGE.clickjack(FLOWS.get(ids[0])?.url || '') },
    { label: 'Compare site maps…', fn: () => ENGAGE.compare(ids) },
    { label: 'Create macro from selected…', fn: () => ENGAGE.macro(ids) },
    { sep: 1 },
    { header: 'Scanner' },
    { label: ids.length > 1 ? `Do active scan (${ids.length} items)` : 'Do active scan', fn: () => ENGAGE.scan(ids) },
    { label: 'Crawl and audit from here…', disabled: !one, fn: () => Scans.newScan([FLOWS.get(ids[0])?.url].filter(Boolean)) },
    { sep: 1 },
    { label: 'Add to scope', fn: () => addToScope(urls) },
    { label: 'Exclude from scope', fn: () => addToScope(urls, true) },
    { sep: 1 },
    { header: 'Highlight' },
    { swatches: [...HL_COLORS, ''], fn: (c) => annotate(ids, { highlight: c }) },
    { label: one && FLOWS.get(ids[0])?.note ? 'Edit note…' : 'Add note…', fn: () => editNote(ids) },
    { sep: 1 },
    { label: one ? 'Copy URL' : `Copy ${urls.length} URLs`, fn: () => copyText(urls.join('\n'), 'URLs') },
    { label: 'Copy as curl command', disabled: !one, fn: async () => copyText(curlFor((await first()).request), 'curl command') },
    { label: 'Save items as HAR', fn: () => download('/api/export/har?ids=' + ids.join(',')) },
    ...((window.EXT_REG && window.EXT_REG.menus.length) ? [{ sep: 1 }, { header: 'Extensions' }, ...window.EXT_REG.menus.map((m) => ({ label: m.label, fn: () => m.fn({ flowIds: ids }) }))] : []),
    ...(opts.extra || []),
  ];
}
// Context menu inside a message editor.
function editorMenu(ed) {
  const isReq = ed.isMsg && ed.kind === 'request';
  const req = () => { const r = ed.o.request ? ed.o.request() : null; if (r) return r; if (isReq) return ed.parse(ed.o.base ? ed.o.base() : undefined); return null; };
  const hasSel = ed.ta.selectionStart !== ed.ta.selectionEnd;
  const ro = !ed.editable || !hasSel;
  const flowId = ed.o.flowId ? ed.o.flowId() : null;
  return [
    { label: 'Send to Replay', hint: 'Ctrl+R', disabled: !ed.isMsg, fn: () => SEND.replay(req()) },
    { label: 'Send to Fuzzer', hint: 'Ctrl+I', disabled: !ed.isMsg, fn: () => SEND.fuzzer(req()) },
    { label: 'Send to Organizer', disabled: !flowId, fn: () => SEND.organizer([flowId]) },
    { label: 'Send to Comparer', disabled: !ed.isMsg, fn: () => SEND.comparer(ed.current(), ed.o.title) },
    { label: 'Send to Token Analyzer', disabled: !ed.isMsg, fn: () => SEND.tokens(req()) },
    { label: 'Generate CSRF PoC', disabled: !ed.isMsg, fn: () => ENGAGE.csrf(req()) },
    { label: hasSel ? 'Send selection to Decoder' : 'Send to Decoder', fn: () => SEND.decoder(hasSel ? ed.selection() : ed.current()) },
    { sep: 1 },
    { label: 'Copy URL', disabled: !ed.isMsg, fn: () => copyText(req().url, 'URL') },
    { label: 'Copy as curl command', disabled: !ed.isMsg, fn: () => copyText(curlFor(req()), 'curl command') },
    { label: 'Copy to file', disabled: !ed.isMsg, fn: () => downloadText((ed.o.title || 'message').toLowerCase() + '.txt', ed.current()) },
    { sep: 1 },
    ed.editable && isReq ? { label: 'Change request method', fn: () => ed.replaceAll(toggleMethod(ed.current())) } : null,
    ed.editable ? { label: 'Insert OOB payload', fn: async () => { try { const p = await OOB.newPayload(true); ed.ta.focus(); document.execCommand('insertText', false, p); } catch (e) { toast(e.message); } } } : null,
    ed.editable ? { header: 'Convert selection' } : null,
    ed.editable ? { label: 'URL-encode key characters', hint: 'Ctrl+U', disabled: ro, fn: () => ed.replaceSelection(CODEC.urlKey) } : null,
    ed.editable ? { label: 'URL-encode all characters', disabled: ro, fn: () => ed.replaceSelection(CODEC.urlAll) } : null,
    ed.editable ? { label: 'URL-decode', hint: 'Ctrl+Shift+U', disabled: ro, fn: () => ed.replaceSelection(CODEC.urlDec) } : null,
    ed.editable ? { label: 'HTML-encode key characters', hint: 'Ctrl+H', disabled: ro, fn: () => ed.replaceSelection(CODEC.htmlKey) } : null,
    ed.editable ? { label: 'HTML-decode', hint: 'Ctrl+Shift+H', disabled: ro, fn: () => ed.replaceSelection(CODEC.htmlDec) } : null,
    ed.editable ? { label: 'Base64-encode', hint: 'Ctrl+B', disabled: ro, fn: () => ed.replaceSelection(CODEC.b64Enc) } : null,
    ed.editable ? { label: 'Base64-decode', hint: 'Ctrl+Shift+B', disabled: ro, fn: () => ed.replaceSelection(CODEC.b64Dec) } : null,
    { sep: 1 },
    flowId ? { header: 'Highlight' } : null,
    flowId ? { swatches: [...HL_COLORS, ''], fn: (c) => annotate([flowId], { highlight: c }) } : null,
    flowId ? { label: 'Add note…', fn: () => editNote([flowId]) } : null,
    { label: 'Find…', hint: 'Ctrl+F', fn: () => ed.focusSearch() },
    { sep: 1 },
    { header: 'AI' },
    { label: hasSel ? 'Explain this selection' : 'Explain this message', fn: () => AI.explain(hasSel ? ed.selection() : ed.current().slice(0, 4000), ed.current()) },
    { label: 'AI task from this request…', disabled: !ed.isMsg, fn: () => AI.task(req()) },
    ...((window.EXT_REG && window.EXT_REG.editorMenus.length) ? [{ sep: 1 }, { header: 'Extensions' }, ...window.EXT_REG.editorMenus.map((m) => ({ label: m.label, fn: () => m.fn({ text: ed.current(), selection: ed.selection(), editable: ed.editable, kind: ed.kind, replaceSelection: (s) => ed.replaceSelection(() => s) }) }))] : []),
  ];
}

// ============================ tabs ============================
const MAIN_TABS = [];
function showMain(name) {
  $$('#mainTabs button').forEach((b) => { b.classList.toggle('on', b.dataset.main === name); if (b.dataset.main === name) b.classList.remove('flash'); });
  $$('.main').forEach((t) => t.classList.toggle('on', t.id === name));
  store.set('main', name); bus.emit('show:' + name); bus.emit('main-shown', name); bus.emit('refit');
}
const isMain = (name) => $('#' + name)?.classList.contains('on');
function flashTab(name) { const b = $(`#mainTabs button[data-main=${name}]`); if (b && !b.classList.contains('on')) b.classList.add('flash'); }
// A sub-tab bar inside a module section. Returns {show(id), current()}.
function subTabs(section, defs, storeKey) {
  const bar = el('div', 'tabs subtabs');
  const panes = {};
  for (const d of defs) {
    const b = el('button', null, d.label); b.dataset.sub = d.id;
    if (d.badge) { const s = el('span', 'badge'); s.id = d.badge; b.append(s); }
    b.onclick = () => (d.action ? d.action() : ctl.show(d.id));
    bar.append(b);
    if (!d.action) { const p = el('div', 'sub'); p.id = d.id; panes[d.id] = p; }
  }
  section.append(bar, ...Object.values(panes));
  const ctl = {
    panes, bar,
    show(id) {
      $$('button', bar).forEach((b) => b.classList.toggle('on', b.dataset.sub === id));
      Object.entries(panes).forEach(([k, p]) => p.classList.toggle('on', k === id));
      store.set('sub:' + storeKey, id); bus.emit('show:' + id); bus.emit('refit');
    },
    current() { return Object.keys(panes).find((k) => panes[k].classList.contains('on')); },
  };
  const saved = store.get('sub:' + storeKey, null);
  ctl.show(panes[saved] ? saved : defs.find((d) => !d.action).id);
  return ctl;
}
const isSub = (id) => { const p = $('#' + id); return p && p.classList.contains('on') && p.closest('.main').classList.contains('on'); };

// ============================ actions, hotkeys, palette ============================
const ACTIONS = [];
function action(id, title, keys, run, opts = {}) { ACTIONS.push(Object.assign({ id, title, keys: keys || '', run }, opts)); }
const userKeys = () => store.get('hotkeys', {});
const bindingOf = (a) => { const u = userKeys(); return u[a.id] != null ? u[a.id] : a.keys; };
function comboOf(e) {
  let k = e.code.startsWith('Key') ? e.code.slice(3) : e.code.startsWith('Digit') ? e.code.slice(5) : e.key === ' ' ? 'Space' : e.key;
  if (['Control', 'Meta', 'Shift', 'Alt'].includes(k)) return '';
  if (k.length === 1) k = k.toUpperCase();
  return [(e.ctrlKey || e.metaKey) && 'Ctrl', e.altKey && 'Alt', e.shiftKey && 'Shift', k].filter(Boolean).join('+');
}
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') hideMenu();
  if ($('.modal-back:not(.closing)') && !e.target.closest('.palette')) return;
  const combo = comboOf(e); if (!combo || !/Ctrl|Alt|^F\d/.test(combo)) return;
  for (const a of ACTIONS) {
    if (bindingOf(a) !== combo) continue;
    if (a.when && !a.when()) continue;
    e.preventDefault(); e.stopPropagation();
    try { const r = a.run(); if (r && r.catch) r.catch((x) => toast(x.message)); } catch (x) { toast(x.message); }
    return;
  }
});
const fuzzy = (q, s) => {
  q = q.toLowerCase(); s = s.toLowerCase();
  if (!q) return 1; const i = s.indexOf(q); if (i >= 0) return 100 - i;
  let j = 0, score = 0; for (const c of s) { if (c === q[j]) { j++; score++; if (j === q.length) return score; } } return 0;
};
function openPalette() {
  if ($('.palette')) return;
  const wrap = el('div'); const input = el('input'); input.type = 'text'; input.placeholder = 'Type a command, a tab, a setting, a URL or #123…';
  const list = el('div', 'pl'); wrap.append(input, list);
  const m = modal('Command palette', wrap, null, { cls: 'palette' });
  m.head.remove();
  let items = [], idx = 0;
  const build = () => {
    const q = input.value.trim();
    const all = ACTIONS.filter((a) => !a.hidden && (!a.when || a.paletteAlways || a.when())).map((a) => ({ g: a.group || 'Action', t: a.title, k: bindingOf(a), run: a.run }));
    for (const t of MAIN_TABS) all.push({ g: 'Go to', t: t.label, run: () => showMain(t.id) });
    for (const s of (window.SETTING_SECTIONS || [])) all.push({ g: 'Settings', t: s.title, run: () => openSettings(s.id) });
    const dyn = [];
    if (/^https?:\/\/\S+$/i.test(q)) {
      dyn.push({ g: 'URL', t: `Open GET ${q} in Replay`, run: () => SEND.replay({ kind: 'request', method: 'GET', url: q, headers: [['Host', splitUrl(q).origin.replace(/^https?:\/\//, '')], ['User-Agent', 'strobes-proxy'], ['Accept', '*/*']], body_text: '' }) });
      dyn.push({ g: 'URL', t: `Add ${q} to scope`, run: () => addToScope([q]) });
    }
    const n = q.match(/^#?(\d+)$/); if (n) dyn.push({ g: 'Table', t: `Go to HTTP history item #${n[1]}`, run: () => bus.emit('goto-flow', +n[1]) });
    items = dyn.concat(all.map((a) => [fuzzy(q, a.g + ' ' + a.t), a]).filter((x) => x[0] > 0).sort((a, b) => b[0] - a[0]).map((x) => x[1])).slice(0, 60);
    idx = Math.min(idx, Math.max(0, items.length - 1));
    list.replaceChildren(...items.map((it, i) => {
      const d = el('div', i === idx ? 'on' : null); d.append(el('span', 'g', it.g), el('span', null, it.t)); if (it.k) d.append(el('span', 'k', it.k));
      d.onmousedown = (e) => { e.preventDefault(); idx = i; go(); }; return d;
    }));
    list.children[idx]?.scrollIntoView({ block: 'nearest' });
  };
  const go = () => { const it = items[idx]; m.close(); if (it) { try { const r = it.run(); if (r && r.catch) r.catch((e) => toast(e.message)); } catch (e) { toast(e.message); } } };
  input.oninput = () => { idx = 0; build(); };
  input.onkeydown = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); idx = Math.min(items.length - 1, idx + 1); build(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); idx = Math.max(0, idx - 1); build(); }
    else if (e.key === 'Enter') { e.preventDefault(); go(); }
  };
  build(); setTimeout(() => input.focus(), 0);
}

// Minimal Markdown renderer (escaped first, so it is safe for user notes).
function markdown(src) {
  // Input is HTML-escaped first, so only the tags below can appear.
  const lines = esc(src || '').split('\n'); const out = []; let list = null, inCode = false, table = null;
  const inline = (s) => s.replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>').replace(/(^|[^*])\*([^*\s][^*]*)\*/g, '$1<i>$2</i>')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  const closeList = () => { if (list) { out.push(`</${list}>`); list = null; } };
  const closeTable = () => { if (table) { out.push('<table class="mdt">' + table.map((r, i) => '<tr>' + r.map((c) => i === 0 ? `<th>${inline(c)}</th>` : `<td>${inline(c)}</td>`).join('') + '</tr>').join('') + '</table>'); table = null; } };
  for (const l of lines) {
    if (l.startsWith('```')) { closeList(); closeTable(); out.push(inCode ? '</pre>' : '<pre>'); inCode = !inCode; continue; }
    if (inCode) { out.push(l); continue; }
    if (/^\s*\|.*\|\s*$/.test(l)) {
      closeList();
      const cells = l.trim().slice(1, -1).split('|').map((c) => c.trim());
      if (cells.every((c) => /^:?-{2,}:?$/.test(c))) continue;
      (table ||= []).push(cells); continue;
    }
    closeTable();
    const li = l.match(/^\s*[-*] (.*)$/), ol = l.match(/^\s*\d+[.)] (.*)$/);
    if (li || ol) { const kind = li ? 'ul' : 'ol'; if (list !== kind) { closeList(); out.push(`<${kind}>`); list = kind; } out.push('<li>' + inline((li || ol)[1]) + '</li>'); continue; }
    closeList();
    const hm = l.match(/^(#{1,4}) (.*)$/);
    if (hm) { const n = Math.min(hm[1].length, 3); out.push(`<h${n}>${inline(hm[2])}</h${n}>`); }
    else if (/^\s*(-{3,}|\*{3,})\s*$/.test(l)) out.push('<hr>');
    else out.push(l.trim() ? '<p>' + inline(l) + '</p>' : '');
  }
  closeList(); closeTable(); if (inCode) out.push('</pre>');
  return out.join('\n');
}

// ============================ shared flow filter ============================
const MIME_CATS = { html: 'HTML', script: 'Script', xml: 'XML', css: 'CSS', text: 'Other text', images: 'Images', binary: 'Other binary' };
function mimeCat(m) {
  if (!m) return null;
  if (m.includes('html')) return 'html';
  if (m.includes('javascript') || m.includes('ecmascript')) return 'script';
  if (m.includes('xml')) return 'xml';
  if (m.includes('css')) return 'css';
  if (m.startsWith('image/')) return 'images';
  if (m.startsWith('text/') || m.includes('json')) return 'text';
  return 'binary';
}
const DEFAULT_FILTER = () => ({
  inScope: false, hideNoResp: false, paramsOnly: false, annotated: false,
  mime: { html: true, script: true, xml: true, css: true, text: true, images: true, binary: true },
  status: { 1: true, 2: true, 3: true, 4: true, 5: true },
  term: '', regex: false, cs: false, neg: false, bodies: true,
  showExtOn: false, showExt: 'asp,aspx,jsp,php', hideExtOn: false, hideExt: 'js,gif,jpg,png,css,ico,svg,woff,woff2',
  scriptOn: false, script: 'return item.status >= 400;',
});
class FilterBar {
  constructor(host, id, onchange, extra) {
    this.id = id; this.onchange = onchange; this.F = Object.assign(DEFAULT_FILTER(), store.get('filter:' + id, {}));
    this.bodyIds = null; this.compiled = null; this.scriptErr = '';
    const bar = el('div', 'fbar');
    this.sum = el('button', 'fsum'); this.sum.onclick = () => this.open();
    this.quick = el('input'); this.quick.type = 'search'; this.quick.placeholder = 'Search…'; this.quick.style.width = '220px'; this.quick.value = this.F.term;
    this.quick.oninput = debounce(() => { this.F.term = this.quick.value; this.changed(); }, 200);
    this.count = el('span', 'hint');
    bar.append(el('span', 'hint', 'Filter:'), this.sum, this.quick, this.count);
    if (extra) for (const x of extra) bar.append(x);
    host.append(bar); this.bar = bar;
    this.refreshBodies = debounce(() => this.searchBodies(), 600);
    bus.on('flow', () => { if (this.F.term && this.F.bodies) this.refreshBodies(); });
    this.compile(); this.summary(); if (this.F.term && this.F.bodies) this.searchBodies();
  }
  changed() { store.set('filter:' + this.id, this.F); this.compile(); this.summary(); if (this.F.term && this.F.bodies) this.searchBodies(); else this.bodyIds = null; this.onchange(); }
  async searchBodies() {
    const term = this.F.term;
    try { const ids = await postJson('/api/search', { term, regex: this.F.regex, case: this.F.cs }); if (term === this.F.term) { this.bodyIds = new Set(ids); this.onchange(); } }
    catch (e) { this.bodyIds = null; }
  }
  compile() {
    const F = this.F; this.scriptErr = ''; this.script = null;
    if (F.scriptOn) { try { this.script = new Function('item', F.script); } catch (e) { this.scriptErr = e.message; } }
    let re = null; if (F.term) { try { re = new RegExp(F.regex ? F.term : escRe(F.term), F.cs ? '' : 'i'); } catch (e) { re = /$^/; } }
    const exts = (s) => new Set(s.split(/[\s,;]+/).map((x) => x.replace(/^\./, '').toLowerCase()).filter(Boolean));
    const show = F.showExtOn ? exts(F.showExt) : null, hide = F.hideExtOn ? exts(F.hideExt) : null;
    this.fn = (f) => {
      if (this.script) { try { return !!this.script(f); } catch (e) { return false; } }
      if (F.inScope && !f.in_scope) return false;
      if (F.hideNoResp && f.status == null) return false;
      if (F.paramsOnly && !f.params) return false;
      if (F.annotated && !f.highlight && !f.note) return false;
      const cat = mimeCat(f.mime); if (cat && !F.mime[cat]) return false;
      if (f.status != null && !F.status[String(f.status)[0]]) return false;
      if (show && !show.has(f.ext)) return false;
      if (hide && f.ext && hide.has(f.ext)) return false;
      if (re) {
        let hit = re.test(`${f.method} ${f.url} ${f.status ?? ''} ${f.mime || ''} ${f.title || ''} ${f.note || ''}`);
        if (!hit && this.bodyIds) hit = this.bodyIds.has(f.id);
        if (hit === F.neg) return false;
      }
      return true;
    };
  }
  summary() {
    const F = this.F, D = DEFAULT_FILTER(), parts = [];
    if (F.scriptOn) parts.push(this.scriptErr ? 'script error: ' + this.scriptErr : 'script filter');
    else {
      if (F.inScope) parts.push('in-scope only'); if (F.hideNoResp) parts.push('hiding items without responses');
      if (F.paramsOnly) parts.push('parameterized only'); if (F.annotated) parts.push('annotated only');
      const offM = Object.keys(D.mime).filter((k) => !F.mime[k]); if (offM.length) parts.push('hiding ' + offM.map((k) => MIME_CATS[k]).join(', '));
      const offS = Object.keys(D.status).filter((k) => !F.status[k]); if (offS.length) parts.push('hiding ' + offS.map((k) => k + 'xx').join(', '));
      if (F.showExtOn) parts.push('only .' + F.showExt.replace(/[\s,;]+/g, ' .')); if (F.hideExtOn) parts.push('hiding .' + F.hideExt.replace(/[\s,;]+/g, ' .'));
      if (F.term) parts.push((F.neg ? 'not matching ' : 'matching ') + JSON.stringify(F.term));
    }
    this.sum.textContent = parts.length ? 'Filter settings: ' + parts.join('; ') : 'Filter settings: Showing all items';
    if (document.activeElement !== this.quick) this.quick.value = F.term;
  }
  setCount(shown, total) { this.count.textContent = `${shown} of ${total} items`; }
  open() {
    const F = JSON.parse(JSON.stringify(this.F));
    const body = h(`<div>
      <div class="inline" style="margin-bottom:10px"><label class="chk"><input type="radio" name="fm" value="settings"> Settings mode</label><label class="chk"><input type="radio" name="fm" value="script"> Script mode</label></div>
      <div class="fpanel" data-m="settings">
        <fieldset><legend>Filter by request type</legend>
          <label class="chk"><input type="checkbox" data-k="inScope"> Show only in-scope items</label>
          <label class="chk"><input type="checkbox" data-k="hideNoResp"> Hide items without responses</label>
          <label class="chk"><input type="checkbox" data-k="paramsOnly"> Show only parameterized requests</label>
          <label class="chk"><input type="checkbox" data-k="annotated"> Show only highlighted or noted items</label></fieldset>
        <fieldset><legend>Filter by MIME type</legend><div data-mime></div></fieldset>
        <fieldset><legend>Filter by status code</legend><div data-status></div></fieldset>
        <fieldset style="grid-column: span 2"><legend>Filter by search term</legend>
          <input type="text" data-k="term" placeholder="Search term">
          <div class="inline"><label class="chk"><input type="checkbox" data-k="regex"> Regex</label><label class="chk"><input type="checkbox" data-k="cs"> Case sensitive</label>
          <label class="chk"><input type="checkbox" data-k="neg"> Negative search</label><label class="chk"><input type="checkbox" data-k="bodies"> Search request and response bodies</label></div></fieldset>
        <fieldset><legend>Filter by file extension</legend>
          <label class="chk"><input type="checkbox" data-k="showExtOn"> Show only:</label><input type="text" data-k="showExt">
          <label class="chk"><input type="checkbox" data-k="hideExtOn"> Hide:</label><input type="text" data-k="hideExt"></fieldset>
      </div>
      <div data-m="script" style="display:none">
        <p class="hint">JavaScript function body. <code>item</code> has: id, method, url, host, path, ext, params, status, mime, req_size, resp_size, duration_ms, state, tag, in_scope, highlight, note, title, ip, cookies. Return true to show the item.</p>
        <div class="inline" style="margin-bottom:4px"><select data-lib><option value="">Load from script library…</option></select></div>
        <textarea class="plain" rows="8" data-k="script"></textarea><div class="hint" data-err></div></div>
    </div>`);
    const fill = (sel, obj, labels) => { const box = $(sel, body); for (const k of Object.keys(obj)) { const l = el('label', 'chk'); l.style.display = 'flex'; const c = el('input'); c.type = 'checkbox'; c.checked = obj[k]; c.onchange = () => { obj[k] = c.checked; }; l.append(c, ' ' + labels(k)); box.append(l); } };
    fill('[data-mime]', F.mime, (k) => MIME_CATS[k]); fill('[data-status]', F.status, (k) => k + 'xx');
    $$('[data-k]', body).forEach((i) => { const k = i.dataset.k; if (i.type === 'checkbox') { i.checked = F[k]; i.onchange = () => { F[k] = i.checked; }; } else { i.value = F[k]; i.oninput = () => { F[k] = i.value; }; } });
    const mode = (m) => { $$('[data-m]', body).forEach((d) => d.style.display = d.dataset.m === m ? '' : 'none'); F.scriptOn = m === 'script'; };
    $$('input[name=fm]', body).forEach((r) => { r.checked = (r.value === 'script') === F.scriptOn; r.onchange = () => mode(r.value); }); mode(F.scriptOn ? 'script' : 'settings');
    const lib = $('[data-lib]', body);
    for (const s of (window.Scripts ? Scripts.byType('filter') : [])) { const o = el('option', null, s.name); o.value = s.id; lib.append(o); }
    lib.onchange = () => { const s = Scripts.all().find((x) => x.id === lib.value); if (s) { const ta = $('[data-k=script]', body); ta.value = s.code; F.script = s.code; } };
    const presets = store.get('filter-presets', {});
    modal('Filter settings', body, [
      { label: 'Save preset…', fn: async () => { const n = await ask('Preset name'); if (n) { presets[n] = F; store.set('filter-presets', presets); toast('Preset saved', true); } return false; } },
      { label: 'Load preset…', fn: () => { const names = Object.keys(presets); if (!names.length) { toast('No presets saved yet', true); return false; } showMenu(innerWidth / 2 - 100, innerHeight / 2, names.map((n) => ({ label: n, fn: () => { this.F = Object.assign(DEFAULT_FILTER(), presets[n]); this.changed(); $('.modal-back:not(.closing)')?.remove(); } }))); return false; } },
      { label: 'Restore defaults', fn: () => { this.F = DEFAULT_FILTER(); this.changed(); } },
      { label: 'Cancel' },
      { label: 'Apply', primary: true, fn: () => { this.F = F; this.changed(); if (this.scriptErr) { toast('Script error: ' + this.scriptErr); } } },
    ], { wide: false, cls: 'filter-modal' }).box.style.width = 'min(880px, 96vw)';
  }
}

// Columns shared by tables of flows.
const statusOf = (f) => {
  if (f.state === 'error') return ['error', 'serr'];
  if (f.state === 'dropped') return ['dropped', 'serr'];
  if (f.state === 'held-request' || f.state === 'held-response') return ['held', 'sheld'];
  if (f.status == null) return ['', 'dimc'];
  return [String(f.status), 's' + String(f.status)[0]];
};
function mimeLabel(f) {
  const m = f.mime; if (!m) return f.tag === 'websocket' ? 'WebSocket' : '';
  if (m.includes('json')) return 'JSON'; if (m.includes('html')) return 'HTML'; if (m.includes('javascript')) return 'script';
  if (m.includes('css')) return 'CSS'; if (m.includes('xml')) return 'XML'; if (m === 'text/plain') return 'text';
  if (m.startsWith('image/')) return m.slice(6).split('+')[0].toUpperCase();
  return m.split('/')[1] || m;
}
const tick = (b) => (b ? '✓' : '');
const TOOL_NAMES = { proxy: 'Proxy', replay: 'Replay', fuzzer: 'Fuzzer', websocket: 'Proxy', import: 'Import', scanner: 'Scanner', ai: 'AI' };
const FLOW_COLS = {
  id: { k: 'id', t: '#', w: '58px', get: (f) => f.id, cls: () => 'dimc' },
  time: { k: 'time', t: 'Time', w: '72px', get: (f) => clock(f.ts), sort: (f) => f.ts },
  tool: { k: 'tool', t: 'Tool', w: '64px', get: (f) => TOOL_NAMES[f.tag] || f.tag },
  host: { k: 'host', t: 'Host', w: '18%', get: (f) => splitUrl(f.url).origin },
  method: { k: 'method', t: 'Method', w: '68px', get: (f) => f.method },
  url: { k: 'url', t: 'URL', w: '', get: (f) => f.path, title: (f) => f.url },
  path: { k: 'path', t: 'Path', w: '', get: (f) => f.path.split('?')[0], title: (f) => f.url },
  query: { k: 'query', t: 'Query', w: '14%', get: (f) => { const i = f.path.indexOf('?'); return i < 0 ? '' : f.path.slice(i + 1); } },
  params: { k: 'params', t: 'Params', w: '58px', get: (f) => tick(f.params), cls: () => 'c' },
  edited: { k: 'edited', t: 'Edited', w: '56px', get: (f) => tick(f.edited_req || f.edited_resp), cls: () => 'c' },
  status: { k: 'status', t: 'Status code', w: '88px', get: (f) => statusOf(f)[0], cls: (f) => statusOf(f)[1], sort: (f) => f.status ?? 0, title: (f) => f.error || '' },
  length: { k: 'length', t: 'Length', w: '70px', get: (f) => f.resp_size ?? '', sort: (f) => f.resp_size ?? -1, cls: () => 'r' },
  mime: { k: 'mime', t: 'MIME type', w: '84px', get: mimeLabel },
  ext: { k: 'ext', t: 'Extension', w: '74px', get: (f) => f.ext },
  title: { k: 'title', t: 'Title', w: '14%', get: (f) => f.title || '' },
  notes: { k: 'notes', t: 'Notes', w: '12%', get: (f) => (f.note || '').split('\n')[0] },
  tls: { k: 'tls', t: 'TLS', w: '42px', get: (f) => tick(f.url.startsWith('https')), cls: () => 'c' },
  ip: { k: 'ip', t: 'IP', w: '110px', get: (f) => f.ip || '' },
  cookies: { k: 'cookies', t: 'Cookies', w: '14%', get: (f) => f.cookies || '' },
  protocol: { k: 'protocol', t: 'Protocol', w: '74px', get: (f) => f.protocol || '' },
  rtt: { k: 'rtt', t: 'Response timer', w: '96px', get: (f) => f.duration_ms != null ? f.duration_ms + ' ms' : '', sort: (f) => f.duration_ms ?? -1, cls: () => 'r' },
  scope: { k: 'scope', t: 'In scope', w: '64px', get: (f) => tick(f.in_scope), cls: () => 'c' },
};
const flowRowClass = (f) => f.highlight ? 'hl-' + f.highlight : '';
