//! DOM testing: a small Chromium extension loaded into the browser opened
//! from the UI. It hooks DOM XSS sinks and postMessage listeners in every
//! page and reports, through its background worker, to
//! `https://strobes.proxy/dom-report` (handled by the proxy itself).

use std::{path::Path, sync::Mutex};

use serde_json::{json, Value};

use crate::state::{now_ms, AppState};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn csp_amend() {
        assert_eq!(csp_allow("default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'", "script-src", "'sha256-x'"), "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic' 'sha256-x'");
        assert_eq!(csp_allow("default-src 'none'", "connect-src", "https://strobes.proxy"), "default-src 'none'; connect-src  https://strobes.proxy");
        assert_eq!(csp_allow("img-src *", "script-src", "'sha256-x'"), "img-src *");
    }
}

#[derive(Default)]
pub struct DomEvents(pub Mutex<Vec<Value>>);

/// A per-install canary string: put it in a URL, form field or message and
/// the extension reports any sink it reaches.
pub fn canary(state: &AppState) -> String {
    let h: String = state.ca.leaf_spki_sha256().chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect::<String>().to_ascii_lowercase();
    format!("spcanary{h}")
}

const MANIFEST: &str = r#"{
  "manifest_version": 3,
  "name": "Strobes Proxy DOM testing",
  "version": "1.0",
  "description": "Reports DOM XSS sinks reached by the Strobes canary, postMessage traffic and prototype pollution to Strobes Proxy.",
  "background": { "service_worker": "bg.js" },
  "host_permissions": ["https://strobes.proxy/*"],
  "content_scripts": [
    { "matches": ["<all_urls>"], "js": ["inject.js"], "run_at": "document_start", "all_frames": true, "world": "MAIN" },
    { "matches": ["<all_urls>"], "js": ["bridge.js"], "run_at": "document_start", "all_frames": true }
  ]
}"#;

const BG: &str = r#"chrome.runtime.onMessage.addListener((msg) => {
  fetch('https://strobes.proxy/dom-report', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: JSON.stringify(msg) }).catch(() => {});
});"#;

const BRIDGE: &str = r#"window.addEventListener('message', (e) => {
  if (e.source === window && e.data && e.data.__strobesDom) chrome.runtime.sendMessage(e.data.report);
}, true);"#;

const INJECT: &str = r#"(() => {
  if (window.__strobesDomHooked) return; window.__strobesDomHooked = true;
  const CANARY = '__CANARY__';
  const page = location.href;
  const seen = new Set();
  const report = (r) => {
    const key = r.type + '|' + (r.sink || r.direction || '') + '|' + String(r.value || r.data || '').slice(0, 200);
    if (seen.has(key)) return; seen.add(key);
    r.page = page; r.frame = window !== window.top;
    __SEND__
  };
  const stack = () => { try { return (new Error().stack || '').split('\n').slice(3, 9).join('\n'); } catch (e) { return ''; } };
  const check = (sink, v) => {
    try { const s = typeof v === 'string' ? v : (v && v.toString ? String(v) : ''); if (s && s.toLowerCase().includes(CANARY)) report({ type: 'sink', sink, value: s.slice(0, 2000), stack: stack() }); } catch (e) {}
  };
  const hookSetter = (proto, prop, sink) => {
    const d = Object.getOwnPropertyDescriptor(proto, prop); if (!d || !d.set) return;
    Object.defineProperty(proto, prop, Object.assign({}, d, { set(v) { check(sink, v); return d.set.call(this, v); } }));
  };
  hookSetter(Element.prototype, 'innerHTML', 'element.innerHTML');
  hookSetter(Element.prototype, 'outerHTML', 'element.outerHTML');
  hookSetter(HTMLIFrameElement.prototype, 'srcdoc', 'iframe.srcdoc');
  hookSetter(HTMLScriptElement.prototype, 'src', 'script.src');
  hookSetter(HTMLScriptElement.prototype, 'text', 'script.text');
  hookSetter(HTMLAnchorElement.prototype, 'href', 'a.href');
  const wrap = (obj, name, sink, argIndex = 0) => {
    const orig = obj[name]; if (typeof orig !== 'function') return;
    obj[name] = function (...a) { check(sink, a[argIndex]); return orig.apply(this, a); };
  };
  wrap(Element.prototype, 'insertAdjacentHTML', 'element.insertAdjacentHTML', 1);
  wrap(Document.prototype, 'write', 'document.write');
  wrap(Document.prototype, 'writeln', 'document.writeln');
  wrap(Element.prototype, 'setAttribute', 'element.setAttribute', 1);
  wrap(Range.prototype, 'createContextualFragment', 'range.createContextualFragment');
  wrap(window, 'eval', 'eval');
  wrap(window, 'setTimeout', 'setTimeout(string)');
  wrap(window, 'setInterval', 'setInterval(string)');
  const OrigFunction = window.Function;
  window.Function = function (...a) { a.forEach((x) => check('Function()', x)); return OrigFunction.apply(this, a); };
  window.Function.prototype = OrigFunction.prototype;
  try { wrap(Location.prototype, 'assign', 'location.assign'); wrap(Location.prototype, 'replace', 'location.replace'); } catch (e) {}
  // jQuery sinks, once jQuery appears.
  let jq = false;
  const hookJq = () => {
    const $ = window.jQuery; if (!$ || jq || !$.fn) return; jq = true;
    for (const m of ['html', 'append', 'prepend', 'after', 'before', 'replaceWith']) { const o = $.fn[m]; if (o) $.fn[m] = function (...a) { check('jQuery.' + m, a[0]); return o.apply(this, a); }; }
    const oi = $.fn.init; if (oi) { $.fn.init = function (sel, ...r) { if (typeof sel === 'string' && sel.includes('<')) check('jQuery()', sel); return new oi(sel, ...r); }; $.fn.init.prototype = $.fn; }
  };
  document.addEventListener('DOMContentLoaded', hookJq); setTimeout(hookJq, 1500);
  // postMessage: log listeners receiving messages, and outgoing messages.
  const oAdd = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, fn, opts) {
    if (type === 'message' && this === window && typeof fn === 'function') {
      const wrapped = function (e) {
        if (!(e.data && e.data.__strobesDom)) {
          let data; try { data = typeof e.data === 'string' ? e.data : JSON.stringify(e.data); } catch (x) { data = String(e.data); }
          report({ type: 'message', direction: 'received', origin: e.origin, data: String(data).slice(0, 2000), handler: String(fn).slice(0, 600), canary: String(data).toLowerCase().includes(CANARY) });
        }
        return fn.apply(this, arguments);
      };
      return oAdd.call(this, type, wrapped, opts);
    }
    return oAdd.call(this, type, fn, opts);
  };
  const oPost = window.postMessage;
  window.postMessage = function (msg, target, t) {
    if (!(msg && msg.__strobesDom)) { let d; try { d = typeof msg === 'string' ? msg : JSON.stringify(msg); } catch (x) { d = String(msg); } report({ type: 'message', direction: 'sent', origin: String(target), data: String(d).slice(0, 2000) }); }
    return oPost.apply(this, arguments);
  };
  // Prototype pollution: test URLs add strobespp=polluted through __proto__.
  const pp = () => { try { if (({}).strobespp === 'polluted' || Object.prototype.strobespp) report({ type: 'prototype_pollution', value: 'Object.prototype.strobespp = ' + Object.prototype.strobespp }); } catch (e) {} };
  document.addEventListener('DOMContentLoaded', pp); window.addEventListener('load', () => setTimeout(pp, 500));
  // Sources: note when the canary is present in a source at load.
  if ((location.href + document.referrer + (window.name || '')).toLowerCase().includes(CANARY)) report({ type: 'source', value: 'The canary is present in location/referrer/window.name' });
})();"#;

const SEND_EXTENSION: &str = "try { window.postMessage({ __strobesDom: true, report: r }, '*'); } catch (e) {}";
const SEND_DIRECT: &str = "try { fetch('https://strobes.proxy/dom-report', { method: 'POST', mode: 'no-cors', keepalive: true, headers: { 'content-type': 'text/plain' }, body: JSON.stringify(r) }); } catch (e) {}";

/// Write the extension (with this install's canary) into `dir`.
pub fn write_extension(dir: &Path, canary: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("manifest.json"), MANIFEST)?;
    std::fs::write(dir.join("bg.js"), BG)?;
    std::fs::write(dir.join("bridge.js"), BRIDGE)?;
    std::fs::write(dir.join("inject.js"), INJECT.replace("__CANARY__", canary).replace("__SEND__", SEND_EXTENSION))?;
    Ok(())
}

/// The hook script as injected into pages by the proxy.
fn page_script(canary: &str) -> String {
    INJECT.replace("__CANARY__", canary).replace("__SEND__", SEND_DIRECT)
}

/// Add `extra` sources to a CSP directive, or to default-src when the
/// directive is absent (copying default-src's sources so nothing is lost).
fn csp_allow(policy: &str, directive: &str, extra: &str) -> String {
    let mut parts: Vec<String> = policy.split(';').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
    let name_of = |p: &str| p.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    if let Some(p) = parts.iter_mut().find(|p| name_of(p) == directive) {
        // 'none' can't be combined with sources.
        let kept: Vec<&str> = p.split_whitespace().filter(|t| !t.eq_ignore_ascii_case("'none'")).collect();
        *p = format!("{} {extra}", kept.join(" "));
    } else if let Some(d) = parts.iter().find(|p| name_of(p) == "default-src").cloned() {
        let srcs: Vec<&str> = d.split_whitespace().skip(1).filter(|t| !t.eq_ignore_ascii_case("'none'")).collect();
        parts.push(format!("{directive} {} {extra}", srcs.join(" ")));
    }
    parts.join("; ")
}

/// Inject the hook script into an HTML response sent to the browser.
pub fn inject(state: &AppState, resp: &crate::state::RespMsg) -> Option<crate::state::RespMsg> {
    if !crate::state::header(&resp.headers, "content-type").is_some_and(|c| c.to_ascii_lowercase().contains("text/html")) {
        return None;
    }
    let body = std::str::from_utf8(&resp.body).ok()?;
    let script = page_script(&canary(state));
    let digest = ring::digest::digest(&ring::digest::SHA256, script.as_bytes());
    use base64::Engine;
    let hash = format!("'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(digest.as_ref()));
    let tag = format!("<script>{script}</script>");
    let lower = body.to_ascii_lowercase();
    let at = ["<head", "<html"].iter().find_map(|t| lower.find(t).and_then(|i| lower[i..].find('>').map(|j| i + j + 1))).unwrap_or(0);
    let mut out = resp.clone();
    out.body = bytes::Bytes::from(format!("{}{tag}{}", &body[..at], &body[at..]));
    for (k, v) in out.headers.iter_mut() {
        if k.eq_ignore_ascii_case("content-security-policy") {
            *v = csp_allow(&csp_allow(v, "script-src", &hash), "connect-src", "https://strobes.proxy");
        }
    }
    Some(out)
}

/// A report from the extension.
pub fn report(state: &AppState, body: &[u8]) {
    let Ok(mut v) = serde_json::from_slice::<Value>(body) else { return };
    v["ts"] = json!(now_ms());
    let page = v["page"].as_str().unwrap_or("").to_string();
    let kind = v["type"].as_str().unwrap_or("").to_string();
    if reqwest::Url::parse(&page).is_ok() {
        match kind.as_str() {
            "sink" => {
                let sink = v["sink"].as_str().unwrap_or("?");
                let navigation = sink.starts_with("location") || sink == "a.href" || sink == "script.src";
                state.add_custom_issue(
                    &format!("DOM-based {} (canary reached {sink})", if navigation { "open redirection or script injection" } else { "cross-site scripting" }),
                    if navigation { "Medium" } else { "High" },
                    "Tentative",
                    &format!("Data containing the canary reached the {sink} sink in the browser.\n\nValue: {}\n\nStack:\n{}", v["value"].as_str().unwrap_or(""), v["stack"].as_str().unwrap_or("")),
                    "Client-side code takes data from an attacker-controllable source (URL, referrer, postMessage, storage) and passes it to a dangerous sink. Confirm by crafting a payload for the sink's context.",
                    "Avoid dangerous sinks (innerHTML, document.write, eval); use textContent and safe DOM APIs, and sanitise HTML with a library such as DOMPurify when it must be rendered.",
                    &page,
                    None,
                    vec![canary(state)],
                );
            }
            "prototype_pollution" => {
                state.add_custom_issue(
                    "Client-side prototype pollution",
                    "Medium",
                    "Firm",
                    &format!("Loading the page with a __proto__ payload in the URL set {}.", v["value"].as_str().unwrap_or("")),
                    "Client-side code merges attacker-controlled keys into objects, so properties can be added to Object.prototype. With a suitable gadget this leads to DOM XSS.",
                    "Block __proto__, constructor and prototype keys when parsing query strings or merging objects; use Object.create(null) or Map for lookups.",
                    &page,
                    None,
                    vec!["strobespp".into()],
                );
            }
            _ => {}
        }
    }
    {
        let mut ev = state.dom.0.lock().unwrap();
        ev.push(v.clone());
        if ev.len() > 2000 {
            ev.remove(0);
        }
    }
    state.emit_volatile(json!({"type": "dom", "event": v}));
}
