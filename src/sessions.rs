//! Session handling rules and macros. Rules run for the tools they apply to
//! and modify each outgoing request: add cookie-jar cookies, set headers,
//! cookies or parameters, run a macro (a recorded request sequence such as a
//! login) and copy values from its final response, or check that the session
//! is still valid and run the macro only when it isn't.

use std::sync::Arc;

use bytes::Bytes;
use regex::Regex;
use serde_json::json;

use crate::{
    proxy::send_upstream,
    state::{header, now_ms, set_header, AppState, Macro, ReqMsg, RespMsg},
};

fn resp_text(r: &RespMsg) -> String {
    let mut s = format!("HTTP/1.1 {}\r\n", r.status);
    for (k, v) in &r.headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    s.push_str(&String::from_utf8_lossy(&r.body));
    s
}

pub fn set_cookie(req: &mut ReqMsg, name: &str, value: &str) {
    let existing = header(&req.headers, "cookie").unwrap_or("").to_string();
    let mut pairs: Vec<(String, String)> = existing.split(';').filter_map(|p| p.split_once('=').map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))).collect();
    match pairs.iter_mut().find(|(n, _)| n == name) {
        Some(p) => p.1 = value.to_string(),
        None => pairs.push((name.to_string(), value.to_string())),
    }
    set_header(&mut req.headers, "Cookie", &pairs.iter().map(|(a, b)| format!("{a}={b}")).collect::<Vec<_>>().join("; "));
}

/// Set a parameter wherever it already appears (query and/or form body);
/// if it appears nowhere it is added to the query string.
pub fn set_param(req: &mut ReqMsg, name: &str, value: &str) {
    let mut done = false;
    if let Ok(mut u) = reqwest::Url::parse(&req.url) {
        let mut pairs: Vec<(String, String)> = u.query_pairs().map(|(a, b)| (a.into_owned(), b.into_owned())).collect();
        if let Some(p) = pairs.iter_mut().find(|(k, _)| k == name) {
            p.1 = value.to_string();
            done = true;
            u.query_pairs_mut().clear().extend_pairs(pairs);
            req.url = u.to_string();
        }
    }
    if header(&req.headers, "content-type").is_some_and(|c| c.contains("x-www-form-urlencoded")) {
        let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(&req.body).map(|(a, b)| (a.into_owned(), b.into_owned())).collect();
        if let Some(p) = pairs.iter_mut().find(|(k, _)| k == name) {
            p.1 = value.to_string();
            done = true;
            req.body = Bytes::from(url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish());
        }
    }
    if !done {
        if let Ok(mut u) = reqwest::Url::parse(&req.url) {
            u.query_pairs_mut().append_pair(name, value);
            req.url = u.to_string();
        }
    }
}

/// Run a macro: each request in turn, carrying cookies from the jar and
/// updating the jar from each response. Returns every exchange.
pub async fn run_macro(state: &AppState, m: &Macro) -> Vec<(ReqMsg, Result<RespMsg, String>)> {
    let mut out = Vec::new();
    for r in &m.requests {
        let mut req = r.clone();
        state.jar_apply(&mut req);
        let res = send_upstream(state, &req).await.map(|(resp, _)| resp).map_err(|e| format!("{e:#}"));
        if let Ok(resp) = &res {
            state.jar_update(&req.url, resp);
        }
        out.push((req, res));
    }
    out
}

/// Apply every enabled rule for `tool` to `req`.
pub async fn apply(state: &Arc<AppState>, tool: &str, req: &mut ReqMsg) {
    let s = state.settings();
    let rules: Vec<_> = s.session_rules.iter().filter(|r| r.enabled && r.tools.iter().any(|t| t == tool)).cloned().collect();
    if rules.is_empty() {
        return;
    }
    let mut trace = Vec::new();
    for rule in rules {
        if rule.scope_only && !state.compiled().in_scope(&req.url) {
            trace.push(format!("Rule \"{}\": skipped (out of scope)", rule.description));
            continue;
        }
        for a in &rule.actions {
            match a.kind.as_str() {
                "use_jar" => {
                    state.jar_apply(req);
                    trace.push(format!("Rule \"{}\": added cookies from the jar", rule.description));
                }
                "set_header" => {
                    set_header(&mut req.headers, &a.name, &a.value);
                    trace.push(format!("Rule \"{}\": set header {}", rule.description, a.name));
                }
                "set_cookie" => {
                    set_cookie(req, &a.name, &a.value);
                    trace.push(format!("Rule \"{}\": set cookie {}", rule.description, a.name));
                }
                "set_param" => {
                    set_param(req, &a.name, &a.value);
                    trace.push(format!("Rule \"{}\": set parameter {}", rule.description, a.name));
                }
                "run_macro" | "check_session" => {
                    if a.kind == "check_session" && !a.check_regex.is_empty() {
                        // Issue the request as-is; if the response shows a valid
                        // session, nothing else is needed.
                        let valid = match (Regex::new(&a.check_regex), send_upstream(state, req).await) {
                            (Ok(re), Ok((resp, _))) => re.is_match(&resp_text(&resp)),
                            _ => false,
                        };
                        if valid {
                            trace.push(format!("Rule \"{}\": session is valid", rule.description));
                            continue;
                        }
                        trace.push(format!("Rule \"{}\": session invalid, running macro", rule.description));
                    }
                    let Some(m) = s.macros.iter().find(|m| m.id == a.macro_id) else {
                        trace.push(format!("Rule \"{}\": macro not found", rule.description));
                        continue;
                    };
                    let results = run_macro(state, m).await;
                    trace.push(format!("Rule \"{}\": ran macro \"{}\" ({} requests)", rule.description, m.name, results.len()));
                    let last = results.last().and_then(|(_, r)| r.as_ref().ok()).map(resp_text).unwrap_or_default();
                    for ex in &a.extract {
                        let Ok(re) = Regex::new(&ex.regex) else { continue };
                        let Some(val) = re.captures(&last).and_then(|c| c.get(1).or_else(|| c.get(0))).map(|m| m.as_str().to_string()) else {
                            trace.push(format!("  could not extract {} (no match)", ex.name));
                            continue;
                        };
                        match ex.target.as_str() {
                            "header" => set_header(&mut req.headers, &ex.name, &val),
                            "cookie" => set_cookie(req, &ex.name, &val),
                            _ => set_param(req, &ex.name, &val),
                        }
                        trace.push(format!("  set {} {} from the macro response", ex.target, ex.name));
                    }
                    if a.update_jar {
                        state.jar_apply(req);
                    }
                }
                _ => {}
            }
        }
    }
    state.session_trace(json!({"ts": now_ms(), "tool": tool, "url": req.url, "steps": trace}));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_and_cookies() {
        let mut r = ReqMsg {
            method: "POST".into(),
            url: "https://a.test/x?csrf=old&q=1".into(),
            headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into()), ("Cookie".into(), "a=1; b=2".into())],
            body: Bytes::from("token=old&x=y"),
        };
        set_param(&mut r, "csrf", "new");
        set_param(&mut r, "token", "t 2");
        set_param(&mut r, "added", "z");
        set_cookie(&mut r, "b", "3");
        set_cookie(&mut r, "c", "4");
        assert_eq!(r.url, "https://a.test/x?csrf=new&q=1&added=z");
        assert_eq!(&r.body[..], b"token=t+2&x=y");
        assert_eq!(header(&r.headers, "cookie"), Some("a=1; b=3; c=4"));
    }
}
