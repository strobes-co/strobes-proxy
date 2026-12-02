//! Shared application state: flow history, WebSocket messages, the
//! interception queue, settings (scope, interception rules, match and replace),
//! the event log, the organizer, project persistence and the event bus that
//! feeds the UI.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock, RwLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Context;
use base64::Engine;
use bytes::Bytes;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, oneshot};
use tokio_rustls::TlsConnector;

use crate::{
    ca::CertAuthority,
    fuzzer::Attack,
    scanner::{self, Issue},
};

const MAX_FLOWS: usize = 20_000;
const MAX_WS: usize = 20_000;
const MAX_LOG: usize = 2_000;
const MAX_DISCOVERED: usize = 50_000;

/// Serde adapter storing `Bytes` as base64 text.
pub mod b64 {
    use base64::Engine;
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map(Bytes::from)
            .map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ReqMsg {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    #[serde(with = "b64")]
    pub body: Bytes,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RespMsg {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    #[serde(with = "b64")]
    pub body: Bytes,
}

impl ReqMsg {
    pub fn to_raw(&self) -> String {
        let mut s = format!("{} {} HTTP/1.1\r\n", self.method, path_of(&self.url));
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str("\r\n");
        s.push_str(&String::from_utf8_lossy(&self.body));
        s
    }
}

impl RespMsg {
    pub fn to_raw(&self) -> String {
        let mut s = format!("HTTP/1.1 {}\r\n", self.status);
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str("\r\n");
        s.push_str(&String::from_utf8_lossy(&self.body));
        s
    }
}

#[derive(Clone, PartialEq)]
pub enum Message {
    Request(ReqMsg),
    Response(RespMsg),
    Ws(WsFrameMsg),
}

/// A WebSocket message held for interception.
#[derive(Clone, PartialEq)]
pub struct WsFrameMsg {
    pub url: String,
    pub to_server: bool,
    pub opcode: u8,
    pub data: Bytes,
}

impl Message {
    pub fn kind(&self) -> &'static str {
        match self {
            Message::Request(_) => "request",
            Message::Response(_) => "response",
            Message::Ws(_) => "ws",
        }
    }
}

/// Wire format shared by the UI for both requests and responses.
#[derive(Serialize, Deserialize, Default)]
pub struct MsgJson {
    #[serde(default)]
    pub kind: String,
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Body as text when it is valid UTF-8 …
    pub body_text: Option<String>,
    /// … otherwise base64.
    pub body_b64: Option<String>,
    #[serde(default)]
    pub body_size: usize,
}

impl MsgJson {
    fn set_body(&mut self, body: &Bytes) {
        self.body_size = body.len();
        match std::str::from_utf8(body) {
            Ok(s) => self.body_text = Some(s.to_string()),
            Err(_) => {
                self.body_b64 = Some(base64::engine::general_purpose::STANDARD.encode(body))
            }
        }
    }

    fn body(&self) -> Result<Bytes, String> {
        if let Some(b64) = &self.body_b64 {
            return base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map(Bytes::from)
                .map_err(|e| format!("invalid base64 body: {e}"));
        }
        Ok(Bytes::from(self.body_text.clone().unwrap_or_default()))
    }

    pub fn into_request(self) -> Result<ReqMsg, String> {
        let body = self.body()?;
        let (headers, body) = unchunk(self.headers, body);
        Ok(ReqMsg {
            method: self.method.ok_or("missing method")?,
            url: self.url.ok_or("missing url")?,
            headers,
            body,
        })
    }

    /// A WebSocket message; `method` carries the direction (to_server / to_client).
    pub fn into_ws(self) -> Result<WsFrameMsg, String> {
        let opcode = if self.body_b64.is_some() { 2 } else { 1 };
        let data = self.body()?;
        Ok(WsFrameMsg {
            url: self.url.unwrap_or_default(),
            to_server: self.method.as_deref() != Some("to_client"),
            opcode,
            data,
        })
    }

    pub fn into_response(self) -> Result<RespMsg, String> {
        let body = self.body()?;
        let (headers, body) = unchunk(self.headers, body);
        Ok(RespMsg {
            status: self.status.ok_or("missing status")?,
            headers,
            body,
        })
    }
}

impl From<&ReqMsg> for MsgJson {
    fn from(m: &ReqMsg) -> Self {
        let mut j = MsgJson {
            kind: "request".into(),
            method: Some(m.method.clone()),
            url: Some(m.url.clone()),
            headers: m.headers.clone(),
            ..Default::default()
        };
        j.set_body(&m.body);
        j
    }
}

impl From<&RespMsg> for MsgJson {
    fn from(m: &RespMsg) -> Self {
        let mut j = MsgJson {
            kind: "response".into(),
            status: Some(m.status),
            headers: m.headers.clone(),
            ..Default::default()
        };
        j.set_body(&m.body);
        j
    }
}

impl From<&Message> for MsgJson {
    fn from(m: &Message) -> Self {
        match m {
            Message::Request(r) => r.into(),
            Message::Response(r) => r.into(),
            Message::Ws(w) => {
                let mut j = MsgJson {
                    kind: "ws".into(),
                    method: Some(if w.to_server { "to_server" } else { "to_client" }.into()),
                    url: Some(w.url.clone()),
                    ..Default::default()
                };
                j.set_body(&w.data);
                j
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    match headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
        Some(h) => h.1 = value.to_string(),
        None => headers.push((name.to_string(), value.to_string())),
    }
}

/// `https://host:1/a?b` -> (`host:1`, `/a?b`)
pub fn split_url(url: &str) -> (String, String) {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    match rest.find(['/', '?']) {
        Some(i) if rest[i..].starts_with('/') => (rest[..i].to_string(), rest[i..].to_string()),
        Some(i) => (rest[..i].to_string(), format!("/{}", &rest[i..])),
        None => (rest.to_string(), "/".to_string()),
    }
}

/// `https://host:1/a?b` -> `https://host:1`
pub fn origin_of(url: &str) -> String {
    let scheme = url.split_once("://").map(|(s, _)| s).unwrap_or("http");
    format!("{scheme}://{}", split_url(url).0)
}

pub fn path_of(url: &str) -> String {
    split_url(url).1
}

/// File extension of the last path segment, lower-cased.
pub fn ext_of(path: &str) -> String {
    let p = path.split(['?', '#']).next().unwrap_or("");
    let last = p.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((_, e)) if !e.is_empty() && e.len() <= 8 && e.chars().all(|c| c.is_ascii_alphanumeric()) => {
            e.to_ascii_lowercase()
        }
        _ => String::new(),
    }
}

/// Parse an HTTP/1 request as typed in an editor. A relative request target
/// is resolved against `base` (`scheme://host[:port]`).
pub fn parse_raw_request(text: &str, base: &str) -> Result<ReqMsg, String> {
    let text = text.replace("\r\n", "\n");
    let (head, body) = match text.find("\n\n") {
        Some(i) => (&text[..i], &text[i + 2..]),
        None => (text.as_str(), ""),
    };
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("").trim();
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or("empty request line")?.to_string();
    let target = parts.next().ok_or("request line must be: METHOD /path HTTP/1.1")?;
    let mut headers = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or_else(|| format!("bad header line: {line}"))?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    let lower = target.to_ascii_lowercase();
    let url = if lower.starts_with("http://") || lower.starts_with("https://") {
        target.to_string()
    } else {
        let base = base.trim().trim_end_matches('/');
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err(format!("target must look like https://host[:port], got {base:?}"));
        }
        format!("{base}{}{target}", if target.starts_with('/') { "" } else { "/" })
    };
    Ok(ReqMsg { method, url, headers, body: Bytes::from(body.to_string()) })
}

pub fn parse_raw_response(text: &str) -> Result<RespMsg, String> {
    let text = text.replace("\r\n", "\n");
    let (head, body) = match text.find("\n\n") {
        Some(i) => (&text[..i], &text[i + 2..]),
        None => (text.as_str(), ""),
    };
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let status = first
        .split_whitespace()
        .find_map(|w| (w.len() == 3).then(|| w.parse::<u16>().ok()).flatten())
        .ok_or("status line must contain a status code, e.g. HTTP/1.1 200 OK")?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(RespMsg { status, headers, body: Bytes::from(body.to_string()) })
}

fn title_of(resp: &RespMsg) -> Option<String> {
    if !header(&resp.headers, "content-type").is_some_and(|c| c.contains("html")) {
        return None;
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    let body = String::from_utf8_lossy(&resp.body[..resp.body.len().min(65536)]);
    let t = re.captures(&body)?.get(1)?.as_str();
    let t: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
    (!t.is_empty()).then(|| t.chars().take(200).collect())
}

// ---------------------------------------------------------------------------
// Flows
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
pub struct Flow {
    pub id: u64,
    pub ts_ms: u64,
    pub req: ReqMsg,
    pub resp: Option<RespMsg>,
    /// The request/response as first seen, when it was later modified by
    /// interception or match-and-replace.
    #[serde(default)]
    pub orig_req: Option<ReqMsg>,
    #[serde(default)]
    pub orig_resp: Option<RespMsg>,
    /// pending | held-request | held-response | done | error | dropped
    pub state: String,
    /// proxy | replay | fuzzer | websocket | import
    pub tag: String,
    pub error: Option<String>,
    pub duration_ms: Option<u64>,
    pub edited_req: bool,
    pub edited_resp: bool,
    #[serde(default)]
    pub highlight: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    /// Protocol used upstream: HTTP/1.1 or HTTP/2.
    #[serde(default)]
    pub version: String,
}

impl Flow {
    pub fn new(id: u64, req: ReqMsg, tag: &str) -> Self {
        Flow {
            id,
            ts_ms: now_ms(),
            req,
            resp: None,
            orig_req: None,
            orig_resp: None,
            state: "pending".into(),
            tag: tag.into(),
            error: None,
            duration_ms: None,
            edited_req: false,
            edited_resp: false,
            highlight: String::new(),
            note: String::new(),
            ip: None,
            title: None,
            version: String::new(),
        }
    }

    fn summary(&self, c: &Compiled) -> Value {
        let (host, path) = split_url(&self.req.url);
        let mime = self
            .resp
            .as_ref()
            .and_then(|r| header(&r.headers, "content-type"))
            .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase());
        let cookies: Vec<String> = self
            .resp
            .iter()
            .flat_map(|r| r.headers.iter())
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.split(';').next().unwrap_or("").trim().to_string())
            .collect();
        json!({
            "id": self.id,
            "ts": self.ts_ms,
            "method": self.req.method,
            "url": self.req.url,
            "host": host,
            "path": path,
            "ext": ext_of(&path),
            "params": path.contains('?') || !self.req.body.is_empty(),
            "status": self.resp.as_ref().map(|r| r.status),
            "mime": mime,
            "req_size": self.req.body.len(),
            "resp_size": self.resp.as_ref().map(|r| r.body.len()),
            "duration_ms": self.duration_ms,
            "state": self.state,
            "tag": self.tag,
            "error": self.error,
            "edited_req": self.edited_req,
            "edited_resp": self.edited_resp,
            "highlight": self.highlight,
            "note": self.note,
            "ip": self.ip,
            "title": self.title,
            "protocol": self.version,
            "cookies": cookies.join("; "),
            "in_scope": c.in_scope(&self.req.url),
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WsMsg {
    pub id: u64,
    pub flow_id: u64,
    pub ts_ms: u64,
    pub url: String,
    pub to_server: bool,
    pub opcode: u8,
    #[serde(with = "b64")]
    pub data: Bytes,
    pub truncated: bool,
    /// Edited at interception (this is the forwarded version).
    #[serde(default)]
    pub edited: bool,
}

impl WsMsg {
    fn summary(&self) -> Value {
        json!({
            "id": self.id,
            "flow_id": self.flow_id,
            "ts": self.ts_ms,
            "url": self.url,
            "to_server": self.to_server,
            "kind": match self.opcode { 1 => "text", 2 => "binary", 8 => "close", _ => "other" },
            "length": self.data.len(),
            "truncated": self.truncated,
            "edited": self.edited,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OrgItem {
    pub id: u64,
    pub ts_ms: u64,
    pub tool: String,
    pub flow_id: Option<u64>,
    pub req: ReqMsg,
    pub resp: Option<RespMsg>,
    pub status: String,
    pub note: String,
    #[serde(default)]
    pub collection: String,
}

impl OrgItem {
    fn summary(&self) -> Value {
        let (host, path) = split_url(&self.req.url);
        json!({
            "id": self.id,
            "ts": self.ts_ms,
            "tool": self.tool,
            "flow_id": self.flow_id,
            "method": self.req.method,
            "url": self.req.url,
            "host": host,
            "path": path,
            "status_code": self.resp.as_ref().map(|r| r.status),
            "length": self.resp.as_ref().map(|r| r.body.len()),
            "status": self.status,
            "note": self.note,
            "collection": self.collection,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ScopeRule {
    pub enabled: bool,
    /// Basic mode: URL prefix.
    pub prefix: String,
    /// Advanced mode: any | http | https
    pub protocol: String,
    /// Advanced mode regexes (empty = any).
    pub host: String,
    pub port: String,
    pub file: String,
}

impl Default for ScopeRule {
    fn default() -> Self {
        ScopeRule {
            enabled: true,
            prefix: String::new(),
            protocol: "any".into(),
            host: String::new(),
            port: String::new(),
            file: String::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Scope {
    pub advanced: bool,
    pub include: Vec<ScopeRule>,
    pub exclude: Vec<ScopeRule>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MatchRule {
    pub enabled: bool,
    /// request_header | request_body | request_first_line | response_header | response_body
    pub item: String,
    #[serde(rename = "match")]
    pub matches: String,
    pub replace: String,
    pub regex: bool,
    pub comment: String,
}

impl Default for MatchRule {
    fn default() -> Self {
        MatchRule {
            enabled: true,
            item: "request_header".into(),
            matches: String::new(),
            replace: String::new(),
            regex: false,
            comment: String::new(),
        }
    }
}

fn sample_rules() -> Vec<MatchRule> {
    let r = |item: &str, m: &str, rep: &str, comment: &str| MatchRule {
        enabled: false,
        item: item.into(),
        matches: m.into(),
        replace: rep.into(),
        regex: true,
        comment: comment.into(),
    };
    vec![
        r("request_header", "^User-Agent.*$", "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "Emulate iOS"),
        r("request_header", "^User-Agent.*$", "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36", "Emulate Android"),
        r("request_header", "^Referer.*$", "", "Hide Referer header"),
        r("request_header", "^If-Modified-Since.*$", "", "Require non-cached response"),
        r("request_header", "^If-None-Match.*$", "", "Require non-cached response"),
        r("response_header", "^Strict-Transport-Security.*$", "", "Remove HSTS header"),
    ]
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    /// Only intercept URLs containing this text (empty = all).
    pub intercept_url_contains: String,
    pub intercept_scope_only: bool,
    pub intercept_skip_static: bool,
    pub static_extensions: String,
    /// Hosts never intercepted (glob, e.g. `*.google.com`).
    pub intercept_exclude_hosts: Vec<String>,
    /// Don't record out-of-scope items (only applies once a scope is set).
    pub history_scope_only: bool,
    pub unhide_hidden_fields: bool,
    pub enable_disabled_fields: bool,
    pub remove_field_limits: bool,
    pub remove_secure_flag: bool,
    /// Hosts tunneled without TLS interception (glob).
    pub passthrough: Vec<String>,
    pub auto_passthrough: bool,
    pub scope: Scope,
    pub match_replace: Vec<MatchRule>,
    /// Run passive checks on proxied traffic.
    pub passive_scan: bool,
    pub passive_scope_only: bool,
    /// `http://[user:pass@]host:port` or `socks5://host:port`; empty = direct.
    pub upstream_proxy: String,
    /// Session cookie jar: record cookies from proxied responses …
    pub jar_from_proxy: bool,
    /// … and add them to Replay / Fuzzer requests.
    pub jar_replay: bool,
    pub jar_fuzzer: bool,
    /// Out-of-band server listeners (0 = off).
    pub oob_http_port: u16,
    pub oob_dns_port: u16,
    /// Domain whose DNS is delegated to this machine (optional).
    pub oob_domain: String,
    /// Address targets use to reach this machine.
    pub oob_host: String,
    pub session_rules: Vec<SessionRule>,
    pub macros: Vec<Macro>,
    /// Offer HTTP/2 to browsers (ALPN) and use it upstream when servers support it.
    pub client_h2: bool,
    pub upstream_h2: bool,
    /// Actively audit in-scope proxied requests that have parameters.
    pub live_audit: bool,
    /// Hold WebSocket messages going to the server / to the client.
    pub intercept_ws_to_server: bool,
    pub intercept_ws_to_client: bool,
    /// Inject the DOM testing hooks into HTML pages sent to the browser.
    pub dom_inject: bool,
    pub dom_scope_only: bool,
    /// Credentials added to upstream requests for matching hosts.
    pub platform_auth: Vec<PlatformAuth>,
    /// PEM file with a client certificate and its private key (mutual TLS).
    pub client_cert_file: String,
    /// Extra proxy listeners.
    pub extra_listeners: Vec<ListenerCfg>,
    /// AI (Strobes agents). The login lives in the shared Strobes profile store,
    /// never in projects. Empty profile = the current Strobes login.
    pub strobes_profile: String,
    /// Workspace for AI tasks (empty = the profile's default workspace).
    pub ai_workspace: String,
    /// Agent for AI tasks and for "Explain this".
    pub ai_agent: String,
    pub ai_explain_agent: String,
    /// User-defined active checks run during audits.
    pub custom_checks: Vec<CustomCheck>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct PlatformAuth {
    pub enabled: bool,
    /// Host pattern (wildcards allowed).
    pub host: String,
    /// basic | digest | bearer
    pub kind: String,
    pub username: String,
    pub password: String,
    pub token: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct ListenerCfg {
    pub enabled: bool,
    /// e.g. 127.0.0.1:8085 or 0.0.0.0:8443
    pub addr: String,
    /// Send everything received here to this host:port (for clients that
    /// can't be configured to use a proxy). Empty = normal proxy listener.
    pub redirect: String,
    /// Use HTTPS upstream for the redirect even if the client speaks plain HTTP.
    pub redirect_tls: bool,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct CustomCheck {
    pub enabled: bool,
    pub name: String,
    /// High | Medium | Low | Information
    pub severity: String,
    /// Payloads, one per entry; {value} is replaced by the original value.
    pub payloads: Vec<String>,
    /// append | replace
    pub mode: String,
    /// Regex that indicates the issue when found in the response.
    pub match_regex: String,
    /// Report only when the baseline response did NOT match.
    pub new_only: bool,
    pub detail: String,
    pub remediation: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct SessionRule {
    pub enabled: bool,
    pub description: String,
    /// proxy | replay | fuzzer | scanner
    pub tools: Vec<String>,
    pub scope_only: bool,
    pub actions: Vec<RuleAction>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct RuleAction {
    /// use_jar | set_header | set_cookie | set_param | run_macro | check_session
    pub kind: String,
    pub name: String,
    pub value: String,
    pub macro_id: String,
    pub check_regex: String,
    pub extract: Vec<Extract>,
    pub update_jar: bool,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Extract {
    pub regex: String,
    pub name: String,
    /// header | cookie | param
    pub target: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Macro {
    pub id: String,
    pub name: String,
    pub requests: Vec<ReqMsg>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            intercept_requests: false,
            intercept_responses: false,
            intercept_url_contains: String::new(),
            intercept_scope_only: false,
            intercept_skip_static: true,
            static_extensions: "gif,jpg,jpeg,png,webp,ico,svg,css,js,woff,woff2,ttf,eot,map,mp4,mp3".into(),
            intercept_exclude_hosts: Vec::new(),
            history_scope_only: false,
            unhide_hidden_fields: false,
            enable_disabled_fields: false,
            remove_field_limits: false,
            remove_secure_flag: false,
            passthrough: Vec::new(),
            auto_passthrough: false,
            scope: Scope::default(),
            match_replace: sample_rules(),
            passive_scan: true,
            passive_scope_only: false,
            upstream_proxy: String::new(),
            jar_from_proxy: true,
            jar_replay: false,
            jar_fuzzer: false,
            oob_http_port: 0,
            oob_dns_port: 0,
            oob_domain: String::new(),
            oob_host: String::new(),
            session_rules: Vec::new(),
            macros: Vec::new(),
            client_h2: true,
            upstream_h2: true,
            live_audit: false,
            intercept_ws_to_server: false,
            intercept_ws_to_client: false,
            dom_inject: false,
            dom_scope_only: false,
            platform_auth: Vec::new(),
            client_cert_file: String::new(),
            extra_listeners: Vec::new(),
            strobes_profile: String::new(),
            ai_workspace: String::new(),
            ai_agent: crate::ai::DEFAULT_TASK_AGENT.into(),
            ai_explain_agent: crate::ai::DEFAULT_EXPLAIN_AGENT.into(),
            custom_checks: vec![CustomCheck {
                enabled: false,
                name: "Example: debug parameter enables verbose errors".into(),
                severity: "Low".into(),
                payloads: vec!["{value}&debug=true".into()],
                mode: "replace".into(),
                match_regex: "(?i)stack trace|debug mode".into(),
                new_only: true,
                detail: "Adding debug=true changed the response to include debugging output.".into(),
                remediation: "Disable debug switches in production.".into(),
            }],
        }
    }
}

// ---------------------------------------------------------------------------
// Compiled settings
// ---------------------------------------------------------------------------

struct CScope {
    prefix: Option<String>,
    protocol: String,
    host: Option<Regex>,
    port: Option<Regex>,
    file: Option<Regex>,
}

impl CScope {
    fn new(r: &ScopeRule, advanced: bool) -> Result<Option<Self>, String> {
        if !r.enabled {
            return Ok(None);
        }
        let re = |what: &str, s: &str| -> Result<Option<Regex>, String> {
            if s.trim().is_empty() {
                return Ok(None);
            }
            Regex::new(&format!("(?i){}", s.trim()))
                .map(Some)
                .map_err(|e| format!("scope {what} regex {s:?}: {e}"))
        };
        if !advanced {
            if r.prefix.trim().is_empty() {
                return Ok(None);
            }
            return Ok(Some(CScope {
                prefix: Some(r.prefix.trim().to_ascii_lowercase()),
                protocol: "any".into(),
                host: None,
                port: None,
                file: None,
            }));
        }
        Ok(Some(CScope {
            prefix: None,
            protocol: r.protocol.to_ascii_lowercase(),
            host: re("host", &r.host)?,
            port: re("port", &r.port)?,
            file: re("file", &r.file)?,
        }))
    }

    fn matches(&self, url: &str, parsed: Option<&reqwest::Url>) -> bool {
        if let Some(prefix) = &self.prefix {
            let u = url.to_ascii_lowercase();
            let (subject, pre) = if prefix.contains("://") {
                (u.as_str(), prefix.as_str())
            } else {
                (u.split_once("://").map(|(_, r)| r).unwrap_or(&u), prefix.as_str())
            };
            return prefix_matches(subject, pre);
        }
        let Some(p) = parsed else { return false };
        if self.protocol != "any" && self.protocol != p.scheme() {
            return false;
        }
        let host = p.host_str().unwrap_or("");
        let port = p.port_or_known_default().map(|n| n.to_string()).unwrap_or_default();
        self.host.as_ref().is_none_or(|r| r.is_match(host))
            && self.port.as_ref().is_none_or(|r| r.is_match(&port))
            && self.file.as_ref().is_none_or(|r| r.is_match(p.path()))
    }
}

/// URL prefix match that respects the host boundary: `https://example.com`
/// matches `https://example.com/x` and `https://example.com:8443/` but not
/// `https://example.com.evil.net/` or `https://example.community/`.
fn prefix_matches(subject: &str, prefix: &str) -> bool {
    if !subject.starts_with(prefix) {
        return false;
    }
    let after_scheme = prefix.split_once("://").map(|(_, r)| r).unwrap_or(prefix);
    if after_scheme.contains('/') {
        // The prefix already reaches into the path.
        return true;
    }
    let has_port = after_scheme.rsplit_once(':').is_some_and(|(_, p)| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty());
    match subject[prefix.len()..].chars().next() {
        None | Some('/') | Some('?') | Some('#') => true,
        Some(':') => !has_port,
        _ => false,
    }
}

pub struct CRule {
    pub item: String,
    text: Regex,
    bytes: regex::bytes::Regex,
    replace: String,
    literal: bool,
    empty: bool,
}

impl CRule {
    fn new(r: &MatchRule) -> Result<Self, String> {
        let pat = if r.regex { r.matches.clone() } else { regex::escape(&r.matches) };
        let text = Regex::new(&pat).map_err(|e| format!("match rule {:?}: {e}", r.matches))?;
        let bytes = regex::bytes::Regex::new(&pat).map_err(|e| format!("match rule {:?}: {e}", r.matches))?;
        Ok(CRule {
            item: r.item.clone(),
            text,
            bytes,
            replace: r.replace.clone(),
            literal: !r.regex,
            empty: r.matches.is_empty(),
        })
    }

    fn apply_text(&self, s: &str) -> String {
        if self.literal {
            self.text.replace_all(s, regex::NoExpand(&self.replace)).into_owned()
        } else {
            self.text.replace_all(s, self.replace.as_str()).into_owned()
        }
    }

    fn apply_bytes(&self, b: &[u8]) -> Vec<u8> {
        if self.literal {
            self.bytes.replace_all(b, regex::bytes::NoExpand(self.replace.as_bytes())).into_owned()
        } else {
            self.bytes.replace_all(b, self.replace.as_bytes()).into_owned()
        }
    }

    /// Apply to each header line (`Name: value`). An empty match adds the
    /// replacement as a new header; a line replaced by nothing is removed.
    fn apply_headers(&self, headers: &mut Vec<(String, String)>) {
        if self.empty {
            if let Some((k, v)) = self.replace.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            return;
        }
        let mut out = Vec::with_capacity(headers.len());
        for (k, v) in headers.drain(..) {
            let line = format!("{k}: {v}");
            let new = self.apply_text(&line);
            if new == line {
                out.push((k, v));
                continue;
            }
            let new = new.trim();
            if new.is_empty() {
                continue;
            }
            match new.split_once(':') {
                Some((a, b)) => out.push((a.trim().to_string(), b.trim().to_string())),
                None => out.push((new.to_string(), String::new())),
            }
        }
        *headers = out;
    }

    fn apply_body(&self, body: &Bytes) -> Bytes {
        if self.empty {
            return body.clone();
        }
        Bytes::from(self.apply_bytes(body))
    }
}

pub struct Compiled {
    auth: Vec<(Regex, PlatformAuth)>,
    include: Vec<CScope>,
    exclude: Vec<CScope>,
    pub rules: Vec<CRule>,
    passthrough: Vec<Regex>,
    exclude_hosts: Vec<Regex>,
    static_ext: BTreeSet<String>,
}

fn glob(pattern: &str) -> Result<Regex, String> {
    let p = pattern.trim().to_ascii_lowercase();
    let re = format!("^{}$", regex::escape(&p).replace(r"\*", ".*"));
    Regex::new(&re).map_err(|e| format!("host pattern {pattern:?}: {e}"))
}

impl Compiled {
    pub fn new(s: &Settings) -> Result<Self, String> {
        let scope = |rules: &[ScopeRule]| -> Result<Vec<CScope>, String> {
            let mut v = Vec::new();
            for r in rules {
                if let Some(c) = CScope::new(r, s.scope.advanced)? {
                    v.push(c);
                }
            }
            Ok(v)
        };
        let globs = |list: &[String]| -> Result<Vec<Regex>, String> {
            list.iter().filter(|p| !p.trim().is_empty()).map(|p| glob(p)).collect()
        };
        Ok(Compiled {
            auth: s.platform_auth.iter().filter(|a| a.enabled && !a.host.trim().is_empty()).map(|a| glob(&a.host).map(|r| (r, a.clone()))).collect::<Result<_, _>>()?,
            include: scope(&s.scope.include)?,
            exclude: scope(&s.scope.exclude)?,
            rules: s.match_replace.iter().filter(|r| r.enabled).map(CRule::new).collect::<Result<_, _>>()?,
            passthrough: globs(&s.passthrough)?,
            exclude_hosts: globs(&s.intercept_exclude_hosts)?,
            static_ext: s
                .static_extensions
                .split([',', ' ', ';'])
                .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect(),
        })
    }

    /// Platform credentials for the URL's host, if any rule matches.
    pub fn auth_for(&self, url: &reqwest::Url) -> Option<&PlatformAuth> {
        let host = url.host_str()?.to_ascii_lowercase();
        self.auth.iter().find(|(r, _)| r.is_match(&host)).map(|(_, a)| a)
    }

    pub fn has_scope(&self) -> bool {
        !self.include.is_empty()
    }

    pub fn in_scope(&self, url: &str) -> bool {
        if self.include.is_empty() {
            return false;
        }
        let parsed = reqwest::Url::parse(url).ok();
        self.include.iter().any(|r| r.matches(url, parsed.as_ref()))
            && !self.exclude.iter().any(|r| r.matches(url, parsed.as_ref()))
    }

    pub fn is_passthrough(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        self.passthrough.iter().any(|r| r.is_match(&h))
    }

    fn is_excluded_host(&self, url: &str) -> bool {
        let host = reqwest::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        self.exclude_hosts.iter().any(|r| r.is_match(&host))
    }

    fn is_static(&self, url: &str) -> bool {
        let e = ext_of(&path_of(url));
        !e.is_empty() && self.static_ext.contains(&e)
    }

    /// Apply request rules; returns the modified request if anything changed.
    pub fn rewrite_request(&self, req: &ReqMsg) -> Option<ReqMsg> {
        let mut out = req.clone();
        for r in &self.rules {
            match r.item.as_str() {
                "request_header" => r.apply_headers(&mut out.headers),
                "request_body" => out.body = r.apply_body(&out.body),
                "request_first_line" if !r.empty => {
                    let line = format!("{} {} HTTP/1.1", out.method, path_of(&out.url));
                    let new = r.apply_text(&line);
                    if new != line {
                        let mut parts = new.split_whitespace();
                        if let (Some(m), Some(t)) = (parts.next(), parts.next()) {
                            out.method = m.to_string();
                            out.url = if t.starts_with("http://") || t.starts_with("https://") {
                                t.to_string()
                            } else {
                                format!("{}{}{t}", origin_of(&out.url), if t.starts_with('/') { "" } else { "/" })
                            };
                        }
                    }
                }
                _ => {}
            }
        }
        (out != *req).then_some(out)
    }

    pub fn rewrite_response(&self, resp: &RespMsg) -> RespMsg {
        let mut out = resp.clone();
        for r in &self.rules {
            match r.item.as_str() {
                "response_header" => r.apply_headers(&mut out.headers),
                "response_body" => out.body = r.apply_body(&out.body),
                _ => {}
            }
        }
        out
    }
}

/// HTML / cookie modifications from the "Response modification" settings.
fn modify_html(s: &Settings, resp: &mut RespMsg) {
    if s.remove_secure_flag {
        for (k, v) in resp.headers.iter_mut() {
            if k.eq_ignore_ascii_case("set-cookie") {
                let parts: Vec<&str> = v.split(';').filter(|p| !p.trim().eq_ignore_ascii_case("secure")).collect();
                *v = parts.join(";");
            }
        }
    }
    if !(s.unhide_hidden_fields || s.enable_disabled_fields || s.remove_field_limits) {
        return;
    }
    if !header(&resp.headers, "content-type").is_some_and(|c| c.contains("html")) {
        return;
    }
    let Ok(body) = std::str::from_utf8(&resp.body) else { return };
    static TAG: OnceLock<Regex> = OnceLock::new();
    static HIDDEN: OnceLock<Regex> = OnceLock::new();
    static DISABLED: OnceLock<Regex> = OnceLock::new();
    static MAXLEN: OnceLock<Regex> = OnceLock::new();
    let tag = TAG.get_or_init(|| Regex::new(r"(?is)<(?:input|select|textarea|button)\b[^>]*>").unwrap());
    let hidden = HIDDEN.get_or_init(|| Regex::new(r#"(?i)\btype\s*=\s*(?:"hidden"|'hidden'|hidden\b)"#).unwrap());
    let disabled = DISABLED
        .get_or_init(|| Regex::new(r#"(?i)\s+disabled\b(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?"#).unwrap());
    let maxlen = MAXLEN.get_or_init(|| Regex::new(r#"(?i)\s+maxlength\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)"#).unwrap());
    let out = tag.replace_all(body, |c: &regex::Captures| {
        let mut t = c[0].to_string();
        if s.unhide_hidden_fields {
            t = hidden
                .replace_all(&t, r#"type="text" data-unhidden="1" style="outline:2px solid #ff6633;background:#fff3ee""#)
                .into_owned();
        }
        if s.enable_disabled_fields {
            t = disabled.replace_all(&t, "").into_owned();
        }
        if s.remove_field_limits {
            t = maxlen.replace_all(&t, "").into_owned();
        }
        t
    });
    if out != body {
        resp.body = Bytes::from(out.into_owned());
    }
}

// ---------------------------------------------------------------------------
// Interception queue
// ---------------------------------------------------------------------------

pub enum Decision {
    /// Forward (possibly edited); the flag asks to also hold the response.
    Forward(Message, bool),
    Drop,
}

struct Pending {
    flow_id: u64,
    msg: Message,
    context: String,
    since: u64,
    tx: oneshot::Sender<Decision>,
}

/// Removes a held message from the queue if its owner goes away (for example
/// the client disconnected while the message was waiting in the UI).
struct PendingGuard<'a> {
    state: &'a AppState,
    pid: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.state.pending.lock().unwrap().remove(&self.pid).is_some() {
            self.state.emit(json!({"type": "pending"}));
        }
    }
}

// ---------------------------------------------------------------------------
// Project snapshot
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Snapshot {
    version: u32,
    settings: Settings,
    flows: Vec<Flow>,
    ws: Vec<WsMsg>,
    organizer: Vec<OrgItem>,
    ui: BTreeMap<String, Value>,
    discovered: Vec<String>,
    issues: Vec<Issue>,
    jar: Vec<JarCookie>,
    oob: Vec<crate::oob::Interaction>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct JarCookie {
    pub domain: String,
    pub path: String,
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub expires: String,
}

/// A running Token Analyzer live capture.
pub struct TokenCapture {
    pub id: u64,
    pub tokens: Mutex<Vec<String>>,
    pub target: usize,
    pub errors: AtomicU64,
    pub requests: AtomicU64,
    pub stop: AtomicBool,
    pub done: AtomicBool,
}

impl TokenCapture {
    pub fn summary(&self) -> Value {
        json!({
            "id": self.id,
            "count": self.tokens.lock().unwrap().len(),
            "target": self.target,
            "requests": self.requests.load(Ordering::Relaxed),
            "errors": self.errors.load(Ordering::Relaxed),
            "done": self.done.load(Ordering::Relaxed),
        })
    }
}

/// Build the upstream HTTP client, optionally through an upstream proxy.
pub fn build_client(insecure: bool, upstream: &str, h1_only: bool, identity_pem: Option<&[u8]>) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .http1_title_case_headers()
        .referer(false)
        .connect_timeout(std::time::Duration::from_secs(15))
        .danger_accept_invalid_certs(insecure);
    let up = upstream.trim().to_ascii_lowercase();
    if !up.is_empty() && !["http://", "https://", "socks5://", "socks5h://"].iter().any(|p| up.starts_with(p)) {
        return Err(format!("upstream proxy {upstream:?}: use http://, https://, socks5:// or socks5h://"));
    }
    if h1_only {
        b = b.http1_only();
    }
    if let Some(pem) = identity_pem {
        b = b.identity(reqwest::Identity::from_pem(pem).map_err(|e| format!("client certificate: {e} (the file needs a PEM certificate and its PKCS#8/RSA private key)"))?);
    }
    b = if upstream.trim().is_empty() {
        b.no_proxy()
    } else {
        b.proxy(reqwest::Proxy::all(upstream.trim()).map_err(|e| format!("upstream proxy {upstream:?}: {e}"))?)
    };
    b.build().map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// AppState
// ---------------------------------------------------------------------------

pub struct AppState {
    pub ca: CertAuthority,
    client: RwLock<reqwest::Client>,
    client_h1: RwLock<reqwest::Client>,
    insecure: bool,
    pub tls_connector: TlsConnector,
    pub proxy_addr: SocketAddr,
    pub ui_addr: SocketAddr,
    pub data_dir: PathBuf,
    settings: Mutex<Settings>,
    compiled: RwLock<Arc<Compiled>>,
    flows: Mutex<BTreeMap<u64, Flow>>,
    pending: Mutex<BTreeMap<u64, Pending>>,
    ws: Mutex<BTreeMap<u64, WsMsg>>,
    log: Mutex<VecDeque<LogEntry>>,
    discovered: Mutex<BTreeSet<String>>,
    organizer: Mutex<BTreeMap<u64, OrgItem>>,
    ui_store: Mutex<BTreeMap<String, Value>>,
    pub attacks: Mutex<BTreeMap<u64, Arc<Attack>>>,
    issues: Mutex<BTreeMap<u64, Issue>>,
    issue_keys: Mutex<HashMap<String, u64>>,
    jar: Mutex<BTreeMap<(String, String, String), JarCookie>>,
    pub pocs: Mutex<HashMap<String, String>>,
    pub captures: Mutex<BTreeMap<u64, Arc<TokenCapture>>>,
    pub scans: Mutex<BTreeMap<u64, Arc<crate::audit::ScanTask>>>,
    pub oob: crate::oob::Oob,
    pub ws_sessions: crate::wsreplay::Sessions,
    pub dom: crate::dom::DomEvents,
    pub listener_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    pub ai_tasks: crate::ai::AiTasks,
    pub strobes_login: crate::ai::Login,
    pub listener_status: Mutex<Vec<Value>>,
    session_traces: Mutex<VecDeque<Value>>,
    pub next_misc: AtomicU64,
    next_issue: AtomicU64,
    next_flow: AtomicU64,
    next_pending: AtomicU64,
    next_ws: AtomicU64,
    next_org: AtomicU64,
    pub next_attack: AtomicU64,
    project: Mutex<Option<PathBuf>>,
    pub dirty: AtomicBool,
    pub events: broadcast::Sender<String>,
}

impl AppState {
    pub fn new(
        ca: CertAuthority,
        insecure: bool,
        tls_connector: TlsConnector,
        proxy_addr: SocketAddr,
        ui_addr: SocketAddr,
        data_dir: PathBuf,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(8192);
        let settings = Settings::default();
        let compiled = Compiled::new(&settings).expect("default settings compile");
        let client = build_client(insecure, "", false, None).expect("default HTTP client");
        let client_h1 = build_client(insecure, "", true, None).expect("default HTTP client");
        Arc::new(Self {
            ca,
            client: RwLock::new(client),
            client_h1: RwLock::new(client_h1),
            insecure,
            tls_connector,
            proxy_addr,
            ui_addr,
            data_dir,
            settings: Mutex::new(settings),
            compiled: RwLock::new(Arc::new(compiled)),
            flows: Mutex::new(BTreeMap::new()),
            pending: Mutex::new(BTreeMap::new()),
            ws: Mutex::new(BTreeMap::new()),
            log: Mutex::new(VecDeque::new()),
            discovered: Mutex::new(BTreeSet::new()),
            organizer: Mutex::new(BTreeMap::new()),
            ui_store: Mutex::new(BTreeMap::new()),
            attacks: Mutex::new(BTreeMap::new()),
            issues: Mutex::new(BTreeMap::new()),
            issue_keys: Mutex::new(HashMap::new()),
            jar: Mutex::new(BTreeMap::new()),
            pocs: Mutex::new(HashMap::new()),
            captures: Mutex::new(BTreeMap::new()),
            scans: Mutex::new(BTreeMap::new()),
            oob: crate::oob::Oob::default(),
            ws_sessions: crate::wsreplay::Sessions::default(),
            dom: crate::dom::DomEvents::default(),
            listener_tasks: Mutex::new(Vec::new()),
            ai_tasks: crate::ai::AiTasks::default(),
            strobes_login: crate::ai::Login::default(),
            listener_status: Mutex::new(Vec::new()),
            session_traces: Mutex::new(VecDeque::new()),
            next_misc: AtomicU64::new(1),
            next_issue: AtomicU64::new(1),
            next_flow: AtomicU64::new(1),
            next_pending: AtomicU64::new(1),
            next_ws: AtomicU64::new(1),
            next_org: AtomicU64::new(1),
            next_attack: AtomicU64::new(1),
            project: Mutex::new(None),
            dirty: AtomicBool::new(false),
            events,
        })
    }

    pub fn emit(&self, v: Value) {
        self.dirty.store(true, Ordering::Relaxed);
        let _ = self.events.send(v.to_string());
    }

    /// Like `emit` but for transient progress that doesn't need saving.
    pub fn emit_volatile(&self, v: Value) {
        let _ = self.events.send(v.to_string());
    }

    // ---- event log ------------------------------------------------------

    pub fn log(&self, level: &str, source: &str, message: impl Into<String>) {
        let entry = LogEntry {
            ts: now_ms(),
            level: level.into(),
            source: source.into(),
            message: message.into(),
        };
        {
            let mut log = self.log.lock().unwrap();
            log.push_back(entry.clone());
            while log.len() > MAX_LOG {
                log.pop_front();
            }
        }
        self.emit_volatile(json!({"type": "log", "entry": entry}));
    }

    pub fn log_entries(&self) -> Vec<LogEntry> {
        self.log.lock().unwrap().iter().cloned().collect()
    }

    pub fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }

    // ---- settings -------------------------------------------------------

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    pub fn compiled(&self) -> Arc<Compiled> {
        self.compiled.read().unwrap().clone()
    }

    pub fn set_settings(&self, new: Settings) -> Result<(), String> {
        let compiled = Compiled::new(&new)?;
        let (old_up, old_cert) = { let s = self.settings.lock().unwrap(); (s.upstream_proxy.clone(), s.client_cert_file.clone()) };
        if new.upstream_proxy != old_up || new.client_cert_file != old_cert {
            let pem = if new.client_cert_file.trim().is_empty() {
                None
            } else {
                let path = new.client_cert_file.trim();
                let path = match (path.strip_prefix("~/"), std::env::var_os("HOME")) { (Some(r), Some(h)) => PathBuf::from(h).join(r), _ => PathBuf::from(path) };
                Some(fs::read(&path).map_err(|e| format!("client certificate {}: {e}", path.display()))?)
            };
            let client = build_client(self.insecure, &new.upstream_proxy, false, pem.as_deref())?;
            let client_h1 = build_client(self.insecure, &new.upstream_proxy, true, pem.as_deref())?;
            *self.client.write().unwrap() = client;
            *self.client_h1.write().unwrap() = client_h1;
            self.log("info", "Network", if new.upstream_proxy.trim().is_empty() {
                "Upstream connections now go direct".to_string()
            } else {
                format!("Upstream connections now go through {}", new.upstream_proxy.trim())
            });
        }
        let scope_changed = {
            let mut s = self.settings.lock().unwrap();
            let changed = s.scope != new.scope;
            *s = new.clone();
            changed
        };
        *self.compiled.write().unwrap() = Arc::new(compiled);
        // Turning interception off releases whatever is currently held.
        if !new.intercept_requests {
            self.forward_all(Some("request"));
        }
        if !new.intercept_responses {
            self.forward_all(Some("response"));
        }
        if !new.intercept_ws_to_server && !new.intercept_ws_to_client {
            self.forward_all(Some("ws"));
        }
        self.emit(json!({"type": "settings", "settings": new}));
        if scope_changed {
            self.emit(json!({"type": "resync"}));
        }
        Ok(())
    }

    pub fn add_passthrough(&self, host: &str) {
        let mut s = self.settings();
        if s.passthrough.iter().any(|h| h.eq_ignore_ascii_case(host)) {
            return;
        }
        s.passthrough.push(host.to_string());
        let _ = self.set_settings(s);
    }

    fn intercept_common(&self, s: &Settings, c: &Compiled, url: &str) -> bool {
        let contains = s.intercept_url_contains.trim();
        (contains.is_empty() || url.to_ascii_lowercase().contains(&contains.to_ascii_lowercase()))
            && (!s.intercept_scope_only || c.in_scope(url))
            && !c.is_excluded_host(url)
    }

    pub fn should_intercept_request(&self, url: &str) -> bool {
        let s = self.settings.lock().unwrap();
        if !s.intercept_requests {
            return false;
        }
        let c = self.compiled();
        self.intercept_common(&s, &c, url) && !(s.intercept_skip_static && c.is_static(url))
    }

    pub fn should_intercept_ws(&self, url: &str, to_server: bool) -> bool {
        let s = self.settings.lock().unwrap();
        let on = if to_server { s.intercept_ws_to_server } else { s.intercept_ws_to_client };
        on && self.intercept_common(&s, &self.compiled(), url)
    }

    pub fn should_intercept_response(&self, url: &str) -> bool {
        let s = self.settings.lock().unwrap();
        s.intercept_responses && self.intercept_common(&s, &self.compiled(), url)
    }

    /// Should this request be recorded in history at all?
    pub fn should_record(&self, url: &str) -> bool {
        let s = self.settings.lock().unwrap();
        if !s.history_scope_only {
            return true;
        }
        let c = self.compiled();
        !c.has_scope() || c.in_scope(url)
    }

    /// Match-and-replace plus response-modification options.
    pub fn modify_response(&self, resp: &RespMsg) -> RespMsg {
        let mut out = self.compiled().rewrite_response(resp);
        let s = self.settings();
        modify_html(&s, &mut out);
        out
    }

    // ---- flows ----------------------------------------------------------

    pub fn new_flow(&self, req: ReqMsg, tag: &str) -> u64 {
        let id = self.next_flow.fetch_add(1, Ordering::Relaxed);
        let flow = Flow::new(id, req, tag);
        let summary = flow.summary(&self.compiled());
        {
            let mut flows = self.flows.lock().unwrap();
            flows.insert(id, flow);
            while flows.len() > MAX_FLOWS {
                flows.pop_first();
            }
        }
        self.emit(json!({"type": "flow", "flow": summary}));
        id
    }

    pub fn update_flow(&self, id: u64, f: impl FnOnce(&mut Flow)) {
        let c = self.compiled();
        let summary = {
            let mut flows = self.flows.lock().unwrap();
            let Some(flow) = flows.get_mut(&id) else { return };
            f(flow);
            if flow.title.is_none() {
                flow.title = flow.resp.as_ref().and_then(title_of);
            }
            flow.summary(&c)
        };
        self.emit(json!({"type": "flow", "flow": summary}));
    }

    pub fn flow_state(&self, id: u64) -> Option<String> {
        self.flows.lock().unwrap().get(&id).map(|f| f.state.clone())
    }

    /// Mark a flow that never reached a final state as abandoned by the client.
    pub fn abandon_flow(&self, id: u64) {
        let unfinished = self
            .flow_state(id)
            .is_some_and(|s| matches!(s.as_str(), "pending" | "held-request" | "held-response"));
        if unfinished {
            self.update_flow(id, |f| {
                f.state = "error".into();
                f.error = Some("client disconnected before the exchange completed".into());
            });
        }
    }

    pub fn flow_summaries(&self) -> Vec<Value> {
        let c = self.compiled();
        self.flows.lock().unwrap().values().map(|f| f.summary(&c)).collect()
    }

    pub fn flows_by_ids(&self, ids: &[u64]) -> Vec<Flow> {
        let flows = self.flows.lock().unwrap();
        ids.iter().filter_map(|id| flows.get(id).cloned()).collect()
    }

    pub fn all_flows(&self) -> Vec<Flow> {
        self.flows.lock().unwrap().values().cloned().collect()
    }

    pub fn flow_detail(&self, id: u64) -> Option<Value> {
        let c = self.compiled();
        let flows = self.flows.lock().unwrap();
        let flow = flows.get(&id)?;
        Some(json!({
            "summary": flow.summary(&c),
            "request": MsgJson::from(&flow.req),
            "response": flow.resp.as_ref().map(MsgJson::from),
            "original_request": flow.orig_req.as_ref().map(MsgJson::from),
            "original_response": flow.orig_resp.as_ref().map(MsgJson::from),
        }))
    }

    pub fn annotate(&self, ids: &[u64], highlight: Option<String>, note: Option<String>) {
        for id in ids {
            let (h, n) = (highlight.clone(), note.clone());
            self.update_flow(*id, |f| {
                if let Some(h) = h {
                    f.highlight = h;
                }
                if let Some(n) = n {
                    f.note = n;
                }
            });
        }
    }

    pub fn delete_flows(&self, ids: &[u64]) {
        {
            let mut flows = self.flows.lock().unwrap();
            for id in ids {
                flows.remove(id);
            }
        }
        self.emit(json!({"type": "deleted", "ids": ids}));
    }

    pub fn clear_flows(&self) {
        self.flows.lock().unwrap().clear();
        self.emit(json!({"type": "clear"}));
    }

    pub fn import_flows(&self, items: Vec<(ReqMsg, Option<RespMsg>, u64, Option<u64>, Option<String>)>) -> usize {
        let n = items.len();
        {
            let mut flows = self.flows.lock().unwrap();
            for (req, resp, ts, duration, error) in items {
                let id = self.next_flow.fetch_add(1, Ordering::Relaxed);
                let mut f = Flow::new(id, req, "import");
                f.ts_ms = ts;
                f.duration_ms = duration;
                f.title = resp.as_ref().and_then(title_of);
                f.state = if resp.is_some() { "done".into() } else { "error".into() };
                if resp.is_none() {
                    f.error = error;
                }
                f.resp = resp;
                flows.insert(id, f);
            }
            while flows.len() > MAX_FLOWS {
                flows.pop_first();
            }
        }
        self.emit(json!({"type": "resync"}));
        n
    }

    /// Ids of flows whose request or response contains `term`.
    pub fn search(&self, term: &str, is_regex: bool, case: bool) -> Result<Vec<u64>, String> {
        let pat = if is_regex { term.to_string() } else { regex::escape(term) };
        let re = regex::bytes::RegexBuilder::new(&pat)
            .case_insensitive(!case)
            .build()
            .map_err(|e| e.to_string())?;
        let hit = |headers: &[(String, String)], body: &[u8]| {
            headers.iter().any(|(k, v)| re.is_match(format!("{k}: {v}").as_bytes())) || re.is_match(body)
        };
        let flows = self.flows.lock().unwrap();
        Ok(flows
            .values()
            .filter(|f| {
                re.is_match(format!("{} {}", f.req.method, f.req.url).as_bytes())
                    || hit(&f.req.headers, &f.req.body)
                    || f.resp.as_ref().is_some_and(|r| hit(&r.headers, &r.body))
            })
            .map(|f| f.id)
            .collect())
    }

    // ---- websockets -----------------------------------------------------

    pub fn add_ws(&self, flow_id: u64, url: &str, to_server: bool, opcode: u8, data: Vec<u8>, truncated: bool) {
        self.add_ws_ex(flow_id, url, to_server, opcode, data, truncated, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_ws_ex(&self, flow_id: u64, url: &str, to_server: bool, opcode: u8, data: Vec<u8>, truncated: bool, edited: bool) {
        let id = self.next_ws.fetch_add(1, Ordering::Relaxed);
        let m = WsMsg {
            id,
            flow_id,
            ts_ms: now_ms(),
            url: url.to_string(),
            to_server,
            opcode,
            data: Bytes::from(data),
            truncated,
            edited,
        };
        let summary = m.summary();
        {
            let mut ws = self.ws.lock().unwrap();
            ws.insert(id, m);
            while ws.len() > MAX_WS {
                ws.pop_first();
            }
        }
        self.emit(json!({"type": "ws", "msg": summary}));
    }

    pub fn ws_list(&self) -> Vec<Value> {
        self.ws.lock().unwrap().values().map(WsMsg::summary).collect()
    }

    pub fn ws_detail(&self, id: u64) -> Option<Value> {
        let ws = self.ws.lock().unwrap();
        let m = ws.get(&id)?;
        let mut v = m.summary();
        match std::str::from_utf8(&m.data) {
            Ok(t) => v["text"] = json!(t),
            Err(_) => v["b64"] = json!(base64::engine::general_purpose::STANDARD.encode(&m.data)),
        }
        Some(v)
    }

    pub fn clear_ws(&self) {
        self.ws.lock().unwrap().clear();
        self.emit(json!({"type": "ws_clear"}));
    }

    // ---- site map discovery ---------------------------------------------

    pub fn add_discovered(&self, urls: Vec<String>) {
        let mut fresh = Vec::new();
        {
            let mut d = self.discovered.lock().unwrap();
            for u in urls {
                if d.len() >= MAX_DISCOVERED {
                    break;
                }
                if d.insert(u.clone()) {
                    fresh.push(u);
                }
            }
        }
        if !fresh.is_empty() {
            self.emit(json!({"type": "discovered", "urls": fresh}));
        }
    }

    pub fn discovered(&self) -> Vec<String> {
        self.discovered.lock().unwrap().iter().cloned().collect()
    }

    // ---- organizer ------------------------------------------------------

    pub fn organize(&self, tool: &str, flow_id: Option<u64>, req: ReqMsg, resp: Option<RespMsg>) -> u64 {
        let id = self.next_org.fetch_add(1, Ordering::Relaxed);
        let item = OrgItem {
            id,
            ts_ms: now_ms(),
            tool: tool.into(),
            flow_id,
            req,
            resp,
            status: "New".into(),
            note: String::new(),
            collection: String::new(),
        };
        let summary = item.summary();
        self.organizer.lock().unwrap().insert(id, item);
        self.emit(json!({"type": "organizer", "item": summary}));
        id
    }

    pub fn organizer_list(&self) -> Vec<Value> {
        self.organizer.lock().unwrap().values().map(OrgItem::summary).collect()
    }

    pub fn organizer_detail(&self, id: u64) -> Option<Value> {
        let o = self.organizer.lock().unwrap();
        let item = o.get(&id)?;
        Some(json!({
            "summary": item.summary(),
            "request": MsgJson::from(&item.req),
            "response": item.resp.as_ref().map(MsgJson::from),
        }))
    }

    pub fn organizer_update(&self, ids: &[u64], status: Option<String>, note: Option<String>, collection: Option<String>) {
        let mut changed = Vec::new();
        {
            let mut o = self.organizer.lock().unwrap();
            for id in ids {
                if let Some(item) = o.get_mut(id) {
                    if let Some(s) = &status {
                        item.status = s.clone();
                    }
                    if let Some(n) = &note {
                        item.note = n.clone();
                    }
                    if let Some(c) = &collection {
                        item.collection = c.clone();
                    }
                    changed.push(item.summary());
                }
            }
        }
        for item in changed {
            self.emit(json!({"type": "organizer", "item": item}));
        }
    }

    pub fn organizer_delete(&self, ids: &[u64]) {
        {
            let mut o = self.organizer.lock().unwrap();
            for id in ids {
                o.remove(id);
            }
        }
        self.emit(json!({"type": "organizer_deleted", "ids": ids}));
    }

    // ---- UI key/value store (saved in the project) ----------------------

    pub fn ui_get(&self, key: &str) -> Value {
        self.ui_store.lock().unwrap().get(key).cloned().unwrap_or(Value::Null)
    }

    pub fn ui_put(&self, key: &str, v: Value) {
        self.ui_store.lock().unwrap().insert(key.to_string(), v);
        self.dirty.store(true, Ordering::Relaxed);
    }

    // ---- interception ---------------------------------------------------

    /// Park a message in the interception queue until the UI decides its fate.
    pub async fn hold(&self, flow_id: u64, msg: Message, context: String) -> Decision {
        let (tx, rx) = oneshot::channel();
        let pid = self.next_pending.fetch_add(1, Ordering::Relaxed);
        self.pending.lock().unwrap().insert(
            pid,
            Pending { flow_id, msg, context, since: now_ms(), tx },
        );
        self.emit_volatile(json!({"type": "pending"}));
        let _guard = PendingGuard { state: self, pid };
        // Give up (and remove it from the queue) if the client disconnects.
        match crate::proxy::CLIENT_GONE.try_with(|g| g.clone()) {
            Ok(mut gone) => tokio::select! {
                d = rx => d.unwrap_or(Decision::Drop),
                _ = gone.wait_for(|v| *v) => Decision::Drop,
            },
            Err(_) => rx.await.unwrap_or(Decision::Drop),
        }
    }

    pub fn pending_list(&self) -> Vec<Value> {
        self.pending
            .lock()
            .unwrap()
            .iter()
            .map(|(pid, p)| {
                json!({
                    "pid": pid,
                    "flow_id": p.flow_id,
                    "kind": p.msg.kind(),
                    "context": p.context,
                    "since": p.since,
                    "message": MsgJson::from(&p.msg),
                })
            })
            .collect()
    }

    /// The kind ("request" / "response") of a held message, if it exists.
    pub fn pending_kind(&self, pid: u64) -> Option<&'static str> {
        self.pending.lock().unwrap().get(&pid).map(|p| p.msg.kind())
    }

    /// Release a held message. `edited == None` forwards it unchanged.
    pub fn resolve(&self, pid: u64, edited: Option<Message>, drop_it: bool, hold_response: bool) -> bool {
        let Some(p) = self.pending.lock().unwrap().remove(&pid) else {
            return false;
        };
        let decision = if drop_it {
            Decision::Drop
        } else {
            Decision::Forward(edited.unwrap_or(p.msg), hold_response)
        };
        let _ = p.tx.send(decision);
        self.emit_volatile(json!({"type": "pending"}));
        true
    }

    pub fn forward_all(&self, kind: Option<&str>) {
        let drained: Vec<Pending> = {
            let mut pending = self.pending.lock().unwrap();
            let pids: Vec<u64> = pending
                .iter()
                .filter(|(_, p)| kind.is_none_or(|k| p.msg.kind() == k))
                .map(|(pid, _)| *pid)
                .collect();
            pids.into_iter().filter_map(|pid| pending.remove(&pid)).collect()
        };
        if drained.is_empty() {
            return;
        }
        for p in drained {
            let _ = p.tx.send(Decision::Forward(p.msg, false));
        }
        self.emit_volatile(json!({"type": "pending"}));
    }

    // ---- project persistence --------------------------------------------

    pub fn project_path(&self) -> Option<PathBuf> {
        self.project.lock().unwrap().clone()
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            version: 1,
            settings: self.settings(),
            flows: self.all_flows(),
            ws: self.ws.lock().unwrap().values().cloned().collect(),
            organizer: self.organizer.lock().unwrap().values().cloned().collect(),
            ui: self.ui_store.lock().unwrap().clone(),
            discovered: self.discovered(),
            issues: self.issues.lock().unwrap().values().cloned().collect(),
            jar: self.jar.lock().unwrap().values().cloned().collect(),
            oob: self.oob.interactions.lock().unwrap().clone(),
        }
    }

    pub fn save_project(&self, path: &Path) -> anyhow::Result<()> {
        let data = serde_json::to_vec(&self.snapshot())?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, data).with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
        Ok(())
    }

    pub fn recent_projects(&self) -> Vec<Value> {
        let list: Vec<String> = fs::read(self.data_dir.join("recent.json")).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default();
        list.into_iter()
            .map(|p| {
                let meta = fs::metadata(&p).ok();
                json!({
                    "path": p,
                    "exists": meta.is_some(),
                    "size": meta.as_ref().map(|m| m.len()),
                    "modified": meta.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64),
                })
            })
            .collect()
    }

    fn remember_project(&self, path: &Path) {
        let file = self.data_dir.join("recent.json");
        let mut list: Vec<String> = fs::read(&file).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default();
        let p = path.canonicalize().unwrap_or_else(|_| path.to_path_buf()).display().to_string();
        list.retain(|x| *x != p);
        list.insert(0, p);
        list.truncate(12);
        let _ = fs::write(file, serde_json::to_vec(&list).unwrap_or_default());
    }

    /// Save to `path` and keep auto-saving there.
    pub fn save_project_as(&self, path: PathBuf) -> anyhow::Result<()> {
        self.save_project(&path)?;
        self.remember_project(&path);
        *self.project.lock().unwrap() = Some(path.clone());
        self.log("info", "Project", format!("Saving project to {}", path.display()));
        self.emit_volatile(json!({"type": "project", "path": path.display().to_string()}));
        Ok(())
    }

    /// Replace all state with the project at `path`.
    pub fn open_project(&self, path: PathBuf) -> anyhow::Result<()> {
        let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let snap: Snapshot = serde_json::from_slice(&data).context("project file is not valid")?;
        self.forward_all(None);
        let max_flow = snap.flows.iter().map(|f| f.id).max().unwrap_or(0);
        let max_ws = snap.ws.iter().map(|m| m.id).max().unwrap_or(0);
        let max_org = snap.organizer.iter().map(|o| o.id).max().unwrap_or(0);
        *self.flows.lock().unwrap() = snap.flows.into_iter().map(|f| (f.id, f)).collect();
        *self.ws.lock().unwrap() = snap.ws.into_iter().map(|m| (m.id, m)).collect();
        *self.organizer.lock().unwrap() = snap.organizer.into_iter().map(|o| (o.id, o)).collect();
        *self.ui_store.lock().unwrap() = snap.ui;
        *self.discovered.lock().unwrap() = snap.discovered.into_iter().collect();
        let max_issue = snap.issues.iter().map(|i| i.id).max().unwrap_or(0);
        *self.issue_keys.lock().unwrap() = snap.issues.iter().map(|i| (issue_dedup_key(i), i.id)).collect();
        *self.issues.lock().unwrap() = snap.issues.into_iter().map(|i| (i.id, i)).collect();
        self.next_issue.store(max_issue + 1, Ordering::Relaxed);
        *self.oob.interactions.lock().unwrap() = snap.oob;
        *self.jar.lock().unwrap() = snap.jar.into_iter().map(|c| ((c.domain.clone(), c.path.clone(), c.name.clone()), c)).collect();
        self.next_flow.store(max_flow + 1, Ordering::Relaxed);
        self.next_ws.store(max_ws + 1, Ordering::Relaxed);
        self.next_org.store(max_org + 1, Ordering::Relaxed);
        if let Err(e) = self.set_settings(snap.settings) {
            self.log("error", "Project", format!("Project settings were invalid and were not applied: {e}"));
        }
        *self.project.lock().unwrap() = Some(path.clone());
        self.remember_project(&path);
        self.dirty.store(false, Ordering::Relaxed);
        self.log("info", "Project", format!("Opened project {}", path.display()));
        self.emit_volatile(json!({"type": "project", "path": path.display().to_string()}));
        self.emit_volatile(json!({"type": "reload"}));
        Ok(())
    }
}

/// Decode the common HTML entities in attribute values.
pub fn html_unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&#39;", "'").replace("&#x27;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn issue_dedup_key(i: &Issue) -> String {
    match scanner::definition(&i.key) {
        Some(d) if d.host_level => format!("{}|{}", i.key, i.origin),
        _ => format!("{}|{}|{}", i.key, i.origin, i.path),
    }
}

fn cookie_matches(c: &JarCookie, host: &str, path: &str) -> bool {
    let d = c.domain.trim_start_matches('.');
    (host == d || host.ends_with(&format!(".{d}"))) && path.starts_with(if c.path.is_empty() { "/" } else { &c.path })
}

impl AppState {
    /// The upstream client; `force_h1` (or the HTTP/2 setting being off)
    /// selects the HTTP/1.1-only client.
    pub fn client_for(&self, force_h1: bool) -> reqwest::Client {
        if force_h1 || !self.settings.lock().unwrap().upstream_h2 {
            self.client_h1.read().unwrap().clone()
        } else {
            self.client.read().unwrap().clone()
        }
    }

    // ---- passive scanning ---------------------------------------------------

    /// Run passive checks on a finished exchange in the background.
    pub fn passive_scan(self: &Arc<Self>, flow_id: u64, req: ReqMsg, resp: RespMsg) {
        let s = self.settings();
        if !s.passive_scan || (s.passive_scope_only && !self.compiled().in_scope(&req.url)) {
            return;
        }
        let st = self.clone();
        tokio::task::spawn_blocking(move || {
            for f in scanner::passive(&req, &resp) {
                st.add_issue(f, &req.url, Some(flow_id));
            }
        });
    }

    /// Record an issue; None when it duplicates an existing one.
    pub fn add_issue(&self, f: scanner::Found, url: &str, flow_id: Option<u64>) -> Option<u64> {
        let def = scanner::definition(f.key)?;
        let origin = origin_of(url);
        let path = path_of(url).split('?').next().unwrap_or("/").to_string();
        let issue = Issue {
            id: 0,
            ts: now_ms(),
            key: def.key.into(),
            name: def.name.into(),
            severity: def.severity.into(),
            confidence: def.confidence.into(),
            origin,
            path: if def.host_level { "/".into() } else { path },
            url: url.to_string(),
            flow_id,
            detail: f.detail,
            evidence: f.evidence,
            false_positive: false,
            note: String::new(),
            background: String::new(),
            remediation: String::new(),
        };
        self.insert_issue(issue)
    }

    fn insert_issue(&self, mut issue: Issue) -> Option<u64> {
        let key = issue_dedup_key(&issue);
        {
            let mut keys = self.issue_keys.lock().unwrap();
            if keys.contains_key(&key) {
                return None;
            }
            issue.id = self.next_issue.fetch_add(1, Ordering::Relaxed);
            keys.insert(key, issue.id);
        }
        let id = issue.id;
        let summary = issue.summary();
        self.issues.lock().unwrap().insert(issue.id, issue);
        self.emit(json!({"type": "issue", "issue": summary}));
        Some(id)
    }

    /// An issue that has no built-in definition (custom checks, extensions).
    #[allow(clippy::too_many_arguments)]
    pub fn add_custom_issue(&self, name: &str, severity: &str, confidence: &str, detail: &str, background: &str, remediation: &str, url: &str, flow_id: Option<u64>, evidence: Vec<String>) -> Option<u64> {
        let slug: String = name.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        let severity = match severity { "High" | "Medium" | "Low" => severity, _ => "Information" };
        let confidence = match confidence { "Certain" | "Firm" => confidence, _ => "Tentative" };
        self.insert_issue(Issue {
            id: 0,
            ts: now_ms(),
            key: format!("custom:{slug}"),
            name: name.into(),
            severity: severity.into(),
            confidence: confidence.into(),
            origin: origin_of(url),
            path: path_of(url).split('?').next().unwrap_or("/").to_string(),
            url: url.into(),
            flow_id,
            detail: detail.into(),
            evidence,
            false_positive: false,
            note: String::new(),
            background: background.into(),
            remediation: remediation.into(),
        })
    }

    pub fn session_trace(&self, v: Value) {
        let mut t = self.session_traces.lock().unwrap();
        t.push_back(v);
        while t.len() > 300 {
            t.pop_front();
        }
    }

    pub fn session_traces(&self) -> Vec<Value> {
        self.session_traces.lock().unwrap().iter().cloned().collect()
    }

    pub fn issue_list(&self) -> Vec<Value> {
        self.issues.lock().unwrap().values().map(Issue::summary).collect()
    }

    pub fn issues_by_ids(&self, ids: &[u64]) -> Vec<Issue> {
        let all = self.issues.lock().unwrap();
        if ids.is_empty() {
            return all.values().cloned().collect();
        }
        ids.iter().filter_map(|i| all.get(i).cloned()).collect()
    }

    pub fn issue_update(&self, ids: &[u64], fp: Option<bool>, severity: Option<String>, note: Option<String>) {
        let mut changed = Vec::new();
        {
            let mut all = self.issues.lock().unwrap();
            for id in ids {
                if let Some(i) = all.get_mut(id) {
                    if let Some(v) = fp { i.false_positive = v; }
                    if let Some(v) = &severity { i.severity = v.clone(); }
                    if let Some(v) = &note { i.note = v.clone(); }
                    changed.push(i.summary());
                }
            }
        }
        for c in changed {
            self.emit(json!({"type": "issue", "issue": c}));
        }
    }

    pub fn issue_delete(&self, ids: &[u64]) {
        {
            let mut all = self.issues.lock().unwrap();
            let mut keys = self.issue_keys.lock().unwrap();
            for id in ids {
                if let Some(i) = all.remove(id) {
                    keys.remove(&issue_dedup_key(&i));
                }
            }
        }
        self.emit(json!({"type": "issues_deleted", "ids": ids}));
    }

    // ---- cookie jar -----------------------------------------------------------

    /// Record Set-Cookie headers from a response.
    pub fn jar_update(&self, url: &str, resp: &RespMsg) {
        let Ok(u) = reqwest::Url::parse(url) else { return };
        let host = u.host_str().unwrap_or("").to_ascii_lowercase();
        let mut changed = false;
        {
            let mut jar = self.jar.lock().unwrap();
            for (k, v) in &resp.headers {
                if !k.eq_ignore_ascii_case("set-cookie") {
                    continue;
                }
                let mut parts = v.split(';');
                let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else { continue };
                let mut c = JarCookie { domain: host.clone(), path: "/".into(), name: name.trim().into(), value: value.trim().into(), expires: String::new() };
                let mut delete = false;
                for a in parts {
                    let (ak, av) = a.split_once('=').map(|(a, b)| (a.trim().to_ascii_lowercase(), b.trim().to_string())).unwrap_or((a.trim().to_ascii_lowercase(), String::new()));
                    match ak.as_str() {
                        "domain" if !av.is_empty() => c.domain = av.trim_start_matches('.').to_ascii_lowercase(),
                        "path" if !av.is_empty() => c.path = av,
                        "expires" => c.expires = av,
                        "max-age" if av.trim() == "0" || av.starts_with('-') => delete = true,
                        _ => {}
                    }
                }
                let key = (c.domain.clone(), c.path.clone(), c.name.clone());
                if delete || c.value.is_empty() {
                    changed |= jar.remove(&key).is_some();
                } else if jar.get(&key) != Some(&c) {
                    jar.insert(key, c);
                    changed = true;
                }
            }
        }
        if changed {
            self.emit_volatile(json!({"type": "jar"}));
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    pub fn jar_list(&self) -> Vec<JarCookie> {
        self.jar.lock().unwrap().values().cloned().collect()
    }

    pub fn jar_set(&self, cookies: Vec<JarCookie>) {
        *self.jar.lock().unwrap() = cookies.into_iter().map(|c| ((c.domain.clone(), c.path.clone(), c.name.clone()), c)).collect();
        self.dirty.store(true, Ordering::Relaxed);
        self.emit_volatile(json!({"type": "jar"}));
    }

    /// Add or override jar cookies in a request's Cookie header.
    pub fn jar_apply(&self, req: &mut ReqMsg) {
        let Ok(u) = reqwest::Url::parse(&req.url) else { return };
        let host = u.host_str().unwrap_or("").to_ascii_lowercase();
        let cookies: Vec<JarCookie> = self.jar.lock().unwrap().values().filter(|c| cookie_matches(c, &host, u.path())).cloned().collect();
        if cookies.is_empty() {
            return;
        }
        let existing = header(&req.headers, "cookie").unwrap_or("").to_string();
        let mut pairs: Vec<(String, String)> = existing
            .split(';')
            .filter_map(|p| p.split_once('=').map(|(a, b)| (a.trim().to_string(), b.trim().to_string())))
            .collect();
        for c in cookies {
            match pairs.iter_mut().find(|(n, _)| *n == c.name) {
                Some(p) => p.1 = c.value,
                None => pairs.push((c.name, c.value)),
            }
        }
        let value = pairs.iter().map(|(a, b)| format!("{a}={b}")).collect::<Vec<_>>().join("; ");
        set_header(&mut req.headers, "Cookie", &value);
    }
}

/// A message typed with `Transfer-Encoding: chunked` and a chunk-framed body is
/// decoded, since the sender always frames the body itself. Bodies that are not
/// valid chunked encoding (for example ones the proxy already decoded) are kept.
fn unchunk(headers: Vec<(String, String)>, body: Bytes) -> (Vec<(String, String)>, Bytes) {
    let chunked = headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    if !chunked {
        return (headers, body);
    }
    match crate::raw::dechunk_strict(&body) {
        Some(b) => (headers.into_iter().filter(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding")).collect(), Bytes::from(b)),
        None => (headers, body),
    }
}

#[cfg(test)]
mod scope_prefix_tests {
    use super::prefix_matches;
    #[test]
    fn host_boundary() {
        assert!(prefix_matches("https://example.com/x", "https://example.com"));
        assert!(prefix_matches("https://example.com", "https://example.com"));
        assert!(prefix_matches("https://example.com:8443/", "https://example.com"));
        assert!(prefix_matches("https://example.com?q", "https://example.com"));
        assert!(!prefix_matches("https://example.com.evil.net/", "https://example.com"));
        assert!(!prefix_matches("https://example.community/", "https://example.com"));
        assert!(!prefix_matches("http://example.com:8080/", "http://example.com:80"));
        assert!(prefix_matches("http://example.com:80/a", "http://example.com:80"));
        assert!(prefix_matches("https://example.com/api/v1", "https://example.com/api"));
        assert!(prefix_matches("https://example.com/apiv2", "https://example.com/api"));
        assert!(prefix_matches("example.com/x", "example.com"));
        assert!(!prefix_matches("example.com.evil/x", "example.com"));
    }
}
