//! Active scanning: a crawler that follows links and records forms, and an
//! audit engine that places payloads in each insertion point (query and body
//! parameters, JSON values, cookies, selected headers) and looks for evidence
//! of SQL injection, XSS, path traversal, template injection, command
//! injection, open redirection, header injection and out-of-band interaction.

use std::{
    collections::{HashSet, VecDeque},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{watch, Semaphore};

use crate::{
    oob,
    proxy::{extract_links, send_upstream},
    scanner::Found,
    state::{header, now_ms, origin_of, set_header, AppState, ReqMsg, RespMsg},
};

#[derive(Deserialize)]
pub struct ScanSpec {
    #[serde(default)]
    pub name: String,
    /// crawl (crawl, then audit what was found) | audit (audit the given items)
    #[serde(default = "d_kind")]
    pub kind: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub flow_ids: Vec<u64>,
    #[serde(default = "d_pages")]
    pub max_pages: usize,
    #[serde(default = "d_depth")]
    pub max_depth: usize,
    #[serde(default = "d_true")]
    pub audit: bool,
    #[serde(default = "d_true")]
    pub time_based: bool,
    #[serde(default = "d_conc")]
    pub concurrency: usize,
    /// Extra request headers for the crawl (e.g. a session cookie).
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Start time (epoch ms) for a scheduled scan.
    #[serde(default)]
    pub start_at: Option<u64>,
}
fn d_pages() -> usize { 150 }
fn d_depth() -> usize { 5 }
fn d_kind() -> String {
    "crawl".into()
}

fn d_true() -> bool { true }
fn d_conc() -> usize { 4 }

pub struct ScanTask {
    pub id: u64,
    pub name: String,
    pub kind: String,
    pub created: u64,
    control: watch::Sender<String>,
    pub requests: AtomicUsize,
    pub locations: AtomicUsize,
    pub items_total: AtomicUsize,
    pub items_done: AtomicUsize,
    pub issues: AtomicUsize,
    pub errors: AtomicUsize,
    pub phase: Mutex<String>,
    pub log: Mutex<Vec<(u64, String)>>,
    pub items: Mutex<Vec<Value>>,
    pub issue_ids: Mutex<Vec<u64>>,
}

impl ScanTask {
    pub fn status(&self) -> String {
        self.control.borrow().clone()
    }
    pub fn control(&self, to: &str) -> bool {
        let cur = self.status();
        if cur == "finished" || cur == "stopped" {
            return false;
        }
        self.control.send_replace(to.into());
        true
    }
    pub fn summary(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "kind": self.kind, "created": self.created, "state": self.status(),
            "phase": *self.phase.lock().unwrap(),
            "requests": self.requests.load(Ordering::Relaxed), "locations": self.locations.load(Ordering::Relaxed),
            "items_total": self.items_total.load(Ordering::Relaxed), "items_done": self.items_done.load(Ordering::Relaxed),
            "issues": self.issues.load(Ordering::Relaxed), "errors": self.errors.load(Ordering::Relaxed),
        })
    }
    fn note(&self, s: impl Into<String>) {
        let mut l = self.log.lock().unwrap();
        l.push((now_ms(), s.into()));
        if l.len() > 2000 {
            l.remove(0);
        }
    }
}

pub fn start(state: Arc<AppState>, spec: ScanSpec) -> Result<u64, String> {
    if spec.kind == "crawl" && spec.urls.iter().all(|u| reqwest::Url::parse(u).is_err()) {
        return Err("enter at least one start URL (https://…)".into());
    }
    if spec.kind == "audit" && spec.flow_ids.is_empty() {
        return Err("select items to audit".into());
    }
    let id = state.next_misc.fetch_add(1, Ordering::Relaxed);
    let (control, _) = watch::channel("running".to_string());
    let name = if spec.name.is_empty() {
        match spec.kind.as_str() {
            "crawl" => format!("Crawl{} of {}", if spec.audit { " and audit" } else { "" }, spec.urls.first().map(|u| origin_of(u)).unwrap_or_default()),
            _ => format!("Audit of {} item(s)", spec.flow_ids.len()),
        }
    } else {
        spec.name.clone()
    };
    let task = Arc::new(ScanTask {
        id, name, kind: spec.kind.clone(), created: now_ms(), control,
        requests: AtomicUsize::new(0), locations: AtomicUsize::new(0), items_total: AtomicUsize::new(0),
        items_done: AtomicUsize::new(0), issues: AtomicUsize::new(0), errors: AtomicUsize::new(0),
        phase: Mutex::new(if spec.start_at.is_some_and(|t| t > now_ms()) { "scheduled".into() } else { "starting".into() }),
        log: Mutex::new(Vec::new()), items: Mutex::new(Vec::new()), issue_ids: Mutex::new(Vec::new()),
    });
    state.scans.lock().unwrap().insert(id, task.clone());
    state.log("info", "Scanner", format!("{} started", task.name));
    tokio::spawn(run(state, task, spec));
    Ok(id)
}

fn emit(state: &AppState, task: &ScanTask) {
    state.emit_volatile(json!({"type": "scan", "scan": task.summary()}));
}

/// Wait while paused; false when stopped.
async fn gate(task: &ScanTask) -> bool {
    let mut rx = task.control.subscribe();
    loop {
        let st = rx.borrow_and_update().clone();
        match st.as_str() {
            "stopped" => return false,
            "paused" => {
                if rx.changed().await.is_err() {
                    return false;
                }
            }
            _ => return true,
        }
    }
}

async fn run(state: Arc<AppState>, task: Arc<ScanTask>, spec: ScanSpec) {
    if let Some(at) = spec.start_at {
        let now = now_ms();
        if at > now {
            task.note(format!("Scheduled to start in {} s", (at - now) / 1000));
            emit(&state, &task);
            tokio::time::sleep(Duration::from_millis(at - now)).await;
            task.note("Starting scheduled scan");
        }
    }
    let mut items: Vec<(ReqMsg, Option<u64>)> = state.flows_by_ids(&spec.flow_ids).into_iter().map(|f| (f.req, Some(f.id))).collect();
    if spec.kind == "crawl" {
        *task.phase.lock().unwrap() = "crawling".into();
        emit(&state, &task);
        let found = crawl(&state, &task, &spec).await;
        items.extend(found.into_iter().map(|r| (r, None)));
    }
    if spec.audit && gate(&task).await {
        // De-duplicate: same method, path and parameter names.
        let mut seen = HashSet::new();
        items.retain(|(r, _)| seen.insert(item_key(r)));
        *task.phase.lock().unwrap() = "auditing".into();
        task.items_total.store(items.len(), Ordering::Relaxed);
        task.note(format!("Auditing {} item(s)", items.len()));
        emit(&state, &task);
        let sem = Arc::new(Semaphore::new(spec.concurrency.clamp(1, 20)));
        let mut set = tokio::task::JoinSet::new();
        for (req, _) in items {
            let permit = sem.clone().acquire_owned().await.unwrap();
            if !gate(&task).await {
                break;
            }
            let (st, tk, tb) = (state.clone(), task.clone(), spec.time_based);
            set.spawn(async move {
                let _p = permit;
                audit_item(&st, &tk, req, tb).await;
                tk.items_done.fetch_add(1, Ordering::Relaxed);
                emit(&st, &tk);
            });
        }
        while set.join_next().await.is_some() {}
    }
    if task.status() != "stopped" {
        task.control.send_replace("finished".into());
    }
    *task.phase.lock().unwrap() = task.status();
    task.note(format!("{}: {} requests, {} issues", task.status(), task.requests.load(Ordering::Relaxed), task.issues.load(Ordering::Relaxed)));
    state.log("info", "Scanner", format!("{} {}: {} requests, {} issues reported", task.name, task.status(), task.requests.load(Ordering::Relaxed), task.issues.load(Ordering::Relaxed)));
    emit(&state, &task);
}

fn item_key(r: &ReqMsg) -> String {
    let u = reqwest::Url::parse(&r.url).ok();
    let mut names: Vec<String> = u.as_ref().map(|u| u.query_pairs().map(|(k, _)| k.into_owned()).collect()).unwrap_or_default();
    names.extend(url::form_urlencoded::parse(&r.body).map(|(k, _)| k.into_owned()));
    names.sort();
    format!("{} {}{} {}", r.method, u.as_ref().map(|u| origin_of(u.as_str())).unwrap_or_default(), u.as_ref().map(|u| u.path().to_string()).unwrap_or_default(), names.join(","))
}

/// Send one scanner request, recording it. None when stopped or failed.
async fn send(state: &Arc<AppState>, task: &ScanTask, mut req: ReqMsg) -> Option<(RespMsg, u64, u64)> {
    if !gate(task).await {
        return None;
    }
    crate::sessions::apply(state, "scanner", &mut req).await;
    let flow_id = state.new_flow(req.clone(), "scanner");
    task.requests.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(30), send_upstream(state, &req)).await;
    let ms = started.elapsed().as_millis() as u64;
    match r {
        Ok(Ok((resp, ip))) => {
            let out = resp.clone();
            state.update_flow(flow_id, |f| {
                f.resp = Some(resp);
                f.ip = ip;
                f.duration_ms = Some(ms);
                f.state = "done".into();
            });
            Some((out, ms, flow_id))
        }
        other => {
            let e = match other { Ok(Err(e)) => format!("{e:#}"), _ => "timed out after 30 s".into() };
            task.errors.fetch_add(1, Ordering::Relaxed);
            state.update_flow(flow_id, |f| {
                f.error = Some(e);
                f.duration_ms = Some(ms);
                f.state = "error".into();
            });
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Crawler
// ---------------------------------------------------------------------------

const STATIC: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "ico", "svg", "css", "woff", "woff2", "ttf", "eot", "mp4", "mp3", "avi", "pdf", "zip", "gz", "tar", "exe", "dmg", "map"];

fn re(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).unwrap())
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let r = Regex::new(&format!(r#"(?is)\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#)).ok()?;
    let c = r.captures(tag)?;
    Some(c.get(1).or(c.get(2)).or(c.get(3))?.as_str().to_string())
}

/// Forms in a page as (method, absolute action URL, fields).
fn forms(url: &str, resp: &RespMsg) -> Vec<(String, String, Vec<(String, String)>)> {
    if !header(&resp.headers, "content-type").is_some_and(|c| c.contains("html")) {
        return vec![];
    }
    let Ok(base) = reqwest::Url::parse(url) else { return vec![] };
    let body = String::from_utf8_lossy(&resp.body[..resp.body.len().min(1 << 20)]);
    static FORM: OnceLock<Regex> = OnceLock::new();
    static INPUT: OnceLock<Regex> = OnceLock::new();
    let mut out = Vec::new();
    for c in re(&FORM, r"(?is)<form\b([^>]*)>(.*?)</form>").captures_iter(&body) {
        let action = attr(&c[1], "action").unwrap_or_default();
        let Ok(action) = base.join(&crate::state::html_unescape(&action)) else { continue };
        let method = attr(&c[1], "method").unwrap_or_else(|| "GET".into()).to_ascii_uppercase();
        let mut fields = Vec::new();
        for i in re(&INPUT, r"(?is)<(?:input|textarea|select)\b([^>]*)>").captures_iter(&c[2]) {
            let Some(name) = attr(&i[1], "name") else { continue };
            let ty = attr(&i[1], "type").unwrap_or_default().to_ascii_lowercase();
            if matches!(ty.as_str(), "file" | "image" | "reset" | "button") {
                continue;
            }
            let mut value = attr(&i[1], "value").unwrap_or_default();
            if value.is_empty() {
                value = match ty.as_str() {
                    "email" => "test@example.com".into(),
                    "number" | "range" => "1".into(),
                    "password" => "Password1!".into(),
                    "checkbox" | "radio" => "on".into(),
                    _ => "test".into(),
                };
            }
            fields.push((name, crate::state::html_unescape(&value)));
        }
        out.push((if method == "POST" { "POST".into() } else { "GET".into() }, action.to_string(), fields));
    }
    out
}

fn get_req(url: &str, extra: &[(String, String)]) -> Option<ReqMsg> {
    let u = reqwest::Url::parse(url).ok()?;
    let host = match u.port() { Some(p) => format!("{}:{p}", u.host_str()?), None => u.host_str()?.to_string() };
    let mut headers = vec![
        ("Host".into(), host),
        ("User-Agent".into(), "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36".into()),
        ("Accept".into(), "text/html,application/xhtml+xml,*/*;q=0.8".into()),
    ];
    for (k, v) in extra {
        set_header(&mut headers, k, v);
    }
    Some(ReqMsg { method: "GET".into(), url: u.to_string(), headers, body: Bytes::new() })
}

async fn crawl(state: &Arc<AppState>, task: &Arc<ScanTask>, spec: &ScanSpec) -> Vec<ReqMsg> {
    let origins: HashSet<String> = spec.urls.iter().filter_map(|u| reqwest::Url::parse(u).ok()).map(|u| origin_of(u.as_str())).collect();
    let scope = state.compiled();
    let allowed = |u: &str| (origins.contains(&origin_of(u))) || (scope.has_scope() && scope.in_scope(u));
    static LOGOUT: OnceLock<Regex> = OnceLock::new();
    let logout = re(&LOGOUT, r"(?i)log-?out|sign-?out|logoff|delete|remove|destroy");
    let mut queue: VecDeque<(String, usize)> = spec.urls.iter().filter(|u| reqwest::Url::parse(u).is_ok()).map(|u| (u.clone(), 0)).collect();
    let mut seen: HashSet<String> = queue.iter().map(|(u, _)| u.clone()).collect();
    let mut found = Vec::new();
    let mut pages = 0;
    while let Some((url, depth)) = queue.pop_front() {
        if pages >= spec.max_pages || !gate(task).await {
            break;
        }
        let Some(req) = get_req(&url, &spec.headers) else { continue };
        pages += 1;
        task.locations.fetch_add(1, Ordering::Relaxed);
        let Some((resp, _, flow_id)) = send(state, task, req.clone()).await else { continue };
        state.passive_scan(flow_id, req.clone(), resp.clone());
        if req.url.contains('?') {
            found.push(req.clone());
        }
        let links = extract_links(&url, &resp);
        state.add_discovered(links.clone());
        let mut next: Vec<String> = links;
        for (method, action, fields) in forms(&url, &resp) {
            if !allowed(&action) {
                continue;
            }
            let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields.iter()).finish();
            if method == "GET" {
                let mut u = reqwest::Url::parse(&action).unwrap();
                u.set_query(if body.is_empty() { None } else { Some(&body) });
                next.push(u.to_string());
            } else if let Some(mut r) = get_req(&action, &spec.headers) {
                // POST forms are audited but never submitted during the crawl.
                r.method = "POST".into();
                r.headers.push(("Content-Type".into(), "application/x-www-form-urlencoded".into()));
                r.body = Bytes::from(body);
                task.note(format!("Found form POST {action}"));
                found.push(r);
            }
        }
        for link in next {
            let ext = crate::state::ext_of(&crate::state::path_of(&link));
            if depth + 1 > spec.max_depth || !allowed(&link) || STATIC.contains(&ext.as_str()) || logout.is_match(&link) {
                continue;
            }
            if seen.insert(link.clone()) {
                queue.push_back((link, depth + 1));
            }
        }
        if pages % 5 == 0 {
            emit(state, task);
        }
    }
    task.note(format!("Crawl finished: {pages} pages, {} items with parameters", found.len()));
    found
}

// ---------------------------------------------------------------------------
// Insertion points
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind { Query, Body, Json, Cookie, Header }

#[derive(Clone, Debug)]
struct Ip {
    kind: Kind,
    name: String,
    value: String,
    idx: usize,
}

fn is_form(r: &ReqMsg) -> bool {
    header(&r.headers, "content-type").is_some_and(|c| c.to_ascii_lowercase().contains("x-www-form-urlencoded"))
}
fn is_json(r: &ReqMsg) -> bool {
    header(&r.headers, "content-type").is_some_and(|c| c.to_ascii_lowercase().contains("json"))
}

fn points(r: &ReqMsg) -> Vec<Ip> {
    let mut out = Vec::new();
    if let Ok(u) = reqwest::Url::parse(&r.url) {
        for (i, (k, v)) in u.query_pairs().enumerate() {
            out.push(Ip { kind: Kind::Query, name: k.into_owned(), value: v.into_owned(), idx: i });
        }
    }
    if is_form(r) {
        for (i, (k, v)) in url::form_urlencoded::parse(&r.body).enumerate() {
            out.push(Ip { kind: Kind::Body, name: k.into_owned(), value: v.into_owned(), idx: i });
        }
    } else if is_json(r) {
        if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(&r.body) {
            for (i, (k, v)) in m.iter().enumerate() {
                let s = match v { Value::String(s) => s.clone(), Value::Number(n) => n.to_string(), Value::Bool(b) => b.to_string(), _ => continue };
                out.push(Ip { kind: Kind::Json, name: k.clone(), value: s, idx: i });
            }
        }
    }
    if let Some(c) = header(&r.headers, "cookie") {
        for (i, p) in c.split(';').enumerate() {
            if let Some((k, v)) = p.split_once('=') {
                out.push(Ip { kind: Kind::Cookie, name: k.trim().into(), value: v.trim().into(), idx: i });
            }
        }
    }
    for h in ["User-Agent", "Referer"] {
        if let Some(v) = header(&r.headers, h) {
            out.push(Ip { kind: Kind::Header, name: h.into(), value: v.into(), idx: 0 });
        }
    }
    out
}

const CRLF_MARK: &str = "STROBESCRLFMARK";

/// The request with `value` placed at the insertion point.
fn build(r: &ReqMsg, ip: &Ip, value: &str) -> ReqMsg {
    let mut out = r.clone();
    let enc = |pairs: Vec<(String, String)>| url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish().replace(CRLF_MARK, "%0d%0a");
    match ip.kind {
        Kind::Query => {
            if let Ok(mut u) = reqwest::Url::parse(&r.url) {
                let mut pairs: Vec<(String, String)> = u.query_pairs().map(|(a, b)| (a.into_owned(), b.into_owned())).collect();
                if let Some(p) = pairs.get_mut(ip.idx) { p.1 = value.to_string(); }
                u.set_query(Some(&enc(pairs)));
                out.url = u.to_string();
            }
        }
        Kind::Body => {
            let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(&r.body).map(|(a, b)| (a.into_owned(), b.into_owned())).collect();
            if let Some(p) = pairs.get_mut(ip.idx) { p.1 = value.to_string(); }
            out.body = Bytes::from(enc(pairs));
        }
        Kind::Json => {
            if let Ok(Value::Object(mut m)) = serde_json::from_slice::<Value>(&r.body) {
                m.insert(ip.name.clone(), Value::String(value.to_string()));
                out.body = Bytes::from(Value::Object(m).to_string());
            }
        }
        Kind::Cookie => {
            let c = header(&r.headers, "cookie").unwrap_or("").to_string();
            let mut parts: Vec<String> = c.split(';').map(|p| p.trim().to_string()).collect();
            let v = value.replace(';', "%3B").replace(' ', "%20").replace('\r', "%0D").replace('\n', "%0A");
            if let Some(p) = parts.get_mut(ip.idx) { *p = format!("{}={v}", ip.name); }
            set_header(&mut out.headers, "Cookie", &parts.join("; "));
        }
        Kind::Header => {
            let v: String = value.chars().filter(|c| *c != '\r' && *c != '\n').collect();
            set_header(&mut out.headers, &ip.name, &v);
        }
    }
    out
}

fn text_of(r: &RespMsg) -> String {
    let mut s = String::new();
    for (k, v) in &r.headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    s.push_str(&String::from_utf8_lossy(&r.body[..r.body.len().min(2 << 20)]));
    s
}

fn similar(a: &RespMsg, b: &RespMsg) -> bool {
    let (la, lb) = (a.body.len() as i64, b.body.len() as i64);
    a.status == b.status && (la - lb).abs() <= (la.max(lb) / 30).max(20)
}

fn sql_error() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?i)(you have an error in your sql syntax|warning: mysql|mysqli?_|unclosed quotation mark|quoted string not properly terminated|ORA-\d{5}|PG::SyntaxError|pg_query|PSQLException|SQLITE_ERROR|sqlite3\.OperationalError|SQLSTATE\[|syntax error at or near|Microsoft OLE DB|ODBC SQL Server|unterminated quoted string|SQL command not properly ended)")
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

async fn audit_item(state: &Arc<AppState>, task: &Arc<ScanTask>, req: ReqMsg, time_based: bool) {
    let ips = points(&req);
    let started_requests = task.requests.load(Ordering::Relaxed);
    let issues_before = task.issues.load(Ordering::Relaxed);
    let label = format!("{} {}", req.method, req.url);
    let Some((base, base_ms, base_flow)) = send(state, task, req.clone()).await else {
        task.note(format!("Baseline request failed: {label}"));
        return;
    };
    state.passive_scan(base_flow, req.clone(), base.clone());
    let base_text = text_of(&base);
    for ip in &ips {
        if !gate(task).await {
            break;
        }
        audit_point(state, task, &req, ip, &base, &base_text, base_ms, time_based).await;
    }
    let reqs = task.requests.load(Ordering::Relaxed) - started_requests;
    task.items.lock().unwrap().push(json!({
        "url": req.url, "method": req.method, "points": ips.len(), "requests": reqs,
        "issues": task.issues.load(Ordering::Relaxed) - issues_before, "status": task.status(),
    }));
    task.note(format!("Audited {label}: {} insertion point(s), {reqs} requests", ips.len()));
}

#[allow(clippy::too_many_arguments)]
async fn audit_point(state: &Arc<AppState>, task: &Arc<ScanTask>, req: &ReqMsg, ip: &Ip, base: &RespMsg, base_text: &str, base_ms: u64, time_based: bool) {
    let v = ip.value.as_str();
    let report = |key: &'static str, detail: String, evidence: Vec<String>, flow_id: u64, url: &str| {
        if let Some(id) = state.add_issue(Found { key, detail, evidence }, url, Some(flow_id)) {
            task.issues.fetch_add(1, Ordering::Relaxed);
            task.issue_ids.lock().unwrap().push(id);
        }
    };
    let where_ = format!("{} parameter {}", match ip.kind { Kind::Query => "URL", Kind::Body => "body", Kind::Json => "JSON", Kind::Cookie => "cookie", Kind::Header => "header" }, ip.name);
    let html = header(&base.headers, "content-type").is_some_and(|c| c.contains("html"));

    // ---- reflected XSS ----
    let canary = format!("spx{}", oob::random_token(6));
    let r = build(req, ip, &format!("{v}{canary}\"'<{canary}>"));
    if let Some((resp, _, fid)) = send(state, task, r.clone()).await {
        let body = String::from_utf8_lossy(&resp.body);
        let ct_html = header(&resp.headers, "content-type").is_some_and(|c| c.contains("html"));
        if ct_html && body.contains(&format!("<{canary}>")) {
            report("xss_reflected", format!("The value of the {where_} is copied into the HTML response unencoded: the injected tag <{canary}> came back intact."), vec![format!("<{canary}>")], fid, &r.url);
        }
    }

    // ---- SQL injection: error-based, then boolean-based ----
    let base_sql = sql_error().is_match(base_text);
    let mut sqli = false;
    for q in ["'", "\"", "\\"] {
        let r = build(req, ip, &format!("{v}{q}"));
        if let Some((resp, _, fid)) = send(state, task, r.clone()).await {
            let t = text_of(&resp);
            if !base_sql {
                if let Some(m) = sql_error().find(&t) {
                    report("sqli", format!("Submitting {q} in the {where_} caused a database error: \"{}\".", m.as_str()), vec![m.as_str().into()], fid, &r.url);
                    sqli = true;
                    break;
                }
            }
        }
    }
    if !sqli {
        let numeric = !v.is_empty() && v.chars().all(|c| c.is_ascii_digit());
        let (t, f) = if numeric { (format!("{v} AND 1=1"), format!("{v} AND 1=2")) } else { (format!("{v}' AND '1'='1"), format!("{v}' AND '1'='2")) };
        let rt = build(req, ip, &t);
        let rf = build(req, ip, &f);
        if let (Some((a, _, _)), Some((b, _, _))) = (send(state, task, rt.clone()).await, send(state, task, rf.clone()).await) {
            if similar(&a, base) && !similar(&b, base) {
                // Confirm once more to rule out noise.
                if let (Some((a2, _, _)), Some((b2, _, fid))) = (send(state, task, rt.clone()).await, send(state, task, rf.clone()).await) {
                    if similar(&a2, base) && !similar(&b2, base) {
                        report("sqli", format!("Boolean conditions injected into the {where_} change the response: [{t}] matches the original response ({} bytes) while [{f}] does not ({} bytes, status {}).", a2.body.len(), b2.body.len(), b2.status), vec![], fid, &rf.url);
                    }
                }
            }
        }
    }

    // ---- path traversal ----
    let fileish = v.contains('.') || v.contains('/') || Regex::new(r"(?i)file|path|page|doc|template|include|dir|folder|load|read|download|img|image|view").unwrap().is_match(&ip.name);
    if fileish && ip.kind != Kind::Header {
        static PT: OnceLock<Regex> = OnceLock::new();
        let sig = re(&PT, r"root:[x*]?:0:0:|\[fonts\]|; for 16-bit app support");
        if !sig.is_match(base_text) {
            for p in ["../../../../../../../../../../etc/passwd", "....//....//....//....//....//....//etc/passwd", "/etc/passwd", "..\\..\\..\\..\\..\\..\\..\\windows\\win.ini"] {
                let r = build(req, ip, p);
                if let Some((resp, _, fid)) = send(state, task, r.clone()).await {
                    if let Some(m) = sig.find(&text_of(&resp)) {
                        report("path_traversal", format!("Requesting {p} through the {where_} returned the contents of a system file."), vec![m.as_str().into()], fid, &r.url);
                        break;
                    }
                }
            }
        }
    }

    // ---- server-side template injection ----
    if !base_text.contains("9359") {
        let r = build(req, ip, &format!("{v}{{{{1337*7}}}}${{1337*7}}<%= 1337*7 %>#{{1337*7}}"));
        if let Some((resp, _, fid)) = send(state, task, r.clone()).await {
            if text_of(&resp).contains("9359") {
                report("ssti", format!("Template expressions submitted in the {where_} (1337*7) were evaluated: the response contains 9359."), vec!["9359".into()], fid, &r.url);
            }
        }
    }

    // ---- open redirection ----
    let redirecty = Regex::new(r"(?i)url|redirect|next|return|dest|goto|continue|target|rurl|out|forward|callback").unwrap().is_match(&ip.name)
        || v.starts_with("http") || v.starts_with('/');
    if redirecty && matches!(ip.kind, Kind::Query | Kind::Body | Kind::Json) {
        for p in ["https://strobes-redirect.test/x", "//strobes-redirect.test/x"] {
            let r = build(req, ip, p);
            if let Some((resp, _, fid)) = send(state, task, r.clone()).await {
                if let Some(loc) = header(&resp.headers, "location") {
                    if (300..400).contains(&resp.status) && (loc.starts_with("https://strobes-redirect.test") || loc.starts_with("//strobes-redirect.test")) {
                        report("open_redirect", format!("The {where_} controls the redirect target: Location: {loc}"), vec![format!("Location: {loc}")], fid, &r.url);
                        break;
                    }
                }
            }
        }
    }

    // ---- header injection ----
    if matches!(ip.kind, Kind::Query | Kind::Body) {
        let r = build(req, ip, &format!("{v}{CRLF_MARK}X-Strobes-Injected: 1"));
        if let Some((resp, _, fid)) = send(state, task, r.clone()).await {
            if header(&resp.headers, "x-strobes-injected").is_some() {
                report("crlf_injection", format!("CR/LF in the {where_} let the request add a response header X-Strobes-Injected."), vec!["X-Strobes-Injected".into()], fid, &r.url);
            }
        }
    }

    // ---- out-of-band (blind SSRF and friends) ----
    if let Some((_, host, url)) = oob::payload(state, oob::TokenCtx { owner: "scanner".into(), flow_id: None, url: req.url.clone(), param: ip.name.clone() }) {
        let p = if v.starts_with("http") || ip.kind == Kind::Header { url } else { format!("{url}") };
        let r = build(req, ip, &p);
        if let Some((_, _, fid)) = send(state, task, r.clone()).await {
            // Point the token at the flow that carried it, for the issue.
            if let Some(tok) = state.oob.tokens.lock().unwrap().values_mut().find(|c| c.param == ip.name && c.url == req.url && c.flow_id.is_none()) {
                tok.flow_id = Some(fid);
                tok.url = r.url.clone();
            }
        }
        let _ = host;
    }

    // ---- custom checks ----
    for c in state.settings().custom_checks.into_iter().filter(|c| c.enabled && !c.match_regex.is_empty()) {
        let Ok(rx) = Regex::new(&c.match_regex) else { continue };
        if c.new_only && rx.is_match(base_text) {
            continue;
        }
        for p in &c.payloads {
            let p = p.replace("{value}", v);
            let value = if c.mode == "append" { format!("{v}{p}") } else { p.clone() };
            let r = build(req, ip, &value);
            if let Some((resp, _, fid)) = send(state, task, r.clone()).await {
                if let Some(m) = rx.find(&text_of(&resp)) {
                    let detail = format!("{} Payload {p:?} in the {where_}; matched {:?}.", c.detail, m.as_str());
                    if let Some(id) = state.add_custom_issue(&c.name, &c.severity, "Firm", &detail, "Reported by a custom scan check.", &c.remediation, &r.url, Some(fid), vec![m.as_str().to_string()]) {
                        task.issues.fetch_add(1, Ordering::Relaxed);
                        task.issue_ids.lock().unwrap().push(id);
                    }
                    break;
                }
            }
        }
    }

    // ---- OS command injection (time-based) ----
    if time_based && ip.kind != Kind::Header && !html_only_static(&base_text, html) {
        for p in [";sleep 7;", "|sleep 7", "$(sleep 7)", "`sleep 7`", "&ping -n 8 127.0.0.1&"] {
            let r = build(req, ip, &format!("{v}{p}"));
            let Some((_, ms, _)) = send(state, task, r.clone()).await else { continue };
            if ms >= base_ms + 6000 {
                // Confirm: zero delay is fast, the delay repeats.
                let quick = build(req, ip, &format!("{v}{}", p.replace('7', "0").replace("-n 8", "-n 1")));
                let fast = send(state, task, quick).await.map(|(_, m, _)| m).unwrap_or(u64::MAX);
                if let Some((_, ms2, fid)) = send(state, task, r.clone()).await {
                    if fast < base_ms + 3000 && ms2 >= base_ms + 6000 {
                        report("cmd_injection", format!("Appending {p} to the {where_} delayed the response by about 7 seconds ({ms} ms and {ms2} ms against a {base_ms} ms baseline), and a 0-second delay did not."), vec![p.into()], fid, &r.url);
                        break;
                    }
                }
            }
        }
    }
}

/// Skip slow time-based checks for obviously static content.
fn html_only_static(_t: &str, _html: bool) -> bool {
    false
}

// ---------------------------------------------------------------------------
// Live audit from Proxy
// ---------------------------------------------------------------------------

static LIVE: OnceLock<tokio::sync::mpsc::UnboundedSender<ReqMsg>> = OnceLock::new();

/// Queue a proxied request for the "Live audit from Proxy" task.
pub fn live_submit(state: &Arc<AppState>, req: ReqMsg) {
    let tx = LIVE.get_or_init(|| {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ReqMsg>();
        let st = state.clone();
        tokio::spawn(async move {
            let id = st.next_misc.fetch_add(1, Ordering::Relaxed);
            let (control, _) = watch::channel("running".to_string());
            let task = Arc::new(ScanTask {
                id, name: "Live audit from Proxy".into(), kind: "live".into(), created: now_ms(), control,
                requests: AtomicUsize::new(0), locations: AtomicUsize::new(0), items_total: AtomicUsize::new(0),
                items_done: AtomicUsize::new(0), issues: AtomicUsize::new(0), errors: AtomicUsize::new(0),
                phase: Mutex::new("waiting for in-scope traffic".into()), log: Mutex::new(Vec::new()), items: Mutex::new(Vec::new()), issue_ids: Mutex::new(Vec::new()),
            });
            st.scans.lock().unwrap().insert(id, task.clone());
            emit(&st, &task);
            let mut seen = HashSet::new();
            let sem = Arc::new(Semaphore::new(2));
            while let Some(req) = rx.recv().await {
                if !seen.insert(item_key(&req)) || task.status() == "stopped" {
                    continue;
                }
                task.items_total.fetch_add(1, Ordering::Relaxed);
                *task.phase.lock().unwrap() = "auditing".into();
                emit(&st, &task);
                let permit = sem.clone().acquire_owned().await.unwrap();
                let (st2, tk) = (st.clone(), task.clone());
                tokio::spawn(async move {
                    let _p = permit;
                    audit_item(&st2, &tk, req, false).await;
                    tk.items_done.fetch_add(1, Ordering::Relaxed);
                    if tk.items_done.load(Ordering::Relaxed) == tk.items_total.load(Ordering::Relaxed) {
                        *tk.phase.lock().unwrap() = "waiting for in-scope traffic".into();
                    }
                    emit(&st2, &tk);
                });
            }
        });
        tx
    });
    let _ = tx.send(req);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(url: &str, body: &str, ct: &str) -> ReqMsg {
        let mut h = vec![("Host".into(), "a.test".into()), ("Cookie".into(), "s=1; t=2".into())];
        if !ct.is_empty() { h.push(("Content-Type".into(), ct.into())); }
        ReqMsg { method: "POST".into(), url: url.into(), headers: h, body: Bytes::from(body.to_string()) }
    }

    #[test]
    fn insertion_points_and_build() {
        let r = req("https://a.test/x?id=5&q=hi", "user=bob&pw=1", "application/x-www-form-urlencoded");
        let ps = points(&r);
        let names: Vec<String> = ps.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, ["id", "q", "user", "pw", "s", "t"]);
        let b = build(&r, &ps[0], "5'<x>");
        assert_eq!(b.url, "https://a.test/x?id=5%27%3Cx%3E&q=hi");
        let b = build(&r, &ps[2], &format!("bob{CRLF_MARK}X: 1"));
        assert_eq!(&b.body[..], b"user=bob%0d%0aX%3A+1&pw=1");
        let b = build(&r, &ps[5], "a;b");
        assert_eq!(header(&b.headers, "cookie"), Some("s=1; t=a%3Bb"));
        let j = req("https://a.test/j", r#"{"name":"x","n":3,"o":{}}"#, "application/json");
        let jp = points(&j);
        assert_eq!(jp.iter().filter(|p| p.kind == Kind::Json).count(), 2);
        let name_ip = jp.iter().find(|p| p.name == "name").unwrap();
        let b = build(&j, name_ip, "y\"");
        assert!(String::from_utf8_lossy(&b.body).contains(r#""name":"y\"""#));
    }

    #[test]
    fn finds_forms() {
        let resp = RespMsg { status: 200, headers: vec![("Content-Type".into(), "text/html".into())],
            body: Bytes::from(r#"<form action="/login" method="post"><input name="u"><input type="password" name="p"><input type=submit value=Go></form><form action='search'><input name=q value="a&amp;b"></form>"#) };
        let f = forms("https://a.test/dir/page", &resp);
        assert_eq!(f[0].0, "POST");
        assert_eq!(f[0].1, "https://a.test/login");
        assert_eq!(f[0].2.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["u", "p"]);
        assert_eq!(f[1].1, "https://a.test/dir/search");
        assert_eq!(f[1].2[0].1, "a&b");
    }
}
