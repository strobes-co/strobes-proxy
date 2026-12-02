//! The UI server: the embedded single-page UI plus the JSON/SSE API it uses.

use std::{convert::Infallible, path::PathBuf, sync::Arc, time::Instant};

use axum::{
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        Html, IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use base64::Engine;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio_stream::{wrappers::BroadcastStream, Stream, StreamExt};

use crate::{
    fuzzer,
    proxy::send_upstream,
    state::{
        header as find_header, parse_raw_request, parse_raw_response, set_header, AppState, Compiled, Flow,
        MatchRule, Message, MsgJson, ReqMsg, RespMsg, Settings,
    },
};

type S = State<Arc<AppState>>;

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, msg.into()).into_response()
}

fn ok() -> Json<Value> {
    Json(json!({"ok": true}))
}

pub fn router(state: Arc<AppState>) -> Router {
    let loopback_only = state.ui_addr.ip().is_loopback();
    Router::new()
        .route("/", get(index))
        .route("/ui/{file}", get(ui_file))
        .route("/ca.pem", get(ca_pem))
        .route("/ca.cer", get(ca_der))
        .route("/api/info", get(info))
        .route("/api/flows", get(list_flows).delete(clear_flows))
        .route("/api/flows/annotate", post(annotate))
        .route("/api/flows/delete", post(delete_flows))
        .route("/api/flows/{id}", get(get_flow))
        .route("/api/search", post(search))
        .route("/api/settings", get(get_settings).post(set_settings))
        .route("/api/pending", get(list_pending))
        .route("/api/pending/forward_all", post(forward_all))
        .route("/api/pending/{pid}/forward", post(forward))
        .route("/api/pending/{pid}/drop", post(drop_pending))
        .route("/api/replay", post(replay))
        .route("/api/ws", get(ws_list).delete(ws_clear))
        .route("/api/ws/{id}", get(ws_detail))
        .route("/api/log", get(log_list).delete(log_clear))
        .route("/api/discovered", get(discovered))
        .route("/api/organizer", get(org_list).post(org_add))
        .route("/api/organizer/update", post(org_update))
        .route("/api/organizer/delete", post(org_delete))
        .route("/api/organizer/{id}", get(org_detail))
        .route("/api/ui/{key}", get(ui_get).put(ui_put))
        .route("/api/attacks", get(attack_list).post(attack_start))
        .route("/api/attacks/{id}", get(attack_get).delete(attack_delete))
        .route("/api/attacks/{id}/{action}", post(attack_control))
        .route("/api/match_replace/test", post(mr_test))
        .route("/api/export/har", get(export_har))
        .route("/api/import/har", post(import_har))
        .route("/api/project", get(project_info))
        .route("/api/project/save_as", post(project_save_as))
        .route("/api/project/open", post(project_open))
        .route("/api/browser", post(open_browser))
        .route("/api/quit", post(quit_app))
        .route("/api/events", get(events))
        .merge(router_extra())
        .layer(DefaultBodyLimit::max(256 * 1024 * 1024))
        .layer(middleware::from_fn(move |req: Request, next: Next| async move {
            let key_ok = API_KEY.get().is_some_and(|k| {
                req.headers().get("x-api-key").and_then(|v| v.to_str().ok()).is_some_and(|v| constant_eq(v.as_bytes(), k.as_bytes()))
            });
            // With an API key configured, non-local clients must present it.
            if !key_ok && API_KEY.get().is_some() && !request_is_local(&req) {
                return (StatusCode::UNAUTHORIZED, "missing or wrong X-API-Key").into_response();
            }
            if !key_ok && loopback_only && !request_is_local(&req) {
                return (StatusCode::FORBIDDEN, "forbidden: non-local Host or Origin").into_response();
            }
            next.run(req).await
        }))
        .with_state(state)
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn is_local_authority(authority: &str) -> bool {
    let host = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Guard against DNS rebinding and cross-site requests: when the UI is bound
/// to loopback, a web page on another origin must not be able to drive it.
fn request_is_local(req: &Request) -> bool {
    let header_str = |name| req.headers().get(name).and_then(|v: &header::HeaderValue| v.to_str().ok());
    if !header_str(header::HOST).is_some_and(is_local_authority) {
        return false;
    }
    match header_str(header::ORIGIN) {
        Some(origin) => origin
            .split_once("://")
            .is_some_and(|(_, authority)| is_local_authority(authority)),
        // Browsers always send Origin on cross-site state-changing requests.
        None => true,
    }
}

// ---- static UI ------------------------------------------------------------

async fn index() -> Response {
    ([(header::CACHE_CONTROL, "no-cache")], Html(include_str!("ui/index.html"))).into_response()
}

async fn ui_file(Path(file): Path<String>) -> Response {
    let (body, ct) = match file.as_str() {
        "app.css" => (include_str!("ui/app.css"), "text/css; charset=utf-8"),
        "core.js" => (include_str!("ui/core.js"), "text/javascript; charset=utf-8"),
        "proxy.js" => (include_str!("ui/proxy.js"), "text/javascript; charset=utf-8"),
        "target.js" => (include_str!("ui/target.js"), "text/javascript; charset=utf-8"),
        "replay.js" => (include_str!("ui/replay.js"), "text/javascript; charset=utf-8"),
        "fuzzer.js" => (include_str!("ui/fuzzer.js"), "text/javascript; charset=utf-8"),
        "tools.js" => (include_str!("ui/tools.js"), "text/javascript; charset=utf-8"),
        "settings.js" => (include_str!("ui/settings.js"), "text/javascript; charset=utf-8"),
        "main.js" => (include_str!("ui/main.js"), "text/javascript; charset=utf-8"),
        "engage.js" => (include_str!("ui/engage.js"), "text/javascript; charset=utf-8"),
        "tokens.js" => (include_str!("ui/tokens.js"), "text/javascript; charset=utf-8"),
        "scanui.js" => (include_str!("ui/scanui.js"), "text/javascript; charset=utf-8"),
        "ext.js" => (include_str!("ui/ext.js"), "text/javascript; charset=utf-8"),
        _ => return err(StatusCode::NOT_FOUND, "not found"),
    };
    ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

async fn ca_pem(State(s): S) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"strobes-proxy-ca.pem\""),
        ],
        s.ca.ca_pem.clone(),
    )
        .into_response()
}

async fn ca_der(State(s): S) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/pkix-cert"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"strobes-proxy-ca.cer\""),
        ],
        s.ca.ca_der(),
    )
        .into_response()
}

fn instance_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| format!("{:x}-{:x}", crate::state::now_ms(), std::process::id()))
}

async fn info(State(s): S) -> Json<Value> {
    Json(json!({
        "proxy_addr": s.proxy_addr.to_string(),
        "ui_addr": s.ui_addr.to_string(),
        "ca_path": s.ca.ca_path.display().to_string(),
        "data_dir": s.data_dir.display().to_string(),
        "project": s.project_path().map(|p| p.display().to_string()),
        "browser": find_browser().map(|p| p.display().to_string()),
        "leaf_spki_sha256": s.ca.leaf_spki_sha256(),
        "listeners": *s.listener_status.lock().unwrap(),
        "version": env!("CARGO_PKG_VERSION"),
        // Changes on every start, so open pages can tell the server restarted.
        "instance": instance_id(),
    }))
}

// ---- flows ----------------------------------------------------------------

async fn list_flows(State(s): S) -> Json<Value> {
    Json(Value::Array(s.flow_summaries()))
}

async fn clear_flows(State(s): S) -> Json<Value> {
    s.clear_flows();
    ok()
}

async fn get_flow(State(s): S, Path(id): Path<u64>) -> Response {
    match s.flow_detail(id) {
        Some(v) => Json(v).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such flow (it may have been evicted from history)"),
    }
}

#[derive(Deserialize)]
struct Annotate {
    ids: Vec<u64>,
    highlight: Option<String>,
    note: Option<String>,
}

async fn annotate(State(s): S, Json(a): Json<Annotate>) -> Json<Value> {
    s.annotate(&a.ids, a.highlight, a.note);
    ok()
}

#[derive(Deserialize)]
struct Ids {
    ids: Vec<u64>,
}

async fn delete_flows(State(s): S, Json(a): Json<Ids>) -> Json<Value> {
    s.delete_flows(&a.ids);
    ok()
}

#[derive(Deserialize)]
struct SearchReq {
    term: String,
    #[serde(default)]
    regex: bool,
    #[serde(default)]
    case: bool,
}

async fn search(State(s): S, Json(q): Json<SearchReq>) -> Response {
    if q.term.is_empty() {
        return Json(json!([])).into_response();
    }
    let st = s.clone();
    match tokio::task::spawn_blocking(move || st.search(&q.term, q.regex, q.case)).await {
        Ok(Ok(ids)) => Json(json!(ids)).into_response(),
        Ok(Err(e)) => err(StatusCode::BAD_REQUEST, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---- settings -------------------------------------------------------------

async fn get_settings(State(s): S) -> Json<Settings> {
    Json(s.settings())
}

async fn set_settings(State(s): S, Json(new): Json<Settings>) -> Response {
    let old = s.settings();
    let oob_changed = (old.oob_http_port, old.oob_dns_port) != (new.oob_http_port, new.oob_dns_port);
    let listeners_changed = old.extra_listeners != new.extra_listeners;
    match s.set_settings(new) {
        Ok(()) => {
            if oob_changed {
                crate::oob::restart(s.clone()).await;
            }
            if listeners_changed {
                crate::proxy::sync_listeners(s.clone()).await;
            }
            Json(s.settings()).into_response()
        }
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

// ---- interception ---------------------------------------------------------

async fn list_pending(State(s): S) -> Json<Value> {
    Json(Value::Array(s.pending_list()))
}

#[derive(Deserialize)]
struct ForwardQuery {
    #[serde(default)]
    intercept_response: Option<String>,
}

/// Forward a held message. An empty body forwards it unchanged; a JSON body
/// replaces it with the edited version.
async fn forward(State(s): S, Path(pid): Path<u64>, Query(q): Query<ForwardQuery>, body: Bytes) -> Response {
    let hold_response = q.intercept_response.is_some_and(|v| v == "1" || v == "true");
    let edited = if body.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        let Some(kind) = s.pending_kind(pid) else {
            return err(StatusCode::NOT_FOUND, "no such pending message");
        };
        let parsed: MsgJson = match serde_json::from_slice(&body) {
            Ok(m) => m,
            Err(e) => return err(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
        };
        let msg = match kind {
            "request" => parsed.into_request().map(Message::Request),
            "ws" => parsed.into_ws().map(Message::Ws),
            _ => parsed.into_response().map(Message::Response),
        };
        match msg {
            Ok(m) => Some(m),
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        }
    };
    if s.resolve(pid, edited, false, hold_response) {
        ok().into_response()
    } else {
        err(StatusCode::NOT_FOUND, "no such pending message")
    }
}

async fn drop_pending(State(s): S, Path(pid): Path<u64>) -> Response {
    if s.resolve(pid, None, true, false) {
        ok().into_response()
    } else {
        err(StatusCode::NOT_FOUND, "no such pending message")
    }
}

async fn forward_all(State(s): S) -> Json<Value> {
    s.forward_all(None);
    ok()
}

// ---- replay -----------------------------------------------------------------

#[derive(Deserialize)]
struct ReplayReq {
    #[serde(flatten)]
    msg: MsgJson,
    /// Force HTTP/1.1 for this request.
    #[serde(default)]
    http1: bool,
    /// never | same_host | always
    #[serde(default)]
    follow: String,
}

/// Send one request and record it as a flow. Returns the flow id and response.
async fn send_recorded(s: &Arc<AppState>, req: &ReqMsg) -> (u64, Option<RespMsg>) {
    send_recorded_v(s, req, false).await
}

async fn send_recorded_v(s: &Arc<AppState>, req: &ReqMsg, force_h1: bool) -> (u64, Option<RespMsg>) {
    let mut owned = req.clone();
    if s.settings().jar_replay {
        s.jar_apply(&mut owned);
    }
    crate::sessions::apply(s, "replay", &mut owned).await;
    let req = &owned;
    let flow_id = s.new_flow(req.clone(), "replay");
    let started = Instant::now();
    let result = crate::proxy::send_upstream_full(s, req, force_h1).await;
    let elapsed = started.elapsed().as_millis() as u64;
    match result {
        Ok(sent) => {
            let (resp, ip) = (sent.resp, sent.ip);
            let out = resp.clone();
            s.update_flow(flow_id, |f| {
                f.resp = Some(resp);
                f.ip = ip;
                f.version = sent.version;
                f.duration_ms = Some(elapsed);
                f.state = "done".into();
            });
            (flow_id, Some(out))
        }
        Err(e) => {
            let err = format!("{e:#}");
            s.update_flow(flow_id, |f| {
                f.error = Some(err);
                f.duration_ms = Some(elapsed);
                f.state = "error".into();
            });
            (flow_id, None)
        }
    }
}

/// Replay: send an arbitrary request (optionally following redirects).
async fn replay(State(s): S, Json(r): Json<ReplayReq>) -> Response {
    let mut req = match r.msg.into_request() {
        Ok(q) => q,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let mut hops = 0;
    let flow_id = loop {
        let (flow_id, resp) = send_recorded_v(&s, &req, r.http1).await;
        let Some(resp) = resp else { break flow_id };
        if r.follow.is_empty() || r.follow == "never" || hops >= 10 || !(300..400).contains(&resp.status) {
            break flow_id;
        }
        let Some(loc) = find_header(&resp.headers, "location") else { break flow_id };
        let Ok(cur) = reqwest::Url::parse(&req.url) else { break flow_id };
        let Ok(next) = cur.join(loc) else { break flow_id };
        if r.follow == "same_host" && next.host_str() != cur.host_str() {
            break flow_id;
        }
        let to_get = resp.status == 303 || (matches!(resp.status, 301 | 302) && req.method == "POST");
        if to_get {
            req.method = "GET".into();
            req.body = Bytes::new();
            req.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        }
        let authority = match next.port() {
            Some(p) => format!("{}:{p}", next.host_str().unwrap_or("")),
            None => next.host_str().unwrap_or("").to_string(),
        };
        // Like browsers, don't hand credentials to a different host.
        if next.host_str() != cur.host_str() || next.port_or_known_default() != cur.port_or_known_default() {
            req.headers.retain(|(k, _)| !["cookie", "authorization", "proxy-authorization"].iter().any(|h| k.eq_ignore_ascii_case(h)));
        }
        if to_get {
            req.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("transfer-encoding"));
        }
        set_header(&mut req.headers, "Host", &authority);
        req.url = next.to_string();
        hops += 1;
    };
    match s.flow_detail(flow_id) {
        Some(mut v) => {
            v["redirects"] = json!(hops);
            Json(v).into_response()
        }
        None => err(StatusCode::INTERNAL_SERVER_ERROR, "flow vanished"),
    }
}

// ---- websockets, log, discovery ---------------------------------------------

async fn ws_list(State(s): S) -> Json<Value> {
    Json(Value::Array(s.ws_list()))
}

async fn ws_clear(State(s): S) -> Json<Value> {
    s.clear_ws();
    ok()
}

async fn ws_detail(State(s): S, Path(id): Path<u64>) -> Response {
    match s.ws_detail(id) {
        Some(v) => Json(v).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such message"),
    }
}

async fn log_list(State(s): S) -> Json<Value> {
    Json(json!(s.log_entries()))
}

async fn log_clear(State(s): S) -> Json<Value> {
    s.clear_log();
    ok()
}

async fn discovered(State(s): S) -> Json<Value> {
    Json(json!(s.discovered()))
}

// ---- organizer --------------------------------------------------------------

#[derive(Deserialize)]
struct OrgAdd {
    #[serde(default)]
    flow_ids: Vec<u64>,
    request: Option<MsgJson>,
    response: Option<MsgJson>,
    #[serde(default)]
    tool: String,
    collection: Option<String>,
    status: Option<String>,
    note: Option<String>,
}

async fn org_list(State(s): S) -> Json<Value> {
    Json(Value::Array(s.organizer_list()))
}

async fn org_add(State(s): S, Json(a): Json<OrgAdd>) -> Response {
    let mut added = Vec::new();
    for f in s.flows_by_ids(&a.flow_ids) {
        let tool = match f.tag.as_str() {
            "replay" => "Replay",
            "fuzzer" => "Fuzzer",
            "import" => "Import",
            _ => "Proxy",
        };
        added.push(s.organize(tool, Some(f.id), f.req, f.resp));
    }
    if let Some(req) = a.request {
        let req = match req.into_request() {
            Ok(r) => r,
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        };
        let resp = match a.response.map(MsgJson::into_response).transpose() {
            Ok(r) => r,
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        };
        added.push(s.organize(if a.tool.is_empty() { "Replay" } else { &a.tool }, None, req, resp));
    }
    if a.collection.is_some() || a.status.is_some() || a.note.is_some() {
        s.organizer_update(&added, a.status, a.note, a.collection);
    }
    Json(json!({"ids": added})).into_response()
}

#[derive(Deserialize)]
struct OrgUpdate {
    ids: Vec<u64>,
    status: Option<String>,
    note: Option<String>,
    collection: Option<String>,
}

async fn org_update(State(s): S, Json(u): Json<OrgUpdate>) -> Json<Value> {
    s.organizer_update(&u.ids, u.status, u.note, u.collection);
    ok()
}

async fn org_delete(State(s): S, Json(a): Json<Ids>) -> Json<Value> {
    s.organizer_delete(&a.ids);
    ok()
}

async fn org_detail(State(s): S, Path(id): Path<u64>) -> Response {
    match s.organizer_detail(id) {
        Some(v) => Json(v).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such item"),
    }
}

// ---- UI store ---------------------------------------------------------------

async fn ui_get(State(s): S, Path(key): Path<String>) -> Json<Value> {
    Json(s.ui_get(&key))
}

async fn ui_put(State(s): S, Path(key): Path<String>, Json(v): Json<Value>) -> Json<Value> {
    s.ui_put(&key, v);
    ok()
}

// ---- fuzzer -----------------------------------------------------------------

async fn attack_list(State(s): S) -> Json<Value> {
    let attacks = s.attacks.lock().unwrap();
    Json(Value::Array(attacks.values().map(|a| a.summary()).collect()))
}

async fn attack_start(State(s): S, Json(spec): Json<fuzzer::AttackSpec>) -> Response {
    match fuzzer::start(s.clone(), spec) {
        Ok(id) => Json(json!({"id": id})).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

async fn attack_get(State(s): S, Path(id): Path<u64>) -> Response {
    let Some(a) = s.attacks.lock().unwrap().get(&id).cloned() else {
        return err(StatusCode::NOT_FOUND, "no such attack");
    };
    let results = a.results.lock().unwrap().clone();
    Json(json!({"attack": a.summary(), "results": results})).into_response()
}

async fn attack_control(State(s): S, Path((id, action)): Path<(u64, String)>) -> Response {
    let Some(a) = s.attacks.lock().unwrap().get(&id).cloned() else {
        return err(StatusCode::NOT_FOUND, "no such attack");
    };
    let to = match action.as_str() {
        "pause" => "paused",
        "resume" => "running",
        "stop" => "stopped",
        _ => return err(StatusCode::BAD_REQUEST, "action must be pause, resume or stop"),
    };
    if !a.control(to) {
        return err(StatusCode::CONFLICT, "the attack has already ended");
    }
    s.emit_volatile(json!({"type": "attack", "attack": a.summary()}));
    ok().into_response()
}

async fn attack_delete(State(s): S, Path(id): Path<u64>) -> Json<Value> {
    if let Some(a) = s.attacks.lock().unwrap().remove(&id) {
        a.control("stopped");
    }
    s.emit_volatile(json!({"type": "attack_deleted", "id": id}));
    ok()
}

// ---- match and replace test ---------------------------------------------------

#[derive(Deserialize)]
struct MrTest {
    kind: String,
    text: String,
    rules: Vec<MatchRule>,
}

async fn mr_test(Json(t): Json<MrTest>) -> Response {
    let settings = Settings { match_replace: t.rules, ..Settings::default() };
    let c = match Compiled::new(&settings) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let out = if t.kind == "response" {
        match parse_raw_response(&t.text) {
            Ok(r) => c.rewrite_response(&r).to_raw(),
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        }
    } else {
        match parse_raw_request(&t.text, "http://example.com") {
            Ok(r) => c.rewrite_request(&r).unwrap_or(r).to_raw(),
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        }
    };
    Json(json!({"text": out.replace("\r\n", "\n")})).into_response()
}

// ---- HAR --------------------------------------------------------------------

#[derive(Deserialize)]
struct HarQuery {
    #[serde(default)]
    ids: String,
}

fn har_headers(h: &[(String, String)]) -> Value {
    Value::Array(h.iter().map(|(k, v)| json!({"name": k, "value": v})).collect())
}

fn har_entry(f: &Flow) -> Value {
    let started = OffsetDateTime::from_unix_timestamp_nanos(f.ts_ms as i128 * 1_000_000)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default();
    let mime = |h: &[(String, String)]| find_header(h, "content-type").unwrap_or("").to_string();
    let body_text = |b: &Bytes| match std::str::from_utf8(b) {
        Ok(t) => (t.to_string(), None),
        Err(_) => (base64::engine::general_purpose::STANDARD.encode(b), Some("base64")),
    };
    let query: Vec<Value> = reqwest::Url::parse(&f.req.url)
        .map(|u| u.query_pairs().map(|(k, v)| json!({"name": k, "value": v})).collect())
        .unwrap_or_default();
    let mut request = json!({
        "method": f.req.method,
        "url": f.req.url,
        "httpVersion": "HTTP/1.1",
        "headers": har_headers(&f.req.headers),
        "queryString": query,
        "cookies": [],
        "headersSize": -1,
        "bodySize": f.req.body.len(),
    });
    if !f.req.body.is_empty() {
        let (text, _) = body_text(&f.req.body);
        request["postData"] = json!({"mimeType": mime(&f.req.headers), "text": text});
    }
    let response = match &f.resp {
        Some(r) => {
            let (text, encoding) = body_text(&r.body);
            let mut content = json!({"size": r.body.len(), "mimeType": mime(&r.headers), "text": text});
            if let Some(e) = encoding {
                content["encoding"] = json!(e);
            }
            json!({
                "status": r.status,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "headers": har_headers(&r.headers),
                "cookies": [],
                "content": content,
                "redirectURL": find_header(&r.headers, "location").unwrap_or(""),
                "headersSize": -1,
                "bodySize": r.body.len(),
            })
        }
        None => json!({
            "status": 0, "statusText": "", "httpVersion": "HTTP/1.1", "headers": [], "cookies": [],
            "content": {"size": 0, "mimeType": ""}, "redirectURL": "", "headersSize": -1, "bodySize": -1,
            "_error": f.error,
        }),
    };
    let time = f.duration_ms.unwrap_or(0);
    let mut entry = json!({
        "startedDateTime": started,
        "time": time,
        "request": request,
        "response": response,
        "cache": {},
        "timings": {"send": 0, "wait": time, "receive": 0},
    });
    if let Some(ip) = &f.ip {
        entry["serverIPAddress"] = json!(ip);
    }
    if !f.note.is_empty() {
        entry["comment"] = json!(f.note);
    }
    entry
}

async fn export_har(State(s): S, Query(q): Query<HarQuery>) -> Response {
    let ids: Vec<u64> = q.ids.split(',').filter_map(|x| x.trim().parse().ok()).collect();
    let flows = if ids.is_empty() { s.all_flows() } else { s.flows_by_ids(&ids) };
    let har = json!({
        "log": {
            "version": "1.2",
            "creator": {"name": "Strobes Proxy", "version": env!("CARGO_PKG_VERSION")},
            "entries": flows.iter().map(har_entry).collect::<Vec<_>>(),
        }
    });
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"strobes-proxy.har\""),
        ],
        har.to_string(),
    )
        .into_response()
}

fn har_to_flow(e: &Value) -> Option<(ReqMsg, Option<RespMsg>, u64, Option<u64>, Option<String>)> {
    let hdrs = |v: &Value| -> Vec<(String, String)> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|h| Some((h["name"].as_str()?.to_string(), h["value"].as_str().unwrap_or("").to_string())))
                    // HTTP/2 pseudo-headers are not real header lines.
                    .filter(|(k, _)| !k.starts_with(':'))
                    .collect()
            })
            .unwrap_or_default()
    };
    let rq = &e["request"];
    let url = rq["url"].as_str()?.to_string();
    let mut headers = hdrs(&rq["headers"]);
    if find_header(&headers, "host").is_none() {
        if let Ok(u) = reqwest::Url::parse(&url) {
            headers.insert(0, ("Host".into(), u.host_str().unwrap_or("").to_string()));
        }
    }
    let req = ReqMsg {
        method: rq["method"].as_str().unwrap_or("GET").to_string(),
        url,
        headers,
        body: Bytes::from(rq["postData"]["text"].as_str().unwrap_or("").to_string()),
    };
    let rs = &e["response"];
    let status = rs["status"].as_u64().unwrap_or(0) as u16;
    let resp = (status > 0).then(|| {
        let text = rs["content"]["text"].as_str().unwrap_or("");
        let body = if rs["content"]["encoding"].as_str() == Some("base64") {
            base64::engine::general_purpose::STANDARD.decode(text).unwrap_or_default()
        } else {
            text.as_bytes().to_vec()
        };
        let mut headers = hdrs(&rs["headers"]);
        // Bodies in a HAR are already decoded.
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
        RespMsg { status, headers, body: Bytes::from(body) }
    });
    let ts = e["startedDateTime"]
        .as_str()
        .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
        .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as u64)
        .unwrap_or_else(crate::state::now_ms);
    let time = e["time"].as_f64().map(|t| t.max(0.0) as u64);
    let error = rs["_error"].as_str().map(str::to_string).or_else(|| resp.is_none().then(|| "No response recorded in the HAR file".to_string()));
    Some((req, resp, ts, time, error))
}

async fn import_har(State(s): S, body: Bytes) -> Response {
    let v: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("not a HAR file: {e}")),
    };
    let Some(entries) = v["log"]["entries"].as_array() else {
        return err(StatusCode::BAD_REQUEST, "not a HAR file: missing log.entries");
    };
    let items: Vec<_> = entries.iter().filter_map(har_to_flow).collect();
    let n = s.import_flows(items);
    s.log("info", "Import", format!("Imported {n} items from HAR"));
    Json(json!({"imported": n})).into_response()
}

// ---- project ----------------------------------------------------------------

#[derive(Deserialize)]
struct PathReq {
    path: String,
}

fn expand(p: &str) -> PathBuf {
    let p = p.trim();
    match (p.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(p),
    }
}

/// Quit Strobes Proxy (saves the project first). Local requests only, like
/// the rest of the UI API.
async fn quit_app(State(s): S) -> Json<Value> {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        crate::shutdown(&s);
    });
    ok()
}

async fn project_info(State(s): S) -> Json<Value> {
    Json(json!({"path": s.project_path().map(|p| p.display().to_string())}))
}

async fn project_save_as(State(s): S, Json(p): Json<PathReq>) -> Response {
    if p.path.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "enter a file path");
    }
    let path = expand(&p.path);
    let st = s.clone();
    match tokio::task::spawn_blocking(move || st.save_project_as(path)).await {
        Ok(Ok(())) => Json(json!({"path": s.project_path().map(|p| p.display().to_string())})).into_response(),
        Ok(Err(e)) => err(StatusCode::BAD_REQUEST, format!("{e:#}")),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn project_open(State(s): S, Json(p): Json<PathReq>) -> Response {
    let path = expand(&p.path);
    let st = s.clone();
    match tokio::task::spawn_blocking(move || st.open_project(path)).await {
        Ok(Ok(())) => Json(json!({"path": s.project_path().map(|p| p.display().to_string())})).into_response(),
        Ok(Err(e)) => err(StatusCode::BAD_REQUEST, format!("{e:#}")),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---- embedded browser -------------------------------------------------------

fn find_browser() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if cfg!(target_os = "macos") {
        for app in [
            "Google Chrome.app/Contents/MacOS/Google Chrome",
            "Chromium.app/Contents/MacOS/Chromium",
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "Brave Browser.app/Contents/MacOS/Brave Browser",
        ] {
            candidates.push(PathBuf::from("/Applications").join(app));
            if let Some(home) = std::env::var_os("HOME") {
                candidates.push(PathBuf::from(home).join("Applications").join(app));
            }
        }
    } else if cfg!(windows) {
        for base in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(b) = std::env::var_os(base) {
                candidates.push(PathBuf::from(&b).join("Google/Chrome/Application/chrome.exe"));
                candidates.push(PathBuf::from(&b).join("Microsoft/Edge/Application/msedge.exe"));
            }
        }
    } else if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"] {
                candidates.push(dir.join(name));
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Launch Chromium with its own profile, pointed at the proxy and trusting
/// our leaf certificates (by SPKI pin), so no CA installation is needed.
async fn open_browser(State(s): S, body: Bytes) -> Response {
    // Optional {"url": "..."} to open instead of the start page.
    let start_url = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v["url"].as_str().map(str::to_string))
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .unwrap_or_else(|| format!("http://{}/", crate::proxy::MAGIC_HOST));
    let Some(bin) = find_browser() else {
        return err(StatusCode::NOT_FOUND, "Chrome, Chromium, Edge or Brave was not found on this machine");
    };
    let mut proxy = s.proxy_addr;
    if proxy.ip().is_unspecified() {
        proxy.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    let profile = s.data_dir.join("browser-profile");
    let ext_dir = s.data_dir.join("browser-extension");
    let with_ext = crate::dom::write_extension(&ext_dir, &crate::dom::canary(&s)).is_ok();
    let mut cmd = std::process::Command::new(&bin);
    if with_ext {
        // Google Chrome needs the feature switch for --load-extension (Chromium doesn't).
        cmd.arg(format!("--load-extension={}", ext_dir.display())).arg("--disable-features=DisableLoadExtensionCommandLineSwitch");
    }
    let result = cmd
        .arg(format!("--proxy-server=http://{proxy}"))
        .arg("--proxy-bypass-list=<-loopback>")
        .arg(format!("--ignore-certificate-errors-spki-list={}", s.ca.leaf_spki_sha256()))
        // Hides Chrome's "unsupported command-line flag" bar for the flag above.
        .arg("--test-type")
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-quic")
        .arg(&start_url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    match result {
        Ok(_) => {
            s.log("info", "Browser", format!("Opened {} with the proxy", bin.display()));
            Json(json!({"ok": true, "browser": bin.display().to_string()})).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("could not start {}: {e}", bin.display())),
    }
}

// ---- events -----------------------------------------------------------------

async fn events(State(s): S) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = BroadcastStream::new(s.events.subscribe()).map(|item| {
        // A lagging subscriber missed events; tell it to reload everything.
        let data = item.unwrap_or_else(|_| r#"{"type":"resync"}"#.to_string());
        Ok(Event::default().data(data))
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

// ============================================================================
// Batch 2: issues, report, cookie jar, grouped Replay sends, CSRF PoCs, tokens
// ============================================================================

pub fn router_extra() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/issues", get(issues_list))
        .route("/api/issues/update", post(issues_update))
        .route("/api/issues/delete", post(issues_delete))
        .route("/api/issues/report", get(issues_report))
        .route("/api/issue_types", get(issue_types))
        .route("/api/jar", get(jar_get).put(jar_put))
        .route("/api/replay/group", post(replay_group))
        .route("/api/poc", post(poc_create))
        .route("/api/tokens/capture", post(tokens_start))
        .route("/api/tokens/{id}", get(tokens_get))
        .route("/api/tokens/{id}/stop", post(tokens_stop))
        .route("/api/scans", get(scans_list).post(scans_start))
        .route("/api/scans/{id}", get(scans_get).delete(scans_delete))
        .route("/api/scans/{id}/{action}", post(scans_control))
        .route("/api/oob", get(oob_get).delete(oob_clear))
        .route("/api/oob/payload", post(oob_payload))
        .route("/api/macros", post(macro_create))
        .route("/api/macros/{id}/test", post(macro_test))
        .route("/api/session/trace", get(session_trace))
        .route("/api/compare", post(compare_sitemaps))
        .route("/api/issues/add", post(issue_add))
        .route("/api/import/requests", post(import_requests))
        .route("/api/project/recent", get(project_recent))
        .route("/api/v1/scan", post(v1_scan))
        .route("/api/v1/scan/{id}", get(v1_scan_status))
        .route("/api/v1/issues", get(v1_issues))
        .route("/api/wsr/connect", post(wsr_connect))
        .route("/api/dom", get(dom_get).delete(dom_clear))
        .route("/api/dom/extension", post(dom_extension))
        .route("/api/ai", get(ai_info))
        .route("/api/ai/catalog", get(ai_catalog))
        .route("/api/ai/login", post(ai_login))
        .route("/api/ai/explain", post(ai_explain))
        .route("/api/ai/task", post(ai_task_start))
        .route("/api/ai/task/{id}", get(ai_task_get))
        .route("/api/ai/task/{id}/stop", post(ai_task_stop))
        .route("/api/wsr/{id}", get(wsr_get))
        .route("/api/wsr/{id}/send", post(wsr_send))
        .route("/api/wsr/{id}/close", post(wsr_close))
}

async fn dom_get(State(s): S) -> Json<Value> {
    Json(json!({"canary": crate::dom::canary(&s), "events": *s.dom.0.lock().unwrap()}))
}

/// Write the DOM-testing extension to the data directory (for "Load
/// unpacked" in another Chromium) and return its folder.
async fn dom_extension(State(s): S) -> Response {
    let dir = s.data_dir.join("browser-extension");
    match crate::dom::write_extension(&dir, &crate::dom::canary(&s)) {
        Ok(()) => Json(json!({"path": dir.display().to_string()})).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn ai_info(State(s): S) -> Json<Value> {
    let tasks: Vec<Value> = s.ai_tasks.0.lock().unwrap().values().map(|t| t.summary()).collect();
    let set = s.settings();
    let p = crate::ai::resolve(&set.strobes_profile);
    Json(json!({
        "provider": "strobes",
        "configured": p.complete(),
        "strobes": p.public(),
        "profiles": crate::ai::profile_names(),
        "config_path": crate::ai::config_path().display().to_string(),
        "workspace": if set.ai_workspace.is_empty() { p.workspace_id.clone() } else { Some(set.ai_workspace.clone()) },
        "login": *s.strobes_login.state.lock().unwrap(),
        "tasks": tasks,
    }))
}

async fn ai_catalog(State(s): S) -> Response {
    let api = match crate::ai::Strobes::new(&s) {
        Ok(a) => a,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    let (ws, ag) = tokio::join!(api.workspaces(), api.agents());
    match (ws, ag) {
        (Ok(ws), Ok(ag)) => Json(json!({"workspaces": ws, "agents": ag})).into_response(),
        (Err(e), _) | (_, Err(e)) => err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct LoginReq {
    #[serde(default)]
    url: String,
    #[serde(default)]
    profile: String,
    #[serde(default)]
    insecure: bool,
}

async fn ai_login(State(s): S, Json(r): Json<LoginReq>) -> Response {
    let profile = if r.profile.trim().is_empty() { "default".to_string() } else { r.profile.trim().to_string() };
    match crate::ai::start_login(s.clone(), r.url, profile, !r.insecure).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct AiExplain {
    text: String,
    #[serde(default)]
    context: String,
}

async fn ai_explain(State(s): S, Json(r): Json<AiExplain>) -> Response {
    if r.text.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "nothing to explain");
    }
    match crate::ai::explain(&s, &r.text, &r.context).await {
        Ok(t) => Json(json!({"text": t})).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct AiTaskReq {
    goal: String,
    request: MsgJson,
    #[serde(default)]
    response_text: Option<String>,
    #[serde(default)]
    agent: Option<String>,
}

async fn ai_task_start(State(s): S, Json(r): Json<AiTaskReq>) -> Response {
    if r.goal.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "describe the goal");
    }
    let req = match r.request.into_request() {
        Ok(q) => q,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    match crate::ai::start_task(s.clone(), r.goal.trim().to_string(), r.agent, req, r.response_text) {
        Ok(id) => Json(json!({"id": id})).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

async fn ai_task_get(State(s): S, Path(id): Path<u64>) -> Response {
    match s.ai_tasks.0.lock().unwrap().get(&id) {
        Some(t) => Json(json!({"task": t.summary(), "steps": *t.steps.lock().unwrap()})).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such task"),
    }
}

async fn ai_task_stop(State(s): S, Path(id): Path<u64>) -> Json<Value> {
    if let Some(t) = s.ai_tasks.0.lock().unwrap().get(&id) {
        t.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    ok()
}

async fn dom_clear(State(s): S) -> Json<Value> {
    s.dom.0.lock().unwrap().clear();
    ok()
}

#[derive(Deserialize)]
struct WsrConnect {
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
}

async fn wsr_connect(State(s): S, Json(c): Json<WsrConnect>) -> Response {
    match crate::wsreplay::connect(s.clone(), &c.url, c.headers).await {
        Ok(sess) => Json(sess.summary()).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

fn wsr_session(s: &AppState, id: u64) -> Option<Arc<crate::wsreplay::Session>> {
    s.ws_sessions.0.lock().unwrap().get(&id).cloned()
}

async fn wsr_get(State(s): S, Path(id): Path<u64>) -> Response {
    match wsr_session(&s, id) {
        Some(x) => Json(json!({"session": x.summary(), "messages": *x.messages.lock().unwrap()})).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such session"),
    }
}

#[derive(Deserialize)]
struct WsrSend {
    text: Option<String>,
    b64: Option<String>,
}

async fn wsr_send(State(s): S, Path(id): Path<u64>, Json(m): Json<WsrSend>) -> Response {
    let Some(x) = wsr_session(&s, id) else { return err(StatusCode::NOT_FOUND, "no such session") };
    match crate::wsreplay::send(&x, m.text, m.b64) {
        Ok(()) => ok().into_response(),
        Err(e) => err(StatusCode::CONFLICT, e.to_string()),
    }
}

async fn wsr_close(State(s): S, Path(id): Path<u64>) -> Json<Value> {
    if let Some(x) = wsr_session(&s, id) {
        crate::wsreplay::close(&x);
    }
    ok()
}

/// Set from --api-key: lets clients on other hosts use the API with X-API-Key.
pub static API_KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[derive(Deserialize)]
struct IssueAdd {
    name: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    confidence: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    background: String,
    #[serde(default)]
    remediation: String,
    url: String,
    #[serde(default)]
    flow_id: Option<u64>,
    #[serde(default)]
    evidence: Vec<String>,
}

async fn issue_add(State(s): S, Json(i): Json<IssueAdd>) -> Response {
    if i.name.trim().is_empty() || reqwest::Url::parse(&i.url).is_err() {
        return err(StatusCode::BAD_REQUEST, "an issue needs a name and an absolute URL");
    }
    let id = s.add_custom_issue(i.name.trim(), &i.severity, &i.confidence, &i.detail, &i.background, &i.remediation, &i.url, i.flow_id, i.evidence);
    Json(json!({"id": id, "duplicate": id.is_none()})).into_response()
}

#[derive(Deserialize)]
struct ImportReqs {
    requests: Vec<MsgJson>,
}

/// Add requests (for example generated from an API definition) to the
/// history without sending them; returns their flow ids.
async fn import_requests(State(s): S, Json(r): Json<ImportReqs>) -> Response {
    let mut ids = Vec::new();
    for m in r.requests.into_iter().take(5000) {
        match m.into_request() {
            Ok(req) => {
                let id = s.new_flow(req, "import");
                s.update_flow(id, |f| f.state = "imported".into());
                ids.push(id);
            }
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        }
    }
    Json(json!({"ids": ids})).into_response()
}

async fn project_recent(State(s): S) -> Json<Value> {
    Json(Value::Array(s.recent_projects()))
}

// ---- REST API v1 (for CI and scripts) --------------------------------------------

async fn v1_scan(State(s): S, Json(spec): Json<crate::audit::ScanSpec>) -> Response {
    match crate::audit::start(s.clone(), spec) {
        Ok(id) => (StatusCode::CREATED, Json(json!({"task_id": id}))).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

async fn v1_scan_status(State(s): S, Path(id): Path<u64>) -> Response {
    let Some(t) = s.scans.lock().unwrap().get(&id).cloned() else { return err(StatusCode::NOT_FOUND, "no such scan") };
    let ids = t.issue_ids.lock().unwrap().clone();
    let issues: Vec<Value> = if ids.is_empty() {
        Vec::new()
    } else {
        s.issues_by_ids(&ids).into_iter().map(|i| json!({
            "id": i.id, "name": i.name, "severity": i.severity, "confidence": i.confidence, "url": i.url, "detail": i.detail,
        })).collect()
    };
    Json(json!({"task": t.summary(), "issues": issues})).into_response()
}

async fn v1_issues(State(s): S) -> Json<Value> {
    Json(Value::Array(s.issue_list()))
}

// ---- active scans ------------------------------------------------------------

async fn scans_list(State(s): S) -> Json<Value> {
    Json(Value::Array(s.scans.lock().unwrap().values().map(|t| t.summary()).collect()))
}

async fn scans_start(State(s): S, Json(spec): Json<crate::audit::ScanSpec>) -> Response {
    match crate::audit::start(s.clone(), spec) {
        Ok(id) => Json(json!({"id": id})).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

async fn scans_get(State(s): S, Path(id): Path<u64>) -> Response {
    let Some(t) = s.scans.lock().unwrap().get(&id).cloned() else { return err(StatusCode::NOT_FOUND, "no such scan") };
    let log: Vec<Value> = t.log.lock().unwrap().iter().map(|(ts, m)| json!({"ts": ts, "message": m})).collect();
    let items = t.items.lock().unwrap().clone();
    Json(json!({"scan": t.summary(), "log": log, "items": items})).into_response()
}

async fn scans_control(State(s): S, Path((id, action)): Path<(u64, String)>) -> Response {
    let Some(t) = s.scans.lock().unwrap().get(&id).cloned() else { return err(StatusCode::NOT_FOUND, "no such scan") };
    let to = match action.as_str() { "pause" => "paused", "resume" => "running", "stop" => "stopped", _ => return err(StatusCode::BAD_REQUEST, "action must be pause, resume or stop") };
    if !t.control(to) {
        return err(StatusCode::CONFLICT, "the scan has already ended");
    }
    s.emit_volatile(json!({"type": "scan", "scan": t.summary()}));
    ok().into_response()
}

async fn scans_delete(State(s): S, Path(id): Path<u64>) -> Json<Value> {
    if let Some(t) = s.scans.lock().unwrap().remove(&id) {
        t.control("stopped");
    }
    s.emit_volatile(json!({"type": "scan_deleted", "id": id}));
    ok()
}

// ---- OOB -------------------------------------------------------------------

async fn oob_get(State(s): S) -> Json<Value> {
    Json(json!({"status": s.oob.summary(), "interactions": *s.oob.interactions.lock().unwrap()}))
}

async fn oob_clear(State(s): S) -> Json<Value> {
    s.oob.interactions.lock().unwrap().clear();
    s.emit_volatile(json!({"type": "oob_clear"}));
    ok()
}

#[derive(Deserialize)]
struct OobReq {
    #[serde(default)]
    count: usize,
    #[serde(default)]
    owner: String,
}

async fn oob_payload(State(s): S, Json(r): Json<OobReq>) -> Response {
    let mut out = Vec::new();
    for _ in 0..r.count.clamp(1, 10_000) {
        let ctx = crate::oob::TokenCtx { owner: if r.owner.is_empty() { "client".into() } else { r.owner.clone() }, flow_id: None, url: String::new(), param: String::new() };
        match crate::oob::payload(&s, ctx) {
            Some((token, host, url)) => out.push(json!({"token": token, "payload": host, "url": url})),
            None => return err(StatusCode::CONFLICT, "The OOB server is off. Set an HTTP and/or DNS port in Settings › OOB server."),
        }
    }
    Json(Value::Array(out)).into_response()
}

// ---- macros & sessions --------------------------------------------------------

#[derive(Deserialize)]
struct MacroReq {
    name: String,
    flow_ids: Vec<u64>,
}

async fn macro_create(State(s): S, Json(m): Json<MacroReq>) -> Response {
    let reqs: Vec<ReqMsg> = s.flows_by_ids(&m.flow_ids).into_iter().map(|f| f.req).collect();
    if reqs.is_empty() {
        return err(StatusCode::BAD_REQUEST, "select the requests for the macro");
    }
    let mut settings = s.settings();
    let id = crate::oob::random_token(10);
    settings.macros.push(crate::state::Macro { id: id.clone(), name: if m.name.trim().is_empty() { format!("Macro {}", settings.macros.len() + 1) } else { m.name.trim().into() }, requests: reqs });
    match s.set_settings(settings) {
        Ok(()) => Json(json!({"id": id})).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

async fn macro_test(State(s): S, Path(id): Path<String>) -> Response {
    let Some(m) = s.settings().macros.into_iter().find(|m| m.id == id) else { return err(StatusCode::NOT_FOUND, "no such macro") };
    let results = crate::sessions::run_macro(&s, &m).await;
    Json(Value::Array(results.into_iter().map(|(req, r)| match r {
        Ok(resp) => json!({"request": MsgJson::from(&req), "response": MsgJson::from(&resp)}),
        Err(e) => json!({"request": MsgJson::from(&req), "error": e}),
    }).collect())).into_response()
}

async fn session_trace(State(s): S) -> Json<Value> {
    Json(Value::Array(s.session_traces()))
}

// ---- compare site maps ----------------------------------------------------------

#[derive(Deserialize)]
struct CompareReq {
    flow_ids: Vec<u64>,
    /// Headers to set on the second run (e.g. another user's Cookie).
    #[serde(default)]
    set_headers: Vec<(String, String)>,
    #[serde(default)]
    remove_headers: Vec<String>,
}

/// Re-request items with a different session and compare the responses.
async fn compare_sitemaps(State(s): S, Json(c): Json<CompareReq>) -> Response {
    let flows = s.flows_by_ids(&c.flow_ids);
    if flows.is_empty() || flows.len() > 500 {
        return err(StatusCode::BAD_REQUEST, "select between 1 and 500 items");
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(5));
    let mut set = tokio::task::JoinSet::new();
    for (i, f) in flows.into_iter().enumerate() {
        let (st, sem, sh, rh) = (s.clone(), sem.clone(), c.set_headers.clone(), c.remove_headers.clone());
        set.spawn(async move {
            let _p = sem.acquire_owned().await.unwrap();
            let mut req = f.req.clone();
            req.headers.retain(|(k, _)| !rh.iter().any(|r| r.eq_ignore_ascii_case(k)));
            for (k, v) in &sh {
                set_header(&mut req.headers, k, v);
            }
            let (id2, resp2) = send_recorded(&st, &req).await;
            st.update_flow(id2, |fl| fl.note = format!("Compare site maps: second session for #{}", f.id));
            let (s1, l1, b1) = f.resp.as_ref().map(|r| (r.status, r.body.len(), r.body.clone())).unwrap_or((0, 0, Bytes::new()));
            let (s2, l2, b2) = resp2.as_ref().map(|r| (r.status, r.body.len(), r.body.clone())).unwrap_or((0, 0, Bytes::new()));
            let verdict = if s1 == s2 && b1 == b2 {
                "identical"
            } else if s1 == s2 && (l1 as i64 - l2 as i64).abs() <= (l1.max(l2) as i64 / 20).max(30) {
                "similar"
            } else {
                "different"
            };
            (i, json!({"flow1": f.id, "flow2": id2, "method": f.req.method, "url": f.req.url, "status1": s1, "len1": l1, "status2": s2, "len2": l2, "verdict": verdict}))
        });
    }
    let mut out = Vec::new();
    while let Some(Ok(r)) = set.join_next().await {
        out.push(r);
    }
    out.sort_by_key(|(i, _)| *i);
    s.log("info", "Compare", format!("Compared {} items with a second session", out.len()));
    Json(Value::Array(out.into_iter().map(|(_, v)| v).collect())).into_response()
}

async fn issues_list(State(s): S) -> Json<Value> {
    Json(Value::Array(s.issue_list()))
}

#[derive(Deserialize)]
struct IssueUpdate {
    ids: Vec<u64>,
    false_positive: Option<bool>,
    severity: Option<String>,
    note: Option<String>,
}

async fn issues_update(State(s): S, Json(u): Json<IssueUpdate>) -> Json<Value> {
    s.issue_update(&u.ids, u.false_positive, u.severity, u.note);
    ok()
}

async fn issues_delete(State(s): S, Json(a): Json<Ids>) -> Json<Value> {
    s.issue_delete(&a.ids);
    ok()
}

async fn issue_types() -> Json<Value> {
    Json(Value::Array(
        crate::scanner::DEFS
            .iter()
            .map(|d| json!({"key": d.key, "name": d.name, "severity": d.severity, "confidence": d.confidence, "cwe": d.cwe}))
            .collect(),
    ))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Escape text and wrap evidence strings in <mark>.
fn mark_evidence(text: &str, evidence: &[String]) -> String {
    let mut out = html_escape(text);
    for e in evidence.iter().filter(|e| e.len() >= 3) {
        let ee = html_escape(e);
        out = out.replace(&ee, &format!("<mark>{ee}</mark>"));
    }
    out
}

#[derive(Deserialize)]
struct ReportQuery {
    #[serde(default)]
    ids: String,
    #[serde(default)]
    title: String,
    /// full | extract | none
    #[serde(default)]
    messages: String,
}

async fn issues_report(State(s): S, Query(q): Query<ReportQuery>) -> Response {
    let ids: Vec<u64> = q.ids.split(',').filter_map(|x| x.trim().parse().ok()).collect();
    let html = build_report(&s, &ids, &q.title, &q.messages);
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"strobes-proxy-report.html\""),
        ],
        html,
    )
        .into_response()
}

/// A standalone HTML report for the given issues (all when `ids` is empty),
/// ordered by severity. `messages`: full | extract | none.
pub fn build_report(s: &AppState, ids: &[u64], title: &str, messages: &str) -> String {
    let q = ReportQuery { ids: String::new(), title: title.to_string(), messages: messages.to_string() };
    let mut issues: Vec<_> = s.issues_by_ids(ids).into_iter().filter(|i| !i.false_positive).collect();
    let rank = |sev: &str| match sev { "High" => 0, "Medium" => 1, "Low" => 2, _ => 3 };
    issues.sort_by(|a, b| rank(&a.severity).cmp(&rank(&b.severity)).then(a.name.cmp(&b.name)).then(a.url.cmp(&b.url)));
    let title = if q.title.trim().is_empty() { "Security assessment findings".to_string() } else { q.title.clone() };
    let count = |sev: &str| issues.iter().filter(|i| i.severity == sev).count();
    let mut html = format!(
        "<!doctype html><meta charset=utf-8><title>{t}</title><style>\
         body{{font:14px/1.5 system-ui,sans-serif;max-width:980px;margin:32px auto;padding:0 16px;color:#1e1e1e}}\
         h1{{font-size:24px}} h2{{font-size:18px;margin-top:36px;border-bottom:2px solid #ff6633;padding-bottom:4px}}\
         table{{border-collapse:collapse}} td,th{{border:1px solid #ccc;padding:4px 10px;text-align:left}}\
         .High{{color:#c62828}} .Medium{{color:#d35400}} .Low{{color:#a86200}} .Information{{color:#1565c0}}\
         pre{{background:#f5f5f5;padding:10px;white-space:pre-wrap;word-break:break-all;font-size:12px;max-height:420px;overflow:auto}}\
         mark{{background:#ffe066}} .meta td:first-child{{font-weight:600;width:140px}}</style>\
         <h1>{t}</h1><p>Generated by Strobes Proxy on {d}.</p>\
         <table><tr><th>Severity</th><th>Issues</th></tr>\
         <tr><td class=High>High</td><td>{h}</td></tr><tr><td class=Medium>Medium</td><td>{m}</td></tr>\
         <tr><td class=Low>Low</td><td>{l}</td></tr><tr><td class=Information>Information</td><td>{i}</td></tr></table>\
         <h2>Contents</h2><ol>",
        t = html_escape(&title),
        d = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default(),
        h = count("High"), m = count("Medium"), l = count("Low"), i = count("Information"),
    );
    for (n, i) in issues.iter().enumerate() {
        html.push_str(&format!("<li><a href=\"#i{n}\"><span class=\"{}\">[{}]</span> {} — {}</a></li>", i.severity, i.severity, html_escape(&i.name), html_escape(&i.url)));
    }
    html.push_str("</ol>");
    let flow_ids: Vec<u64> = issues.iter().filter_map(|i| i.flow_id).collect();
    let flows: std::collections::HashMap<u64, Flow> = s.flows_by_ids(&flow_ids).into_iter().map(|f| (f.id, f)).collect();
    for (n, i) in issues.iter().enumerate() {
        let d = crate::scanner::definition(&i.key);
        html.push_str(&format!(
            "<h2 id=\"i{n}\">{n1}. {name}</h2><table class=meta>\
             <tr><td>Severity</td><td class=\"{sev}\">{sev}</td></tr><tr><td>Confidence</td><td>{conf}</td></tr>\
             <tr><td>Host</td><td>{host}</td></tr><tr><td>Path</td><td>{path}</td></tr><tr><td>Classification</td><td>{cwe}</td></tr></table>\
             <h3>Issue detail</h3><p>{detail}</p>",
            n1 = n + 1, name = html_escape(&i.name), sev = i.severity, conf = i.confidence,
            host = html_escape(&i.origin), path = html_escape(&i.path), cwe = d.map(|d| d.cwe).unwrap_or(""), detail = html_escape(&i.detail),
        ));
        if !i.note.is_empty() {
            html.push_str(&format!("<h3>Tester notes</h3><p>{}</p>", html_escape(&i.note)));
        }
        if let Some(d) = d {
            html.push_str(&format!("<h3>Background</h3><p>{}</p><h3>Remediation</h3><p>{}</p>", html_escape(d.background), html_escape(d.remediation)));
            if !d.references.is_empty() {
                html.push_str("<h3>References</h3><ul>");
                for r in d.references {
                    html.push_str(&format!("<li><a href=\"{0}\">{0}</a></li>", html_escape(r)));
                }
                html.push_str("</ul>");
            }
        }
        if q.messages != "none" {
            if let Some(f) = i.flow_id.and_then(|id| flows.get(&id)) {
                let limit = if q.messages == "full" { usize::MAX } else { 4000 };
                let cut = |s: String| if s.len() > limit { format!("{}\n… ({} more bytes)", &s[..s.floor_char_boundary(limit)], s.len() - limit) } else { s };
                html.push_str(&format!("<h3>Request</h3><pre>{}</pre>", mark_evidence(&cut(f.req.to_raw()), &i.evidence)));
                if let Some(r) = &f.resp {
                    html.push_str(&format!("<h3>Response</h3><pre>{}</pre>", mark_evidence(&cut(r.to_raw()), &i.evidence)));
                }
            }
        }
    }
    let _ = &q.ids;
    html
}

async fn jar_get(State(s): S) -> Json<Value> {
    Json(json!(s.jar_list()))
}

async fn jar_put(State(s): S, Json(list): Json<Vec<crate::state::JarCookie>>) -> Json<Value> {
    s.jar_set(list);
    ok()
}

#[derive(Deserialize)]
struct GroupReq {
    requests: Vec<MsgJson>,
    /// parallel | sequence
    mode: String,
}

/// Send a group of Replay requests, in sequence or in parallel with
/// last-byte synchronisation. Each is recorded as a flow.
async fn replay_group(State(s): S, Json(g): Json<GroupReq>) -> Response {
    let mut reqs = Vec::new();
    for m in g.requests {
        match m.into_request() {
            Ok(mut r) => {
                if s.settings().jar_replay {
                    s.jar_apply(&mut r);
                }
                crate::sessions::apply(&s, "replay", &mut r).await;
                reqs.push(r)
            }
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        }
    }
    if reqs.is_empty() || reqs.len() > 50 {
        return err(StatusCode::BAD_REQUEST, "send between 1 and 50 requests");
    }
    let started = crate::state::now_ms();
    let results = if g.mode == "parallel" {
        crate::raw::parallel(s.clone(), reqs.clone()).await
    } else {
        crate::raw::sequence(&s, &reqs).await
    };
    let mut out = Vec::new();
    for (req, r) in reqs.into_iter().zip(results) {
        let id = s.new_flow(req, "replay");
        match r.resp {
            Ok(resp) => s.update_flow(id, |f| {
                f.resp = Some(resp);
                f.duration_ms = Some(r.ms);
                f.state = "done".into();
            }),
            Err(e) => {
                let e = format!("{e:#}");
                s.update_flow(id, |f| {
                    f.error = Some(e);
                    f.state = "error".into();
                })
            }
        }
        out.push(s.flow_detail(id).unwrap_or(Value::Null));
    }
    s.log("info", "Replay", format!("Sent a group of {} requests ({})", out.len(), if g.mode == "parallel" { "parallel, last-byte sync" } else { "in sequence" }));
    Json(json!({"results": out, "started": started})).into_response()
}

#[derive(Deserialize)]
struct PocReq {
    html: String,
}

/// Host a CSRF proof of concept at a one-off URL on the proxy's magic host.
async fn poc_create(State(s): S, Json(p): Json<PocReq>) -> Json<Value> {
    let id = format!("{:x}{:x}", crate::state::now_ms(), s.next_misc.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    s.pocs.lock().unwrap().insert(id.clone(), p.html);
    Json(json!({"url": format!("http://{}/poc/{id}", crate::proxy::MAGIC_HOST)}))
}

#[derive(Deserialize)]
struct TokenLoc {
    /// cookie | regex
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    regex: String,
}

#[derive(Deserialize)]
struct TokenStart {
    request: MsgJson,
    location: TokenLoc,
    #[serde(default)]
    count: usize,
    #[serde(default)]
    concurrency: usize,
}

/// Token Analyzer live capture: send the request repeatedly and collect the
/// token from each response.
async fn tokens_start(State(s): S, Json(t): Json<TokenStart>) -> Response {
    let req = match t.request.into_request() {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let re = if t.location.kind == "regex" {
        match regex::Regex::new(&t.location.regex) {
            Ok(r) => Some(r),
            Err(e) => return err(StatusCode::BAD_REQUEST, format!("regex: {e}")),
        }
    } else {
        if t.location.name.trim().is_empty() {
            return err(StatusCode::BAD_REQUEST, "enter the cookie name");
        }
        None
    };
    let id = s.next_misc.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let cap = Arc::new(crate::state::TokenCapture {
        id,
        tokens: std::sync::Mutex::new(Vec::new()),
        target: t.count.clamp(1, 50_000),
        errors: Default::default(),
        requests: Default::default(),
        stop: Default::default(),
        done: Default::default(),
    });
    s.captures.lock().unwrap().insert(id, cap.clone());
    let name = t.location.name.trim().to_string();
    let conc = t.concurrency.clamp(1, 50);
    let st = s.clone();
    tokio::spawn(async move {
        use std::sync::atomic::Ordering::Relaxed;
        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let mut set = tokio::task::JoinSet::new();
        let mut last_emit = Instant::now();
        loop {
            let have = cap.tokens.lock().unwrap().len();
            let errors = cap.errors.load(Relaxed) as usize;
            if cap.stop.load(Relaxed) || have >= cap.target || (errors > 50 && have == 0) || errors > cap.target.max(100) {
                break;
            }
            // Enough requests in flight to reach the target: wait for one
            // to finish, then re-check (failures must be replaced).
            if have + set.len() >= cap.target {
                if set.join_next().await.is_none() {
                    break;
                }
                continue;
            }
            let permit = sem.clone().acquire_owned().await.unwrap();
            let (st2, cap2, req2, re2, name2) = (st.clone(), cap.clone(), req.clone(), re.clone(), name.clone());
            set.spawn(async move {
                let _p = permit;
                cap2.requests.fetch_add(1, Relaxed);
                let token = match send_upstream(&st2, &req2).await {
                    Ok((resp, _)) => match &re2 {
                        Some(re) => {
                            let hay = format!("{}\r\n\r\n{}", resp.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\r\n"), String::from_utf8_lossy(&resp.body));
                            re.captures(&hay).and_then(|c| c.get(1).or_else(|| c.get(0)).map(|m| m.as_str().to_string()))
                        }
                        None => resp.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")).find_map(|(_, v)| {
                            let (n, val) = v.split(';').next()?.split_once('=')?;
                            (n.trim() == name2).then(|| val.trim().to_string())
                        }),
                    },
                    Err(_) => None,
                };
                match token {
                    Some(t) if !t.is_empty() => {
                        let mut v = cap2.tokens.lock().unwrap();
                        if v.len() < cap2.target {
                            v.push(t);
                        }
                    }
                    _ => {
                        cap2.errors.fetch_add(1, Relaxed);
                    }
                }
            });
            while set.try_join_next().is_some() {}
            if last_emit.elapsed().as_millis() > 400 {
                last_emit = Instant::now();
                st.emit_volatile(json!({"type": "tokens", "capture": cap.summary()}));
            }
        }
        while set.join_next().await.is_some() {}
        cap.done.store(true, Relaxed);
        st.emit_volatile(json!({"type": "tokens", "capture": cap.summary()}));
        st.log("info", "Token Analyzer", format!("Captured {} tokens ({} errors)", cap.tokens.lock().unwrap().len(), cap.errors.load(Relaxed)));
    });
    Json(json!({"id": id})).into_response()
}

#[derive(Deserialize)]
struct FromQuery {
    #[serde(default)]
    from: usize,
}

async fn tokens_get(State(s): S, Path(id): Path<u64>, Query(q): Query<FromQuery>) -> Response {
    let Some(c) = s.captures.lock().unwrap().get(&id).cloned() else {
        return err(StatusCode::NOT_FOUND, "no such capture");
    };
    let tokens: Vec<String> = c.tokens.lock().unwrap().iter().skip(q.from).cloned().collect();
    Json(json!({"capture": c.summary(), "tokens": tokens})).into_response()
}

async fn tokens_stop(State(s): S, Path(id): Path<u64>) -> Json<Value> {
    if let Some(c) = s.captures.lock().unwrap().get(&id) {
        c.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    ok()
}
