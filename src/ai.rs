//! AI features backed by Strobes AI agents (the same platform, login and API as
//! the Strobes CLI and strobes-agents-mcp):
//!
//! * credentials come from the shared profile store
//!   (`~/Library/Application Support/strobes-ai/config.json` and friends, or
//!   `STROBES_URL` + `STROBES_API_KEY` + `STROBES_ORGANIZATION_ID`), or from a
//!   browser sign-in started here (device flow, saved to the same store);
//! * "Explain this" runs a short task with the general security assistant;
//! * AI tasks run a pentest agent on the request in a Strobes workspace; its
//!   messages stream into the task view and its findings become issues.
//!
//! Agents run in Strobes (or on a strobes-bridge machine attached to the
//! workspace), so their own traffic does not pass through this proxy.

use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

use crate::state::{now_ms, origin_of, AppState, ReqMsg};

pub const DEFAULT_LOGIN_URL: &str = "https://app.strobes.co";
pub const DEFAULT_TASK_AGENT: &str = "web_pentest_agent";
pub const DEFAULT_EXPLAIN_AGENT: &str = "general_security_assistant";
const TERMINAL: [&str; 4] = ["completed", "failed", "cancelled", "skipped"];
const UA: &str = concat!("strobes-proxy/", env!("CARGO_PKG_VERSION"));

// ---------------------------------------------------------------------------
// Profile (shared with the Strobes CLI and strobes-agents-mcp)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub name: String,
    pub base_url: String,
    pub org_id: String,
    master_key: String,
    pub deployment: String,
    pub verify_tls: bool,
    pub workspace_id: Option<String>,
    pub email: Option<String>,
    pub source: &'static str,
}

impl Profile {
    pub fn complete(&self) -> bool {
        !self.base_url.is_empty() && !self.org_id.is_empty() && !self.master_key.is_empty()
    }
    fn api_root(&self) -> String {
        let b = normalize_url(&self.base_url);
        if b.ends_with("/api") || self.deployment == "direct" || self.deployment == "v1" { b } else { format!("{b}/api") }
    }
    fn graphql_url(&self) -> String {
        format!("{}/public/graphql/", self.api_root())
    }
    pub fn web_url(&self) -> String {
        web_url_for(&self.base_url)
    }
    pub fn app_url(&self, path: &str) -> String {
        format!("{}/organizations/{}/apps/ctem/{}", self.web_url(), self.org_id, path.trim_start_matches('/'))
    }
    pub fn public(&self) -> Value {
        json!({
            "profile": self.name, "url": self.web_url(), "organization_id": self.org_id, "email": self.email,
            "default_workspace_id": self.workspace_id, "source": self.source, "signed_in": self.complete(),
        })
    }
}

fn normalize_url(u: &str) -> String {
    let u = u.trim().trim_end_matches('/');
    if u.is_empty() || u.contains("://") { u.to_string() } else { format!("https://{u}") }
}

fn web_url_for(base: &str) -> String {
    let b = normalize_url(base);
    b.strip_suffix("/api").map(str::to_string).unwrap_or(b)
}

fn api_root_for_login(url: &str) -> String {
    let u = normalize_url(url);
    if u.ends_with("/api") { u } else { format!("{u}/api") }
}

fn env(names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| std::env::var(n).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
}

fn env_false(name: &str) -> bool {
    env(&[name]).is_some_and(|v| matches!(v.to_lowercase().as_str(), "0" | "false" | "no"))
}

pub fn config_path() -> PathBuf {
    if let Some(home) = env(&["STROBES_AI_HOME"]) {
        return PathBuf::from(home).join("config.json");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    let base = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or(home)
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config"))
    };
    base.join("strobes-ai").join("config.json")
}

fn load_raw() -> Value {
    std::fs::read(config_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| json!({}))
}

/// The credentials to use: the environment (URL, key and org together) or a
/// stored profile, never mixed field by field. `name` picks a stored profile.
pub fn resolve(name: &str) -> Profile {
    if name.is_empty() {
        if let (Some(key), Some(url), Some(org)) = (
            env(&["STROBES_API_TOKEN", "STROBES_API_KEY"]),
            env(&["STROBES_URL", "STROBES_HOST"]),
            env(&["STROBES_ORGANIZATION_ID", "STROBES_ORG_ID"]),
        ) {
            return Profile {
                name: "environment".into(), base_url: url, org_id: org, master_key: key, verify_tls: !env_false("STROBES_VERIFY_TLS"),
                workspace_id: env(&["STROBES_WORKSPACE_ID"]), source: "environment", ..Default::default()
            };
        }
    }
    let raw = load_raw();
    let pname = if name.is_empty() {
        env(&["STROBES_PROFILE"]).or_else(|| raw["current_profile"].as_str().map(str::to_string)).unwrap_or_else(|| "default".into())
    } else {
        name.to_string()
    };
    let p = &raw["profiles"][&pname];
    let s = |k: &str| p[k].as_str().unwrap_or("").to_string();
    let mut prof = Profile {
        name: pname, base_url: s("base_url"), org_id: s("org_id"), master_key: s("master_key"), deployment: s("deployment"),
        verify_tls: p["verify_tls"].as_bool().unwrap_or(true), workspace_id: p["workspace_id"].as_str().map(str::to_string),
        email: p["email"].as_str().map(str::to_string), source: "strobes login",
    };
    if let Some(ws) = env(&["STROBES_WORKSPACE_ID"]) {
        prof.workspace_id = Some(ws);
    }
    if env_false("STROBES_VERIFY_TLS") {
        prof.verify_tls = false;
    }
    if !prof.complete() {
        prof.source = "none";
    }
    prof
}

pub fn profile_names() -> Vec<String> {
    load_raw()["profiles"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default()
}

/// Save a browser sign-in in the CLI-compatible store (other keys kept, 0600).
fn save_login(profile: &str, creds: &Value, login_url: &str, verify_tls: bool) -> Result<()> {
    let path = config_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut raw = load_raw();
    if !raw.is_object() {
        raw = json!({});
    }
    let base = normalize_url(creds["api_base_url"].as_str().map(str::to_string).unwrap_or_else(|| api_root_for_login(login_url)).as_str());
    let org = creds["organization_id"].as_str().unwrap_or("").to_string();
    {
        let profiles = raw.as_object_mut().unwrap().entry("profiles").or_insert_with(|| json!({}));
        let Some(profiles) = profiles.as_object_mut() else { bail!("{} has an unexpected 'profiles' value; not overwriting it", path.display()) };
        let entry = profiles.entry(profile).or_insert_with(|| json!({}));
        if !entry.is_object() {
            *entry = json!({});
        }
        let same_org = entry["org_id"].as_str() == Some(org.as_str());
        let e = entry.as_object_mut().unwrap();
        e.insert("base_url".into(), json!(base));
        e.insert("deployment".into(), json!(if base.ends_with("/api") { "direct" } else { "" }));
        e.insert("org_id".into(), json!(org));
        e.insert("master_key".into(), creds["master_key"].clone());
        e.insert("workspace_id".into(), creds["workspace_id"].clone());
        e.insert("login_url".into(), json!(login_url));
        e.insert("email".into(), creds["email"].clone());
        e.insert("verify_tls".into(), json!(verify_tls));
        if !same_org {
            e.insert("thread_id".into(), Value::Null);
        }
    }
    let cur_ok = raw["current_profile"].as_str().is_some_and(|c| raw["profiles"][c]["master_key"].as_str().is_some_and(|k| !k.is_empty()));
    if !cur_ok {
        raw["current_profile"] = json!(profile);
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&raw)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// API client (public GraphQL, MasterKey auth)
// ---------------------------------------------------------------------------

fn http(verify_tls: bool) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .danger_accept_invalid_certs(!verify_tls)
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(UA)
        .build()?)
}

const NOT_SIGNED_IN: &str = "Not signed in to Strobes. Use Settings › AI (Strobes) › Sign in to Strobes, or run `strobes login`.";

pub struct Strobes {
    pub p: Profile,
    c: reqwest::Client,
}

impl Strobes {
    pub fn new(state: &AppState) -> Result<Self> {
        let p = resolve(&state.settings().strobes_profile);
        if !p.complete() {
            bail!(NOT_SIGNED_IN);
        }
        let c = http(p.verify_tls)?;
        Ok(Strobes { p, c })
    }

    async fn graphql(&self, query: &str, vars: Value, op: &str) -> Result<Value> {
        let vars = match vars {
            Value::Object(m) => Value::Object(m.into_iter().filter(|(_, v)| !v.is_null()).collect()),
            v => v,
        };
        let r = self.c.post(self.p.graphql_url())
            .header("Authorization", format!("token {}", self.p.master_key))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .body(serde_json::to_vec(&json!({"query": query, "variables": vars}))?)
            .send().await
            .with_context(|| format!("couldn't reach Strobes at {}", self.p.web_url()))?;
        let status = r.status().as_u16();
        let body = r.bytes().await?;
        match status {
            401 => bail!("Strobes rejected the API key for {} (HTTP 401). Sign in again in Settings › AI (Strobes).", self.p.web_url()),
            403 => bail!("Strobes denied {op} at {} (HTTP 403); your role may lack access.", self.p.web_url()),
            300..=399 => bail!("Strobes answered with a redirect for {op}; the configured URL is probably wrong. Sign in again."),
            s if s >= 400 => bail!("Strobes API error (HTTP {s}) for {op}: {}", String::from_utf8_lossy(&body).chars().take(200).collect::<String>()),
            _ => {}
        }
        let v: Value = serde_json::from_slice(&body).with_context(|| format!("Strobes returned non-JSON for {op}"))?;
        if let Some(errs) = v["errors"].as_array().filter(|e| !e.is_empty()) {
            let msg: Vec<String> = errs.iter().map(|e| e["message"].as_str().unwrap_or("error").to_string()).collect();
            bail!("{op}: {}", msg.join("; "));
        }
        Ok(v["data"].clone())
    }

    pub async fn agents(&self) -> Result<Vec<Value>> {
        let d = self.graphql("query AvailableAgents($org: UUID!) { availableAgents(organizationId: $org) { id name description role source } }",
            json!({"org": self.p.org_id}), "availableAgents").await?;
        Ok(d["availableAgents"].as_array().cloned().unwrap_or_default())
    }

    /// Workspaces that can take tasks (active, or initializing: activated on use).
    /// Filtered on the server, so a long tail of archived ones doesn't hide them.
    pub async fn workspaces(&self) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        for status in ["active", "initializing"] {
            let d = self.graphql("query Workspaces($org: UUID!, $status: String, $limit: Int) { workspaces(organizationId: $org, status: $status, limit: $limit) { id name status } }",
                json!({"org": self.p.org_id, "status": status, "limit": 200}), "workspaces").await?;
            out.extend(d["workspaces"].as_array().cloned().unwrap_or_default());
        }
        Ok(out)
    }

    async fn activate(&self, ws: &str) -> Result<()> {
        let st = self.graphql("query WorkspaceStatus($id: UUID!) { workspace(id: $id) { id name status } }", json!({"id": ws}), "workspace").await?;
        if st["workspace"].is_null() {
            bail!("workspace {ws} was not found in this organization; choose another in Settings › AI (Strobes)");
        }
        if lower(&st["workspace"]["status"]) == "initializing" {
            self.graphql("mutation SkipWorkspaceSetup($ws: UUID!) { skipWorkspaceSetup(workspaceId: $ws) { success workspace { id status } } }",
                json!({"ws": ws}), "skipWorkspaceSetup").await?;
        }
        Ok(())
    }

    async fn create_task(&self, ws: &str, title: &str, instructions: &str, agent: &str) -> Result<String> {
        self.activate(ws).await?;
        let d = self.graphql(
            "mutation CreateWorkspaceTask($ws: UUID!, $title: String!, $instructions: String!, $taskType: String!, $agentType: String!, $input: GenericScalar) {
               createWorkspaceTask(workspaceId: $ws, title: $title, instructions: $instructions, taskType: $taskType, agentType: $agentType, inputData: $input) { task { id status } } }",
            json!({"ws": ws, "title": title, "instructions": instructions, "taskType": "custom", "agentType": agent, "input": {"source": "strobes-proxy"}}),
            "createWorkspaceTask").await?;
        d["createWorkspaceTask"]["task"]["id"].as_str().map(str::to_string).ok_or_else(|| anyhow!("Strobes did not return a task id"))
    }

    async fn task(&self, ws: &str, id: &str) -> Result<Value> {
        let d = self.graphql("query WorkspaceTasks($ws: UUID!) { workspaceTasks(workspaceId: $ws) { id status errorMessage startedAt completedAt outputData } }",
            json!({"ws": ws}), "workspaceTasks").await?;
        d["workspaceTasks"].as_array().and_then(|a| a.iter().find(|t| t["id"].as_str() == Some(id)).cloned())
            .ok_or_else(|| anyhow!("task {id} is no longer in the workspace"))
    }

    async fn messages(&self, ws: &str, id: &str) -> Result<Vec<Value>> {
        let d = self.graphql("query TaskMessages($ws: UUID!, $task: UUID!, $limit: Int, $offset: Int) {
               workspaceTaskMessages(workspaceId: $ws, taskId: $task, limit: $limit, offset: $offset) { id author agentName blocks status createdAt } }",
            json!({"ws": ws, "task": id, "limit": 50, "offset": 0}), "workspaceTaskMessages").await?;
        let mut m = d["workspaceTaskMessages"].as_array().cloned().unwrap_or_default();
        m.sort_by(|a, b| a["createdAt"].as_str().unwrap_or("").cmp(b["createdAt"].as_str().unwrap_or("")));
        Ok(m)
    }

    /// The chat thread a running task writes to. Strobes only records it on the
    /// task when the task finishes, but creates it (titled "Task: <title>") as
    /// soon as the task starts.
    async fn find_thread(&self, ws: &str, title: &str, since_ms: u64) -> Option<String> {
        let url = format!("{}/v1/organizations/{}/cli/threads/?workspace_id={ws}", self.p.api_root(), self.p.org_id);
        let r = self.c.get(url).header("Authorization", format!("token {}", self.p.master_key)).send().await.ok()?;
        let v: Value = serde_json::from_slice(&r.bytes().await.ok()?).ok()?;
        let list = v.as_array().cloned().or_else(|| v["results"].as_array().cloned())?;
        let since = time::OffsetDateTime::from_unix_timestamp_nanos(since_ms.saturating_sub(5000) as i128 * 1_000_000).ok()?;
        list.iter()
            .filter(|t| {
                let tt = t["title"].as_str().unwrap_or("");
                let short = tt.strip_prefix("Task: ").unwrap_or(tt).trim_end_matches('…').trim();
                !short.is_empty() && title.starts_with(short)
            })
            .filter(|t| t["created_at"].as_str().and_then(|c| time::OffsetDateTime::parse(c, &time::format_description::well_known::Rfc3339).ok()).is_some_and(|c| c >= since))
            .max_by_key(|t| t["created_at"].as_str().unwrap_or("").to_string())
            .and_then(|t| t["id"].as_str().map(str::to_string))
    }

    /// Live events of a task's thread (agents REST API, same as the CLI uses).
    async fn thread_events(&self, thread: &str, after: i64) -> Result<Vec<Value>> {
        let url = format!("{}/v1/organizations/{}/cli/threads/{thread}/events/?after_seq={after}&limit=200", self.p.api_root(), self.p.org_id);
        let r = self.c.get(url).header("Authorization", format!("token {}", self.p.master_key)).header("Accept", "application/json").send().await?;
        if !r.status().is_success() {
            bail!("thread events HTTP {}", r.status().as_u16());
        }
        let v: Value = serde_json::from_slice(&r.bytes().await?)?;
        Ok(v.as_array().cloned().unwrap_or_default())
    }

    async fn cancel(&self, ws: &str, id: &str) -> Result<()> {
        self.graphql("mutation CancelWorkspaceTask($ws: UUID!, $task: UUID!) { cancelWorkspaceTask(workspaceId: $ws, taskId: $task) { success task { id status } } }",
            json!({"ws": ws, "task": id}), "cancelWorkspaceTask").await?;
        Ok(())
    }

    async fn findings(&self, ws: &str) -> Result<Vec<Value>> {
        let d = self.graphql("query WorkspaceFindings($ws: UUID!, $page: Int, $size: Int) {
               workspaceFindings(workspaceId: $ws, page: $page, pageSize: $size) { id title severity severityLabel assetName stateLabel created } }",
            json!({"ws": ws, "page": 1, "size": 100}), "workspaceFindings").await?;
        Ok(d["workspaceFindings"].as_array().cloned().unwrap_or_default())
    }
}

fn lower(v: &Value) -> String {
    v.as_str().unwrap_or("").to_ascii_lowercase()
}

fn id_of(v: &Value) -> String {
    v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|n| n.to_string())).unwrap_or_default()
}

fn loads(v: &Value) -> Value {
    match v.as_str() {
        Some(s) if s.starts_with('[') || s.starts_with('{') => serde_json::from_str(s).unwrap_or_else(|_| v.clone()),
        _ => v.clone(),
    }
}

/// Prose (and one line per tool call) of a message's blocks.
fn blocks_text(blocks: &Value, tools: bool) -> String {
    let blocks = loads(blocks);
    let Some(arr) = blocks.as_array() else { return blocks.as_str().unwrap_or("").to_string() };
    let mut parts = Vec::new();
    for b in arr {
        match b["type"].as_str() {
            Some("text") => {
                if let Some(t) = b["text"].as_str().map(str::trim).filter(|t| !t.is_empty()) {
                    parts.push(t.to_string());
                }
            }
            Some("tool_use" | "tool_call" | "tool") if tools => {
                let name = b["name"].as_str().or(b["tool"].as_str()).or(b["tool_name"].as_str()).unwrap_or("");
                if !name.is_empty() {
                    let args = loads(&b["input"]);
                    let hint = ["command", "url", "query", "path", "objective", "title"].iter()
                        .find_map(|k| args[k].as_str().map(|v| format!(" {k}={}", v.lines().next().unwrap_or("").chars().take(100).collect::<String>())))
                        .unwrap_or_default();
                    parts.push(format!("[tool {name}{hint}]"));
                }
            }
            Some("error") => {
                if let Some(t) = b["message"].as_str().or(b["text"].as_str()) {
                    parts.push(format!("[error] {t}"));
                }
            }
            _ => {}
        }
    }
    parts.join("\n\n")
}

/// One line (or paragraph) for the task view from a thread event; None to skip it.
fn event_step(e: &Value) -> Option<(&'static str, String)> {
    let p = &e["payload"];
    let who = e["agentName"].as_str().unwrap_or("");
    match e["type"].as_str()? {
        "message.segment.completed" => p["text"].as_str().map(str::trim).filter(|t| !t.is_empty()).map(|t| ("text", t.chars().take(6000).collect())),
        "tool.start" => {
            let name = p["toolName"].as_str().unwrap_or("tool");
            let args = loads(&p["arguments"]);
            let hint = ["command", "url", "query", "path", "objective", "title", "code"].iter()
                .find_map(|k| args[k].as_str().map(|v| format!(" {k}={}", v.lines().next().unwrap_or("").chars().take(120).collect::<String>())))
                .unwrap_or_default();
            Some(("tool", format!("[{}{name}{hint}]", if who.is_empty() { String::new() } else { format!("{who} · ") })))
        }
        "task.started" => p["title"].as_str().map(|t| ("info", format!("{t}{}", if who.is_empty() { String::new() } else { format!(" ({who})") }))),
        "run.completed" => {
            let m = &p["metrics"];
            Some(("info", format!("Run {}: {} tool calls, {:.2} credits", p["status"].as_str().unwrap_or("finished"),
                m["tool_calls"].as_i64().unwrap_or(0), m["credits_used"].as_f64().unwrap_or(0.0))))
        }
        "run.failed" | "error" => Some(("error", p["message"].as_str().or(p["error"].as_str()).unwrap_or("run failed").to_string())),
        _ => None,
    }
}

fn final_answer(msgs: &[Value]) -> Option<String> {
    msgs.iter().rev().filter(|m| lower(&m["author"]) != "user").map(|m| blocks_text(&m["blocks"], false)).find(|t| !t.trim().is_empty())
}

fn workspace_for(state: &AppState, api: &Strobes) -> Result<String> {
    let s = state.settings();
    let ws = if s.ai_workspace.trim().is_empty() { api.p.workspace_id.clone().unwrap_or_default() } else { s.ai_workspace.trim().to_string() };
    if ws.is_empty() {
        bail!("choose a Strobes workspace in Settings › AI (Strobes)");
    }
    Ok(ws)
}

// ---------------------------------------------------------------------------
// Browser sign-in (device flow, same protocol as `strobes login`)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Login {
    pub state: Mutex<Value>,
}

pub async fn start_login(state: Arc<AppState>, url: String, profile: String, verify_tls: bool) -> Result<Value> {
    let url = normalize_url(if url.trim().is_empty() { DEFAULT_LOGIN_URL } else { &url });
    let api = format!("{}/v1", api_root_for_login(&url));
    let c = http(verify_tls)?;
    let host = std::process::Command::new("hostname").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let r = c.post(format!("{api}/cli/auth/device/")).header("Content-Type", "application/json")
        .body(serde_json::to_vec(&json!({"client_name": format!("Strobes Proxy ({})", host.split('.').next().unwrap_or(""))}))?)
        .send().await.with_context(|| format!("couldn't reach {api}/cli/auth/device/"))?;
    if r.status().as_u16() == 404 {
        bail!("{url} has no browser sign-in endpoint; use the address you open Strobes at (e.g. https://acme.strobes.co)");
    }
    if !r.status().is_success() {
        bail!("couldn't start sign-in at {url} (HTTP {})", r.status().as_u16());
    }
    let b: Value = serde_json::from_slice(&r.bytes().await?)?;
    let device = b["device_code"].as_str().ok_or_else(|| anyhow!("Strobes did not return a device code"))?.to_string();
    let user_code = b["user_code"].as_str().unwrap_or("").to_string();
    let web = web_url_for(&url);
    let verification_url = format!("{web}{}", b["verification_path"].as_str().map(str::to_string).unwrap_or_else(|| format!("/cli/login?code={user_code}")));
    let interval = b["interval"].as_f64().unwrap_or(2.0).max(1.0);
    let expires = b["expires_in"].as_f64().unwrap_or(600.0);
    let public = json!({"status": "pending", "verification_url": verification_url, "user_code": user_code, "profile": profile, "url": web});
    *state.strobes_login.state.lock().unwrap() = public.clone();
    let st = state.clone();
    tokio::spawn(async move {
        let deadline = std::time::Instant::now() + Duration::from_secs_f64(expires);
        let mut wait = interval;
        let set = |v: Value| *st.strobes_login.state.lock().unwrap() = v;
        loop {
            tokio::time::sleep(Duration::from_secs_f64(wait)).await;
            if st.strobes_login.state.lock().unwrap()["user_code"].as_str() != Some(user_code.as_str()) {
                return; // a newer sign-in replaced this one
            }
            if std::time::Instant::now() >= deadline {
                return set(json!({"status": "expired", "error": "Sign-in expired; start it again."}));
            }
            let Ok(r) = c.post(format!("{api}/cli/auth/device/token/")).header("Content-Type", "application/json")
                .body(serde_json::to_vec(&json!({"device_code": device})).unwrap_or_default()).send().await else { continue };
            let ok = r.status().is_success();
            let body: Value = r.bytes().await.ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
            if ok && body["master_key"].is_string() && body["organization_id"].is_string() {
                return match save_login(&profile, &body, &url, verify_tls) {
                    Ok(()) => {
                        st.log("info", "AI", format!("Signed in to Strobes as {}", body["email"].as_str().unwrap_or("?")));
                        set(json!({"status": "approved", "email": body["email"], "organization_id": body["organization_id"], "profile": profile}))
                    }
                    Err(e) => set(json!({"status": "error", "error": format!("couldn't save the login: {e:#}")})),
                };
            }
            match body["error"].as_str().unwrap_or("") {
                "slow_down" => wait += 5.0,
                "authorization_pending" | "" => {}
                "access_denied" => return set(json!({"status": "denied", "error": "Sign-in was denied in the browser."})),
                "expired_token" => return set(json!({"status": "expired", "error": "Sign-in expired; start it again."})),
                e => return set(json!({"status": "error", "error": format!("Sign-in failed: {e}")})),
            }
        }
    });
    Ok(public)
}

// ---------------------------------------------------------------------------
// Explain this
// ---------------------------------------------------------------------------

pub async fn explain(state: &AppState, text: &str, context: &str) -> Result<String> {
    let api = Strobes::new(state)?;
    let ws = workspace_for(state, &api)?;
    let mut ins = String::from(
        "You are helping a security tester working in an intercepting web proxy on a system they are authorised to test. \
Explain the selected text below: what it is (header, token, parameter, code, error, encoding), what it reveals, and why it may matter \
for security testing, with concrete next steps. Decode encodings (Base64, URL, JWT) if present. Be concise: a short paragraph or a few \
bullet points. Do not run tools, scans or requests; answer from the text alone.\n\n<selection>\n");
    ins.push_str(&text.chars().take(8000).collect::<String>());
    ins.push_str("\n</selection>");
    if !context.trim().is_empty() {
        ins.push_str("\n\nIt appears in this HTTP message:\n<message>\n");
        ins.push_str(&context.chars().take(20_000).collect::<String>());
        ins.push_str("\n</message>");
    }
    let agent = {
        let s = state.settings();
        if s.ai_explain_agent.trim().is_empty() { DEFAULT_EXPLAIN_AGENT.to_string() } else { s.ai_explain_agent.trim().to_string() }
    };
    let title = format!("Explain: {}", text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(60).collect::<String>());
    let id = api.create_task(&ws, &title, &ins, &agent).await?;
    let started = std::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let t = api.task(&ws, &id).await?;
        let st = lower(&t["status"]);
        if TERMINAL.contains(&st.as_str()) {
            if st != "completed" {
                bail!("the Strobes task {st}{}", t["errorMessage"].as_str().map(|e| format!(": {e}")).unwrap_or_default());
            }
            let msgs = api.messages(&ws, &id).await.unwrap_or_default();
            return final_answer(&msgs).ok_or_else(|| anyhow!("the agent finished without an answer"));
        }
        if started.elapsed() > Duration::from_secs(240) {
            bail!("no answer after 4 minutes; the task is still running in Strobes ({})", api.p.app_url(&format!("ai/workspaces/{ws}")));
        }
    }
}

// ---------------------------------------------------------------------------
// AI tasks
// ---------------------------------------------------------------------------

pub struct AiTask {
    pub id: u64,
    pub goal: String,
    pub origin: String,
    pub agent: String,
    pub workspace: String,
    pub remote_id: Mutex<Option<String>>,
    pub web_url: String,
    pub state: Mutex<String>,
    pub steps: Mutex<Vec<Value>>,
    pub findings: Mutex<usize>,
    pub stop: AtomicBool,
    pub started_ms: u64,
}

impl AiTask {
    pub fn summary(&self) -> Value {
        json!({
            "id": self.id, "goal": self.goal, "origin": self.origin, "agent": self.agent, "state": *self.state.lock().unwrap(),
            "workspace": self.workspace, "strobes_task": *self.remote_id.lock().unwrap(), "web_url": self.web_url,
            "findings": *self.findings.lock().unwrap(), "started": self.started_ms,
        })
    }
}

#[derive(Default)]
pub struct AiTasks(pub Mutex<BTreeMap<u64, Arc<AiTask>>>);

fn step(state: &AppState, task: &AiTask, kind: &str, text: String, extra: Value) {
    let mut s = json!({"ts": now_ms(), "kind": kind, "text": text});
    if let Value::Object(m) = extra {
        for (k, v) in m {
            s[k] = v;
        }
    }
    task.steps.lock().unwrap().push(s.clone());
    state.emit_volatile(json!({"type": "ai", "task": task.id, "step": s, "summary": task.summary()}));
}

pub fn start_task(state: Arc<AppState>, goal: String, agent: Option<String>, start: ReqMsg, response_text: Option<String>) -> Result<u64> {
    let api = Strobes::new(&state)?;
    let ws = workspace_for(&state, &api)?;
    let agent = agent.filter(|a| !a.trim().is_empty()).unwrap_or_else(|| {
        let s = state.settings();
        if s.ai_agent.trim().is_empty() { DEFAULT_TASK_AGENT.to_string() } else { s.ai_agent.trim().to_string() }
    });
    let id = state.next_misc.fetch_add(1, Ordering::Relaxed);
    let task = Arc::new(AiTask {
        id, goal: goal.clone(), origin: origin_of(&start.url), agent: agent.clone(), workspace: ws.clone(),
        remote_id: Mutex::new(None), web_url: api.p.app_url(&format!("ai/workspaces/{ws}")),
        state: Mutex::new("starting".into()), steps: Mutex::new(Vec::new()), findings: Mutex::new(0),
        stop: AtomicBool::new(false), started_ms: now_ms(),
    });
    state.ai_tasks.0.lock().unwrap().insert(id, task.clone());
    state.log("info", "AI", format!("Strobes AI task started ({agent}): {goal}"));
    tokio::spawn(async move {
        let final_state = match run_task(&state, &api, &task, start, response_text).await {
            Ok(s) => s,
            Err(e) => {
                step(&state, &task, "error", format!("{e:#}"), json!({}));
                "error".to_string()
            }
        };
        *task.state.lock().unwrap() = final_state.clone();
        step(&state, &task, "done", format!("Task {final_state}"), json!({}));
        state.log("info", "AI", format!("Strobes AI task {final_state}: {} findings imported", task.findings.lock().unwrap()));
    });
    Ok(id)
}

async fn run_task(state: &Arc<AppState>, api: &Strobes, task: &Arc<AiTask>, start: ReqMsg, response_text: Option<String>) -> Result<String> {
    let mut ins = format!(
        "Goal: {}\n\nTarget (stay within this origin): {}\n\nStarting request, captured in the tester's intercepting proxy:\n<request>\n{}\n</request>",
        task.goal, task.origin, start.to_raw().chars().take(20_000).collect::<String>());
    if let Some(r) = response_text.filter(|r| !r.trim().is_empty()) {
        ins.push_str(&format!("\n\nIts response:\n<response>\n{}\n</response>", r.chars().take(20_000).collect::<String>()));
    }
    ins.push_str("\n\nThe tester is authorised to test this target. Investigate the goal with targeted requests, avoid destructive actions \
(no deleting data, no denial of service, no mass scanning), and stay within the goal and the origin above. Record each confirmed vulnerability \
as a finding with its evidence. Finish with a short summary of what you tested, what you found, and suggested next steps.");
    let title = format!("Proxy: {}", task.goal.chars().take(80).collect::<String>());
    let before: HashSet<String> = api.findings(&task.workspace).await.unwrap_or_default().iter().map(|f| id_of(&f["id"])).collect();
    let remote = api.create_task(&task.workspace, &title, &ins, &task.agent).await?;
    *task.remote_id.lock().unwrap() = Some(remote.clone());
    *task.state.lock().unwrap() = "queued".into();
    step(state, task, "info", format!("Started {} in Strobes", task.agent), json!({"url": task.web_url}));
    let mut thread: Option<String> = None;
    let (mut after_seq, mut events_ok, mut streamed_text) = (0i64, false, false);
    let mut last_status = String::new();
    let mut cancel_sent = false;
    loop {
        if task.stop.load(Ordering::Relaxed) && !cancel_sent {
            cancel_sent = true;
            match api.cancel(&task.workspace, &remote).await {
                Ok(()) => step(state, task, "info", "Cancelling the task in Strobes…".into(), json!({})),
                Err(e) => step(state, task, "error", format!("couldn't cancel: {e:#}"), json!({})),
            }
        }
        let t = api.task(&task.workspace, &remote).await?;
        let status = lower(&t["status"]);
        if status != last_status {
            last_status = status.clone();
            *task.state.lock().unwrap() = status.clone();
            state.emit_volatile(json!({"type": "ai", "task": task.id, "summary": task.summary()}));
        }
        // Live progress comes from the task's thread events.
        if thread.is_none() {
            thread = loads(&t["outputData"])["thread_id"].as_str().map(str::to_string);
        }
        if thread.is_none() {
            thread = api.find_thread(&task.workspace, &title, task.started_ms).await;
        }
        if let Some(tid) = &thread {
            loop {
                match api.thread_events(tid, after_seq).await {
                    Ok(evs) => {
                        events_ok = true;
                        for e in &evs {
                            after_seq = after_seq.max(e["seq"].as_i64().unwrap_or(after_seq));
                            if let Some((kind, text)) = event_step(e) {
                                streamed_text |= kind == "text";
                                step(state, task, kind, text, json!({}));
                            }
                        }
                        if evs.len() < 200 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        if TERMINAL.contains(&status.as_str()) {
            if let Some(err) = t["errorMessage"].as_str().filter(|e| !e.is_empty()) {
                step(state, task, "error", err.to_string(), json!({}));
            }
            // Without live events, show the agent's final message.
            if !(events_ok && streamed_text) {
                if let Some(text) = api.messages(&task.workspace, &remote).await.ok().as_deref().and_then(final_answer) {
                    step(state, task, "text", text.chars().take(12000).collect(), json!({}));
                }
            }
            break;
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
    // Import the findings this task added to the workspace.
    if let Ok(all) = api.findings(&task.workspace).await {
        for f in all {
            let fid = id_of(&f["id"]);
            if fid.is_empty() || before.contains(&fid) {
                continue;
            }
            let sev = match lower(&f["severityLabel"]).as_str() {
                "critical" | "high" => "High",
                "medium" => "Medium",
                "low" => "Low",
                "info" | "informational" | "information" => "Information",
                _ => match f["severity"].as_i64() { Some(4..) => "High", Some(3) => "Medium", Some(2) => "Low", _ => "Information" },
            };
            let link = api.p.app_url(&format!("findings/{fid}"));
            let name = f["title"].as_str().unwrap_or("Strobes finding");
            let detail = format!("Reported by the Strobes {} agent during the AI task \"{}\".\n\nAsset: {}\nState: {}\n\nOpen in Strobes: {link}",
                task.agent, task.goal, f["assetName"].as_str().unwrap_or("-"), f["stateLabel"].as_str().unwrap_or("-"));
            let url = if task.origin.is_empty() { start.url.clone() } else { format!("{}/", task.origin) };
            let id = state.add_custom_issue(&format!("{name} (Strobes)"), sev, "Firm", &detail,
                "Found by a Strobes AI agent; review the evidence in Strobes.", "See the finding in Strobes.", &url, None, vec![]);
            *task.findings.lock().unwrap() += 1;
            step(state, task, "finding", format!("[{sev}] {name}"), json!({"issue_id": id, "url": link}));
        }
    }
    Ok(match last_status.as_str() {
        "cancelled" => "stopped",
        "failed" => "failed",
        _ => "finished",
    }
    .to_string())
}
