// The desktop app build has no console window on Windows.
#![cfg_attr(all(windows, feature = "app"), windows_subsystem = "windows")]

mod ai;
mod app;
mod api;
mod audit;
mod ca;
mod dom;
mod fuzzer;
mod oob;
mod proxy;
mod raw;
mod scanner;
mod sessions;
mod state;
mod wsreplay;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsConnector;

const USAGE: &str = "\
strobes-proxy — intercepting HTTP/HTTPS proxy with a web UI

USAGE:
    strobes-proxy [OPTIONS]
    strobes-proxy scan <URL>... [SCAN OPTIONS]     headless crawl and audit for CI

OPTIONS:
    --proxy <ADDR>      Proxy listen address      [default: 127.0.0.1:8080]
    --ui <ADDR>         Web UI listen address     [default: 127.0.0.1:8081]
    --data-dir <DIR>    Where the CA is stored    [default: ~/.strobes-proxy]
    --project <FILE>    Project file to open (created if missing) and auto-save to;
                        without it the project is temporary (memory only)
    --insecure          Do not verify upstream TLS certificates
    --config-file <F>   Load proxy settings (JSON, as exported from Settings)
    --api-key <KEY>     Allow REST API clients on other hosts that send X-API-Key: KEY
                        (bind the UI to a reachable address with --ui to use it)
    -h, --help          Show this help

SCAN OPTIONS (headless, no UI):
    --report <FILE>     Write an HTML report             [default: strobes-report.html]
    --json <FILE>       Also write the issues as JSON
    --max-pages <N>     Pages to crawl                   [default: 150]
    --max-depth <N>     Link depth                       [default: 5]
    --no-time-based     Skip time-based checks
    --header <H: V>     Extra request header (repeatable), e.g. a session cookie
    --fail-on <SEV>     Exit with status 2 if any issue of this severity or higher
                        is found: high | medium | low | info
";

pub(crate) struct Args {
    proxy: SocketAddr,
    ui: SocketAddr,
    data_dir: PathBuf,
    project: Option<PathBuf>,
    insecure: bool,
    config_file: Option<PathBuf>,
    api_key: Option<String>,
    scan: Option<ScanArgs>,
}

struct ScanArgs {
    urls: Vec<String>,
    report: PathBuf,
    json: Option<PathBuf>,
    max_pages: usize,
    max_depth: usize,
    time_based: bool,
    headers: Vec<(String, String)>,
    fail_on: Option<String>,
}

pub(crate) fn parse_args() -> Result<Args> {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let mut args = Args {
        proxy: "127.0.0.1:8080".parse()?,
        ui: "127.0.0.1:8081".parse()?,
        data_dir: home.join(".strobes-proxy"),
        project: None,
        insecure: false,
        config_file: None,
        api_key: None,
        scan: None,
    };
    // macOS passes -psn_… when an app is opened from Finder on older systems.
    let mut it = std::env::args().skip(1).filter(|a| !a.starts_with("-psn_")).peekable();
    if it.peek().map(String::as_str) == Some("scan") {
        it.next();
        args.scan = Some(ScanArgs { urls: Vec::new(), report: PathBuf::from("strobes-report.html"), json: None, max_pages: 150, max_depth: 5, time_based: true, headers: Vec::new(), fail_on: None });
    }
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().with_context(|| format!("{name} needs a value"));
        if let Some(sc) = args.scan.as_mut() {
            match arg.as_str() {
                "--report" => { sc.report = PathBuf::from(value("--report")?); continue; }
                "--json" => { sc.json = Some(PathBuf::from(value("--json")?)); continue; }
                "--max-pages" => { sc.max_pages = value("--max-pages")?.parse().context("invalid --max-pages")?; continue; }
                "--max-depth" => { sc.max_depth = value("--max-depth")?.parse().context("invalid --max-depth")?; continue; }
                "--no-time-based" => { sc.time_based = false; continue; }
                "--header" => {
                    let h = value("--header")?;
                    let (k, v) = h.split_once(':').context("--header must look like 'Name: value'")?;
                    sc.headers.push((k.trim().into(), v.trim().into()));
                    continue;
                }
                "--fail-on" => {
                    let v = value("--fail-on")?.to_ascii_lowercase();
                    if !["high", "medium", "low", "info"].contains(&v.as_str()) { bail!("--fail-on must be high, medium, low or info"); }
                    sc.fail_on = Some(v);
                    continue;
                }
                u if u.starts_with("http://") || u.starts_with("https://") => { sc.urls.push(u.into()); continue; }
                _ => {}
            }
        }
        match arg.as_str() {
            "--config-file" => args.config_file = Some(PathBuf::from(value("--config-file")?)),
            "--api-key" => args.api_key = Some(value("--api-key")?),
            "--proxy" => args.proxy = value("--proxy")?.parse().context("invalid --proxy address")?,
            "--ui" => args.ui = value("--ui")?.parse().context("invalid --ui address")?,
            "--data-dir" => args.data_dir = PathBuf::from(value("--data-dir")?),
            "--project" => args.project = Some(PathBuf::from(value("--project")?)),
            "--insecure" => args.insecure = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            other => bail!("unknown argument {other:?}\n\n{USAGE}"),
        }
    }
    if let Some(sc) = &args.scan {
        if sc.urls.is_empty() {
            bail!("scan needs at least one http(s) URL\n\n{USAGE}");
        }
    }
    Ok(args)
}

/// Accepts any upstream certificate (`--insecure`), for targets with
/// self-signed or otherwise invalid certificates.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_connector(insecure: bool) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    if insecure {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        config.dangerous().set_certificate_verifier(Arc::new(NoVerify(provider)));
    }
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // The desktop app (double-clicked, no arguments) opens the UI in a browser.
    if cfg!(feature = "app") && std::env::args().skip(1).all(|a| a.starts_with("-psn_")) {
        return app::run();
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(cli_main())
}

async fn cli_main() -> Result<()> {
    let mut args = parse_args()?;
    if let Some(sc) = args.scan.take() {
        let ca = ca::CertAuthority::load_or_create(&args.data_dir)?;
        set_api_key(&args)?;
        return headless_scan(ca, &args, sc).await;
    }
    serve(args, None).await
}

fn set_api_key(args: &Args) -> Result<()> {
    if let Some(k) = &args.api_key {
        if k.len() < 16 {
            bail!("--api-key must be at least 16 characters");
        }
        let _ = api::API_KEY.set(k.clone());
    }
    Ok(())
}

/// What the desktop app learns once the servers are listening.
pub(crate) struct Ready {
    pub proxy: SocketAddr,
    pub ui: SocketAddr,
    #[cfg_attr(not(all(feature = "app", any(target_os = "macos", windows))), allow(dead_code))]
    pub state: Arc<state::AppState>,
}

/// Bind `addr`, or (desktop app) the first free port after it.
async fn bind(addr: SocketAddr, search: bool, what: &str) -> Result<TcpListener> {
    let tries = if search { 40 } else { 1 };
    let mut last = None;
    for i in 0..tries {
        let a = SocketAddr::new(addr.ip(), addr.port().saturating_add(i * 2));
        match TcpListener::bind(a).await {
            Ok(l) => return Ok(l),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap()).with_context(|| format!("cannot bind {what} address {addr}"))
}

/// Run the proxy and the UI until Ctrl-C (or, in the desktop app, Quit).
pub(crate) async fn serve(args: Args, ready: Option<std::sync::mpsc::Sender<Ready>>) -> Result<()> {
    let app = ready.is_some();
    let ca = ca::CertAuthority::load_or_create(&args.data_dir)?;
    set_api_key(&args)?;
    let proxy_listener = bind(args.proxy, app, "proxy").await?;
    let ui_listener = bind(args.ui, app, "UI").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let ui_addr = ui_listener.local_addr()?;

    let state = state::AppState::new(
        ca,
        args.insecure,
        tls_connector(args.insecure),
        proxy_addr,
        ui_addr,
        args.data_dir.clone(),
    );
    if let Some(cf) = &args.config_file {
        load_config(&state, cf)?;
    }
    if let Some(path) = &args.project {
        if path.exists() {
            state.open_project(path.clone()).with_context(|| format!("cannot open project file {}", path.display()))?;
        } else {
            state.save_project_as(path.clone()).with_context(|| format!("cannot create project file {}", path.display()))?;
        }
    }
    state.log("info", "Proxy", format!("Proxy listening on {proxy_addr}"));
    tokio::spawn(autosave(state.clone()));
    oob::restart(state.clone()).await;
    proxy::sync_listeners(state.clone()).await;

    println!("Strobes Proxy");
    println!("  proxy : http://{proxy_addr}");
    println!("  UI    : http://{ui_addr}");
    println!("  CA    : {}", state.ca.ca_path.display());
    match state.project_path() {
        Some(p) => println!("  project: {}", p.display()),
        None => println!("  project: temporary (use --project <file> to save)"),
    }
    if args.insecure {
        println!("  upstream TLS verification is DISABLED (--insecure)");
    }
    if let Some(tx) = ready {
        let _ = tx.send(Ready { proxy: proxy_addr, ui: ui_addr, state: state.clone() });
    }

    let state_for_exit = state.clone();
    let ui = axum::serve(ui_listener, api::router(state.clone()));
    tokio::select! {
        r = proxy::run(state, proxy_listener) => r,
        r = ui => r.map_err(Into::into),
        _ = tokio::signal::ctrl_c() => shutdown(&state_for_exit),
    }
}

/// Save the project (if any) and exit. Used by Ctrl-C, Quit in the desktop
/// app's menu, and Quit in the UI.
pub(crate) fn shutdown(state: &state::AppState) -> ! {
    if let Some(p) = state.project_path() {
        if let Err(e) = state.save_project(&p) {
            eprintln!("could not save project: {e:#}");
        }
    }
    app::forget(&state.data_dir);
    std::process::exit(0)
}

fn load_config(state: &state::AppState, file: &std::path::Path) -> Result<()> {
    let data = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let s: state::Settings = serde_json::from_slice(&data).with_context(|| format!("{} is not a settings file", file.display()))?;
    state.set_settings(s).map_err(|e| anyhow::anyhow!(e))?;
    println!("  settings loaded from {}", file.display());
    Ok(())
}

/// `strobes-proxy scan <url>…`: crawl and audit without the UI, write a
/// report, and exit non-zero when --fail-on matches.
async fn headless_scan(ca: ca::CertAuthority, args: &Args, sc: ScanArgs) -> Result<()> {
    let state = state::AppState::new(ca, args.insecure, tls_connector(args.insecure), "127.0.0.1:0".parse()?, "127.0.0.1:0".parse()?, args.data_dir.clone());
    if let Some(cf) = &args.config_file {
        load_config(&state, cf)?;
    }
    oob::restart(state.clone()).await;
    let spec: audit::ScanSpec = serde_json::from_value(serde_json::json!({
        "kind": "crawl", "urls": sc.urls, "max_pages": sc.max_pages, "max_depth": sc.max_depth,
        "audit": true, "time_based": sc.time_based, "headers": sc.headers,
    }))?;
    let id = audit::start(state.clone(), spec).map_err(|e| anyhow::anyhow!(e))?;
    eprintln!("Scanning {} …", sc.urls.join(", "));
    let task = state.scans.lock().unwrap().get(&id).cloned().context("scan vanished")?;
    let mut last = String::new();
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let s = task.summary();
        let line = format!("  {} · {} requests · {}/{} items audited · {} issues", s["phase"].as_str().unwrap_or(""), s["requests"], s["items_done"], s["items_total"], s["issues"]);
        if line != last {
            eprintln!("{line}");
            last = line;
        }
        if task.status() == "finished" || task.status() == "stopped" {
            break;
        }
    }
    let ids = task.issue_ids.lock().unwrap().clone();
    // Passive findings from the scan's traffic count too.
    let issues = state.issues_by_ids(&[]);
    std::fs::write(&sc.report, api::build_report(&state, &[], "Strobes Proxy scan report", "extract")).with_context(|| format!("writing {}", sc.report.display()))?;
    if let Some(j) = &sc.json {
        std::fs::write(j, serde_json::to_vec_pretty(&issues.iter().map(|i| i.summary()).collect::<Vec<_>>())?)?;
    }
    let rank = |s: &str| match s { "High" => 3, "Medium" => 2, "Low" => 1, _ => 0 };
    let count = |s: &str| issues.iter().filter(|i| i.severity == s).count();
    println!("Scan finished: {} requests, {} issues ({} from active checks): {} high, {} medium, {} low, {} information",
        task.requests.load(std::sync::atomic::Ordering::Relaxed), issues.len(), ids.len(), count("High"), count("Medium"), count("Low"), count("Information"));
    for i in issues.iter().filter(|i| rank(&i.severity) >= 1) {
        println!("  [{}] {} — {}", i.severity, i.name, i.url);
    }
    println!("Report: {}", sc.report.display());
    if let Some(f) = sc.fail_on {
        let min = match f.as_str() { "high" => 3, "medium" => 2, "low" => 1, _ => 0 };
        if issues.iter().any(|i| rank(&i.severity) >= min) {
            std::process::exit(2);
        }
    }
    Ok(())
}

/// Save the project every few seconds while it has unsaved changes.
async fn autosave(state: Arc<state::AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tick.tick().await;
        let Some(path) = state.project_path() else { continue };
        if !state.dirty.swap(false, std::sync::atomic::Ordering::Relaxed) {
            continue;
        }
        let st = state.clone();
        let result = tokio::task::spawn_blocking(move || st.save_project(&path)).await;
        if let Ok(Err(e)) = result {
            state.log("error", "Project", format!("Auto-save failed: {e:#}"));
        }
    }
}
