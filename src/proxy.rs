//! The proxy engine: accepts plain HTTP, CONNECT tunnels and (invisible mode)
//! direct TLS, terminates TLS with certificates minted by our CA, applies
//! match-and-replace rules, and passes every exchange through the
//! interception queue before forwarding it upstream.

use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Instant,
};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    body::Incoming,
    header::{self, HeaderMap, HeaderName, HeaderValue},
    service::service_fn,
    upgrade::Upgraded,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use regex::Regex;
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::LazyConfigAcceptor;

use crate::state::{header, AppState, Decision, Message, ReqMsg, RespMsg};

pub const MAGIC_HOST: &str = "strobes.proxy";

type Resp = Response<Full<Bytes>>;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type BoxIo = Box<dyn Io>;

/// A stream with some already-read bytes put back in front of it.
struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn run(state: Arc<AppState>, listener: TcpListener) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let state = state.clone();
        tokio::spawn(async move {
            // Invisible proxying: a client that isn't proxy-aware may open TLS
            // straight to the listener; the SNI then names the target.
            let mut first = [0u8; 1];
            match stream.peek(&mut first).await {
                Ok(1) if first[0] == 0x16 => tls_serve(state, Box::new(stream), None).await,
                Ok(_) => serve_http(state, Box::new(stream), "http", None).await,
                Err(_) => {}
            }
        });
    }
}

tokio::task_local! {
    /// Becomes true when the client connection being served reaches end of
    /// input, so held (intercepted) messages for it can be released.
    pub static CLIENT_GONE: tokio::sync::watch::Receiver<bool>;
}

/// Reports end of input on the wrapped stream. While a request is in flight
/// the EOF is held back from hyper (which would otherwise abort the exchange),
/// so clients that half-close after sending still get their response; it is
/// delivered on the next read once the response has gone out.
struct EofWatch {
    inner: BoxIo,
    tx: tokio::sync::watch::Sender<bool>,
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
    eof: bool,
}

impl AsyncRead for EofWatch {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.eof {
            // Hold the EOF back until the in-flight exchange has finished; the
            // service future completing wakes this task again.
            return if self.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 { Poll::Pending } else { Poll::Ready(Ok(())) };
        }
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() == before && buf.remaining() > 0 {
            self.tx.send_replace(true);
            self.eof = true;
            if self.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                // The service future finishing wakes the connection again.
                return Poll::Pending;
            }
        }
        r
    }
}

impl AsyncWrite for EofWatch {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serve HTTP/1.1 on `io`. `authority` is the CONNECT target when the stream
/// is the inside of a tunnel.
fn serve_http(
    state: Arc<AppState>,
    io: BoxIo,
    scheme: &'static str,
    authority: Option<String>,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = in_flight.clone();
        let svc = service_fn(move |req| {
            let (state, authority, counter) = (state.clone(), authority.clone(), counter.clone());
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                let r = handle(state, req, scheme, authority).await;
                counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                r
            }
        });
        let (tx, rx) = tokio::sync::watch::channel(false);
        let io = EofWatch { inner: io, tx, in_flight, eof: false };
        let conn = hyper::server::conn::http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .serve_connection(TokioIo::new(io), svc)
            .with_upgrades();
        let _ = CLIENT_GONE.scope(rx, conn).await;
    })
}

/// Serve HTTP/2 (negotiated via ALPN) on a decrypted TLS stream.
fn serve_h2(state: Arc<AppState>, io: BoxIo, authority: Option<String>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let svc = service_fn(move |req| handle(state.clone(), req, "https", authority.clone()));
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(TokioIo::new(io), svc)
            .await;
    })
}

async fn handle(
    state: Arc<AppState>,
    req: Request<Incoming>,
    scheme: &'static str,
    authority: Option<String>,
) -> Result<Resp, Infallible> {
    if req.method() == Method::CONNECT {
        let Some(target) = req.uri().authority().map(|a| a.to_string()) else {
            return Ok(text(StatusCode::BAD_REQUEST, "CONNECT requires host:port"));
        };
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                tunnel(state, TokioIo::new(upgraded), target).await;
            }
        });
        return Ok(Response::new(Full::default()));
    }

    let url = if req.uri().scheme().is_some() {
        req.uri().to_string()
    } else {
        let host_header = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        // Inside a tunnel the CONNECT target wins; in invisible mode the Host
        // header names the target.
        let Some(auth) = authority.or(host_header) else {
            return Ok(landing(&state));
        };
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        format!("{scheme}://{}{pq}", strip_default_port(scheme, &auth))
    };

    let Ok(parsed) = reqwest::Url::parse(&url) else {
        return Ok(text(StatusCode::BAD_REQUEST, &format!("Invalid URL: {url}")));
    };
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();

    // Requests addressed to the proxy itself (or the magic host) get the
    // certificate download page instead of being forwarded in a loop.
    let to_self = parsed.port_or_known_default() == Some(state.proxy_addr.port())
        && matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]" | "0.0.0.0");
    if host == MAGIC_HOST && parsed.path() == "/dom-report" && req.method() == Method::POST {
        if let Ok(b) = req.into_body().collect().await {
            crate::dom::report(&state, &b.to_bytes());
        }
        let mut r = Response::new(Full::default());
        *r.status_mut() = StatusCode::NO_CONTENT;
        return Ok(r);
    }
    if host == MAGIC_HOST || to_self {
        return Ok(match parsed.path() {
            "/ca.pem" => download(
                state.ca.ca_pem.clone().into_bytes(),
                "application/x-pem-file",
                "strobes-proxy-ca.pem",
            ),
            "/ca.cer" => download(state.ca.ca_der(), "application/pkix-cert", "strobes-proxy-ca.cer"),
            p if p.starts_with("/poc/") => match state.pocs.lock().unwrap().get(&p[5..]).cloned() {
                Some(html) => {
                    let mut r = Response::new(Full::new(Bytes::from(html)));
                    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
                    r
                }
                None => text(StatusCode::NOT_FOUND, "This proof of concept has expired."),
            },
            _ => landing(&state),
        });
    }

    if req.headers().contains_key(header::UPGRADE) {
        return Ok(proxy_upgrade(state, req, url).await);
    }
    Ok(proxy_request(state, req, url).await)
}

/// Inside of a CONNECT tunnel: pass through, or sniff TLS vs. plaintext and
/// serve accordingly.
async fn tunnel(state: Arc<AppState>, io: TokioIo<Upgraded>, target: String) {
    let connect_host = target
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(&target)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();

    if state.compiled().is_passthrough(&connect_host) {
        passthrough(state, io, target).await;
        return;
    }

    let mut io = io;
    let mut first = [0u8; 1];
    match io.read(&mut first).await {
        Ok(1) => {}
        _ => return,
    }
    let io = Prefixed { prefix: first.to_vec(), pos: 0, inner: io };

    if first[0] != 0x16 {
        // Not a TLS handshake: treat as plaintext HTTP through the tunnel.
        serve_http(state, Box::new(io), "http", Some(target)).await;
        return;
    }
    tls_serve(state, Box::new(io), Some(target)).await;
}

/// Tunnel bytes to the target untouched (TLS pass-through).
async fn passthrough(state: Arc<AppState>, io: TokioIo<Upgraded>, target: String) {
    match TcpStream::connect(&target).await {
        Ok(mut upstream) => {
            let mut io = io;
            let _ = tokio::io::copy_bidirectional(&mut io, &mut upstream).await;
        }
        Err(e) => state.log("error", "Proxy", format!("Pass-through connection to {target} failed: {e}")),
    }
}

/// Terminate TLS from the client with a certificate for the SNI name (or the
/// CONNECT host) and serve HTTPS on the decrypted stream.
async fn tls_serve(state: Arc<AppState>, io: BoxIo, target: Option<String>) {
    let start = match LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io).await {
        Ok(s) => s,
        Err(_) => return,
    };
    let sni = start.client_hello().server_name().map(str::to_string);
    let connect_host = target.as_ref().map(|t| {
        t.rsplit_once(':').map(|(h, _)| h).unwrap_or(t).trim_start_matches('[').trim_end_matches(']').to_string()
    });
    let Some(cert_host) = sni.or(connect_host) else {
        state.log("error", "Proxy", "TLS client sent no SNI on the invisible listener; cannot pick a certificate");
        return;
    };
    let config = match state.ca.server_config(&cert_host, state.settings().client_h2) {
        Ok(c) => c,
        Err(e) => {
            state.log("error", "Proxy", format!("Certificate generation failed for {cert_host}: {e:#}"));
            return;
        }
    };
    match start.into_stream(config).await {
        Ok(tls) => {
            if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                serve_h2(state, Box::new(tls), target).await
            } else {
                serve_http(state, Box::new(tls), "https", target).await
            }
        }
        Err(e) => {
            // Usually the client rejecting our certificate because the CA is not trusted.
            state.log(
                "error",
                "Proxy",
                format!("The client failed to negotiate TLS with {cert_host}: {e}. Is the CA certificate trusted?"),
            );
            if state.settings().auto_passthrough {
                state.add_passthrough(&cert_host);
                state.log("info", "Proxy", format!("Added {cert_host} to the TLS pass-through list"));
            }
        }
    }
}

fn strip_default_port(scheme: &str, authority: &str) -> String {
    let default = if scheme == "https" { ":443" } else { ":80" };
    authority.strip_suffix(default).unwrap_or(authority).to_string()
}

fn headers_to_vec(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (title_case(k.as_str()), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect()
}

/// `user-agent` -> `User-Agent`. Header names arrive lower-cased from the HTTP
/// parser; this is the conventional spelling shown in the UI and sent on.
fn title_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for c in name.chars() {
        out.push(if upper { c.to_ascii_uppercase() } else { c });
        upper = c == '-';
    }
    out
}

/// Headers that describe a single connection and must not be forwarded, plus
/// framing headers we always recompute from the (possibly edited) body.
fn is_hop_header(name: &str) -> bool {
    const HOP: [&str; 9] = [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
    ];
    HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

fn text(status: StatusCode, body: &str) -> Resp {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    resp
}

fn download(body: Vec<u8>, content_type: &'static str, filename: &str) -> Resp {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

fn landing(state: &AppState) -> Resp {
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Strobes Proxy</title>
<style>
:root {{ --bg:#f6f7f9; --card:#fff; --text:#1c2026; --dim:#5d6470; --line:#e2e5ea; --accent:#e8603c; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#1b1d21; --card:#24272c; --text:#e6e8eb; --dim:#9aa1ab; --line:#353a41; }} }}
* {{ box-sizing:border-box }} body {{ margin:0; background:var(--bg); color:var(--text); font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif; }}
main {{ max-width:620px; margin:12vh auto 40px; padding:0 20px; animation:in .35s cubic-bezier(.2,.7,.2,1); }}
@keyframes in {{ from {{ opacity:0; transform:translateY(8px) }} to {{ opacity:1; transform:none }} }}
@media (prefers-reduced-motion: reduce) {{ main {{ animation:none }} }}
.brand {{ font-weight:700; font-size:22px; letter-spacing:-.2px }} .brand b {{ color:var(--accent) }}
.ok {{ display:inline-flex; align-items:center; gap:8px; margin:14px 0 22px; padding:5px 12px; border-radius:999px; background:color-mix(in srgb,#2e9e5b 14%,transparent); color:#2e9e5b; font-weight:600; font-size:13px }}
.ok i {{ width:8px; height:8px; border-radius:50%; background:#2e9e5b }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:14px }}
.card h2 {{ margin:0 0 6px; font-size:15px }} .card p {{ margin:0 0 12px; color:var(--dim) }}
a.btn {{ display:inline-block; padding:7px 14px; border-radius:6px; border:1px solid var(--line); color:var(--text); text-decoration:none; margin:0 6px 4px 0; transition:background .12s, border-color .12s }}
a.btn:hover {{ border-color:var(--accent) }} a.btn.primary {{ background:var(--accent); border-color:var(--accent); color:#fff; font-weight:600 }}
</style>
<main>
<div class="brand"><b>Strobes</b> Proxy</div>
<div class="ok"><i></i>This browser is using the proxy</div>
<div class="card"><h2>Interception UI</h2><p>History, Intercept, Replay and the other tools.</p><a class="btn primary" href="http://{ui}/">Open http://{ui}/</a></div>
<div class="card"><h2>CA certificate</h2><p>Install it to intercept HTTPS in other browsers and devices. Not needed in a browser opened from the proxy UI.</p><a class="btn" href="/ca.pem">Download CA (PEM)</a><a class="btn" href="/ca.cer">Download CA (DER / .cer)</a></div>
</main></html>"#,
        ui = state.ui_addr
    );
    let mut resp = Response::new(Full::new(Bytes::from(html)));
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    resp
}

fn build_response(msg: &RespMsg, head: bool) -> Resp {
    let mut resp = Response::new(Full::new(if head { Bytes::new() } else { msg.body.clone() }));
    *resp.status_mut() = StatusCode::from_u16(msg.status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (k, v) in &msg.headers {
        if is_hop_header(k) {
            continue;
        }
        // Content-Length is recomputed from the body, except for HEAD where
        // it describes the body that was not sent.
        if k.eq_ignore_ascii_case("content-length") && !head {
            continue;
        }
        if let (Ok(name), Ok(value)) =
            (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v))
        {
            resp.headers_mut().append(name, value);
        }
    }
    resp
}

/// Send a request upstream and buffer the whole response. Also returns the
/// IP address the request was sent to.
pub async fn send_upstream(state: &AppState, msg: &ReqMsg) -> Result<(RespMsg, Option<String>)> {
    send_upstream_full(state, msg, false).await.map(|s| (s.resp, s.ip))
}

pub struct Sent {
    pub resp: RespMsg,
    pub ip: Option<String>,
    pub version: String,
}

/// Send upstream; `force_h1` disables HTTP/2 for this request.
pub async fn send_upstream_full(state: &AppState, msg: &ReqMsg, force_h1: bool) -> Result<Sent> {
    let method = reqwest::Method::from_bytes(msg.method.as_bytes())
        .map_err(|_| anyhow!("invalid method {:?}", msg.method))?;
    let url = reqwest::Url::parse(&msg.url).map_err(|e| anyhow!("invalid URL {:?}: {e}", msg.url))?;

    // The client derives Host (HTTP/1.1) or :authority (HTTP/2) from the URL;
    // sending both makes some HTTP/2 servers reject the stream. A Host that
    // differs from the URL (a deliberate edit) is still sent as typed.
    let authority = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or("")),
        None => url.host_str().unwrap_or("").to_string(),
    };
    let mut headers = HeaderMap::new();
    for (k, v) in &msg.headers {
        // Accept-Encoding is replaced by what we can decode, so bodies are
        // always shown (and editable) in plain form.
        if is_hop_header(k)
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("accept-encoding")
            || (k.eq_ignore_ascii_case("host") && v.trim().eq_ignore_ascii_case(&authority))
        {
            continue;
        }
        if let (Ok(name), Ok(value)) =
            (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v))
        {
            headers.append(name, value);
        }
    }

    // Platform authentication for this host (unless the request already
    // carries credentials).
    let compiled = state.compiled();
    let auth = compiled.auth_for(&url).filter(|_| !headers.contains_key(header::AUTHORIZATION)).cloned();
    if let Some(a) = &auth {
        use base64::Engine;
        let value = match a.kind.as_str() {
            "basic" => Some(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", a.username, a.password)))),
            "bearer" => Some(format!("Bearer {}", a.token)),
            _ => None,
        };
        if let Some(v) = value.and_then(|v| HeaderValue::from_str(&v).ok()) {
            headers.insert(header::AUTHORIZATION, v);
        }
    }
    let client = state.client_for(force_h1);
    let bodyless = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
    let build = |headers: HeaderMap| {
        let mut rb = client.request(method.clone(), url.clone()).headers(headers);
        if !msg.body.is_empty() || !bodyless {
            rb = rb.body(msg.body.clone());
        }
        rb
    };
    let mut resp = build(headers.clone()).send().await?;
    // Digest authentication answers the server's challenge.
    if let (Some(a), 401) = (&auth, resp.status().as_u16()) {
        if a.kind == "digest" {
            let challenge = resp.headers().get_all(header::WWW_AUTHENTICATE).iter().filter_map(|v| v.to_str().ok()).find(|v| v.to_ascii_lowercase().starts_with("digest ")).map(str::to_string);
            if let Some(ch) = challenge {
                let mut uri = url.path().to_string();
                if let Some(q) = url.query() {
                    uri.push('?');
                    uri.push_str(q);
                }
                if let Some(v) = digest_header(&ch, &a.username, &a.password, method.as_str(), &uri).and_then(|v| HeaderValue::from_str(&v).ok()) {
                    let mut h2 = headers.clone();
                    h2.insert(header::AUTHORIZATION, v);
                    resp = build(h2).send().await?;
                }
            }
        }
    }
    let ip = resp.remote_addr().map(|a| a.ip().to_string());
    let version = match resp.version() {
        reqwest::Version::HTTP_2 => "HTTP/2",
        reqwest::Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
    .to_string();
    let status = resp.status().as_u16();
    let headers = headers_to_vec(resp.headers());
    let body = resp.bytes().await?;
    Ok(Sent { resp: RespMsg { status, headers, body }, ip, version })
}

/// RFC 7616 Digest response for a `WWW-Authenticate: Digest …` challenge.
pub fn digest_header(challenge: &str, user: &str, pass: &str, method: &str, uri: &str) -> Option<String> {
    use md5::Digest as _;
    let params: std::collections::HashMap<String, String> = Regex::new(r#"(\w+)=(?:"([^"]*)"|([^,\s]+))"#)
        .ok()?
        .captures_iter(&challenge[7..])
        .map(|c| (c[1].to_ascii_lowercase(), c.get(2).or(c.get(3)).map(|m| m.as_str().to_string()).unwrap_or_default()))
        .collect();
    let realm = params.get("realm")?;
    let nonce = params.get("nonce")?;
    let alg = params.get("algorithm").map(|a| a.to_ascii_uppercase()).unwrap_or_else(|| "MD5".into());
    let h = |s: &str| -> String {
        if alg.starts_with("SHA-256") {
            ring::digest::digest(&ring::digest::SHA256, s.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect()
        } else {
            md5::Md5::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
        }
    };
    let cnonce = crate::oob::random_token(16);
    let mut ha1 = h(&format!("{user}:{realm}:{pass}"));
    if alg.ends_with("-SESS") {
        ha1 = h(&format!("{ha1}:{nonce}:{cnonce}"));
    }
    let ha2 = h(&format!("{method}:{uri}"));
    let qop = params.get("qop").map(|q| q.split(',').map(str::trim).find(|x| *x == "auth").unwrap_or("auth").to_string());
    let nc = "00000001";
    let response = match &qop {
        Some(q) => h(&format!("{ha1}:{nonce}:{nc}:{cnonce}:{q}:{ha2}")),
        None => h(&format!("{ha1}:{nonce}:{ha2}")),
    };
    let mut out = format!(r#"Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", algorithm={alg}, response="{response}""#);
    if let Some(q) = qop {
        out.push_str(&format!(r#", qop={q}, nc={nc}, cnonce="{cnonce}""#));
    }
    if let Some(o) = params.get("opaque") {
        out.push_str(&format!(r#", opaque="{o}""#));
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Extra listeners
// ---------------------------------------------------------------------------

/// (Re)start the extra listeners from the settings.
pub async fn sync_listeners(state: Arc<AppState>) {
    for t in state.listener_tasks.lock().unwrap().drain(..) {
        t.abort();
    }
    let mut status = Vec::new();
    for l in state.settings().extra_listeners.into_iter().filter(|l| l.enabled && !l.addr.trim().is_empty()) {
        match TcpListener::bind(l.addr.trim()).await {
            Ok(listener) => {
                let st = state.clone();
                let redirect = (!l.redirect.trim().is_empty()).then(|| l.redirect.trim().to_string());
                let tls_up = l.redirect_tls;
                status.push(serde_json::json!({"addr": l.addr, "running": true}));
                state.listener_tasks.lock().unwrap().push(tokio::spawn(async move {
                    loop {
                        let Ok((stream, _)) = listener.accept().await else { continue };
                        let _ = stream.set_nodelay(true);
                        let (st, redirect) = (st.clone(), redirect.clone());
                        tokio::spawn(async move {
                            let mut first = [0u8; 1];
                            match stream.peek(&mut first).await {
                                Ok(1) if first[0] == 0x16 => tls_serve(st, Box::new(stream), redirect).await,
                                Ok(_) => serve_http(st, Box::new(stream), if redirect.is_some() && tls_up { "https" } else { "http" }, redirect).await,
                                Err(_) => {}
                            }
                        });
                    }
                }));
                state.log("info", "Proxy", format!("Extra listener on {}{}", l.addr, if l.redirect.trim().is_empty() { String::new() } else { format!(", redirecting to {}", l.redirect.trim()) }));
            }
            Err(e) => {
                status.push(serde_json::json!({"addr": l.addr, "running": false, "error": e.to_string()}));
                state.log("error", "Proxy", format!("Could not start listener {}: {e}", l.addr));
            }
        }
    }
    *state.listener_status.lock().unwrap() = status;
}

/// Record links found in an HTML response for the site map.
fn discover_links(state: &AppState, url: &str, resp: &RespMsg) {
    state.add_discovered(extract_links(url, resp));
}

/// Absolute http(s) links found in an HTML response (href, src, action).
pub fn extract_links(url: &str, resp: &RespMsg) -> Vec<String> {
    if !header(&resp.headers, "content-type").is_some_and(|c| c.contains("html")) {
        return Vec::new();
    }
    let Ok(base) = reqwest::Url::parse(url) else { return Vec::new() };
    static LINK: OnceLock<Regex> = OnceLock::new();
    let re = LINK.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:href|src|action)\s*=\s*["']([^"'<>\s]+)["']"#).unwrap()
    });
    let body = String::from_utf8_lossy(&resp.body[..resp.body.len().min(2 << 20)]);
    let mut urls = Vec::new();
    for c in re.captures_iter(&body) {
        let raw = &c[1];
        let lower = raw.to_ascii_lowercase();
        if ["javascript:", "data:", "mailto:", "tel:", "#"].iter().any(|p| lower.starts_with(p)) {
            continue;
        }
        if let Ok(mut u) = base.join(raw) {
            if matches!(u.scheme(), "http" | "https") {
                u.set_fragment(None);
                urls.push(u.to_string());
            }
        }
    }
    urls
}

/// Marks a flow as failed if its handler is cancelled before finishing, which
/// happens when the client disconnects mid-exchange (e.g. while held).
struct FlowGuard<'a> {
    state: &'a AppState,
    id: u64,
}

impl Drop for FlowGuard<'_> {
    fn drop(&mut self) {
        self.state.abandon_flow(self.id);
    }
}

async fn proxy_request(state: Arc<AppState>, req: Request<Incoming>, url: String) -> Resp {
    let (parts, body) = req.into_parts();
    let body = match body.collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => return text(StatusCode::BAD_REQUEST, &format!("Failed to read request body: {e}")),
    };
    // The rest runs as its own task: if the client goes away (a cancelled
    // navigation, a closed tab) while the request is held or in flight, the
    // exchange still completes — a held message stays in the Intercept queue
    // and its response is recorded — instead of vanishing.
    match tokio::spawn(exchange(state, parts, body, url)).await {
        Ok(r) => r,
        Err(e) => text(StatusCode::INTERNAL_SERVER_ERROR, &format!("Strobes Proxy internal error: {e}")),
    }
}

async fn exchange(state: Arc<AppState>, parts: hyper::http::request::Parts, body: Bytes, url: String) -> Resp {
    let mut headers = headers_to_vec(&parts.headers);
    if parts.version == hyper::Version::HTTP_2 && header(&headers, "host").is_none() {
        // HTTP/2 carries the host in :authority; show it as a Host header.
        if let Some(a) = parts.uri.authority() {
            headers.insert(0, ("Host".into(), a.to_string()));
        }
    }
    let original = ReqMsg {
        method: parts.method.to_string(),
        url,
        headers,
        body,
    };
    let head = original.method.eq_ignore_ascii_case("HEAD");
    let mut msg = state.compiled().rewrite_request(&original).unwrap_or_else(|| original.clone());
    crate::sessions::apply(&state, "proxy", &mut msg).await;

    if !state.should_record(&original.url) {
        // Out of scope with "don't record" on: forward silently.
        return match send_upstream(&state, &msg).await {
            Ok((resp, _)) => build_response(&state.modify_response(&resp), head),
            Err(e) => text(StatusCode::BAD_GATEWAY, &format!("Strobes Proxy upstream error: {e:#}")),
        };
    }

    let flow_id = state.new_flow(msg.clone(), "proxy");
    let _guard = FlowGuard { state: &state, id: flow_id };
    if msg != original {
        state.update_flow(flow_id, |f| {
            f.orig_req = Some(original.clone());
            f.edited_req = true;
        });
    }
    let started = Instant::now();
    let mut hold_response = false;

    if state.should_intercept_request(&msg.url) {
        state.update_flow(flow_id, |f| f.state = "held-request".into());
        let context = format!("{} {}", msg.method, msg.url);
        match state.hold(flow_id, Message::Request(msg.clone()), context).await {
            Decision::Forward(Message::Request(edited), also_response) => {
                hold_response = also_response;
                let changed = edited != msg;
                if changed {
                    let before = msg.clone();
                    msg = edited;
                    let stored = msg.clone();
                    state.update_flow(flow_id, |f| {
                        if f.orig_req.is_none() {
                            f.orig_req = Some(before);
                        }
                        f.req = stored;
                        f.edited_req = true;
                    });
                }
                state.update_flow(flow_id, |f| f.state = "pending".into());
            }
            _ => {
                state.update_flow(flow_id, |f| f.state = "dropped".into());
                return text(StatusCode::BAD_GATEWAY, "Request dropped by Strobes Proxy");
            }
        }
    }

    let (upstream, ip, version) = match send_upstream_full(&state, &msg, false).await {
        Ok(s) => (s.resp, s.ip, s.version),
        Err(e) => {
            let err = format!("{e:#}");
            let elapsed = started.elapsed().as_millis() as u64;
            state.update_flow(flow_id, |f| {
                f.state = "error".into();
                f.error = Some(err.clone());
                f.duration_ms = Some(elapsed);
            });
            return text(StatusCode::BAD_GATEWAY, &format!("Strobes Proxy upstream error: {err}"));
        }
    };
    let elapsed = started.elapsed().as_millis() as u64;
    discover_links(&state, &msg.url, &upstream);
    let mut resp = state.modify_response(&upstream);

    if hold_response || state.should_intercept_response(&msg.url) {
        let current = resp.clone();
        let ip2 = ip.clone();
        state.update_flow(flow_id, |f| {
            f.resp = Some(current);
            f.ip = ip2;
            f.duration_ms = Some(elapsed);
            f.state = "held-response".into();
        });
        let context = format!("{} {}", msg.method, msg.url);
        match state.hold(flow_id, Message::Response(resp.clone()), context).await {
            Decision::Forward(Message::Response(edited), _) => resp = edited,
            _ => {
                state.update_flow(flow_id, |f| f.state = "dropped".into());
                return text(StatusCode::BAD_GATEWAY, "Response dropped by Strobes Proxy");
            }
        }
    }

    let stored = resp.clone();
    let changed = resp != upstream;
    if state.settings().jar_from_proxy {
        state.jar_update(&msg.url, &upstream);
    }
    state.passive_scan(flow_id, msg.clone(), upstream.clone());
    if state.settings().live_audit && state.compiled().in_scope(&msg.url) && (msg.url.contains('?') || !msg.body.is_empty()) {
        crate::audit::live_submit(&state, msg.clone());
    }
    state.update_flow(flow_id, |f| {
        f.resp = Some(stored);
        if changed {
            f.orig_resp = Some(upstream);
            f.edited_resp = true;
        }
        f.ip = ip;
        f.version = version;
        f.duration_ms = Some(elapsed);
        f.state = "done".into();
    });
    // DOM testing hooks go only to the browser; the history keeps the page as served.
    let s = state.settings();
    if s.dom_inject && (!s.dom_scope_only || state.compiled().in_scope(&msg.url)) {
        if let Some(injected) = crate::dom::inject(&state, &resp) {
            return build_response(&injected, head);
        }
    }
    build_response(&resp, head)
}

/// Protocol upgrades (WebSocket): the handshake is recorded, then bytes are
/// relayed in both directions; WebSocket messages are logged as they pass.
async fn proxy_upgrade(state: Arc<AppState>, req: Request<Incoming>, url: String) -> Resp {
    let msg = ReqMsg {
        method: req.method().to_string(),
        url: url.clone(),
        headers: headers_to_vec(req.headers()),
        body: Bytes::new(),
    };
    let flow_id = state.new_flow(msg, "websocket");
    let started = Instant::now();
    match upgrade_inner(state.clone(), req, &url, flow_id).await {
        Ok((resp, recorded)) => {
            let elapsed = started.elapsed().as_millis() as u64;
            state.update_flow(flow_id, |f| {
                f.resp = Some(recorded);
                f.duration_ms = Some(elapsed);
                f.state = "done".into();
            });
            resp
        }
        Err(e) => {
            let err = format!("{e:#}");
            state.update_flow(flow_id, |f| {
                f.state = "error".into();
                f.error = Some(err.clone());
            });
            text(StatusCode::BAD_GATEWAY, &format!("Strobes Proxy upstream error: {err}"))
        }
    }
}

async fn upgrade_inner(
    state: Arc<AppState>,
    mut req: Request<Incoming>,
    url: &str,
    flow_id: u64,
) -> Result<(Resp, RespMsg)> {
    let parsed = reqwest::Url::parse(url)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let io: BoxIo = if matches!(parsed.scheme(), "https" | "wss") {
        let name = ServerName::try_from(host.clone())?;
        Box::new(state.tls_connector.connect(name, tcp).await?)
    } else {
        Box::new(tcp)
    };

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .handshake::<_, Incoming>(TokioIo::new(io))
        .await?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let is_ws = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let client_upgrade = hyper::upgrade::on(&mut req);
    let (mut parts, body) = req.into_parts();
    let pq = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    parts.uri = pq.parse()?;
    parts.headers.remove("proxy-connection");
    parts.headers.remove(header::PROXY_AUTHORIZATION);
    if is_ws {
        // No permessage-deflate, so frames can be read as they pass.
        parts.headers.remove("sec-websocket-extensions");
    }

    let mut resp = sender.send_request(Request::from_parts(parts, body)).await?;
    let status = resp.status();
    let headers = headers_to_vec(resp.headers());

    if status == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade = hyper::upgrade::on(&mut resp);
        let url = url.to_string();
        tokio::spawn(async move {
            if let Ok((client, upstream)) = tokio::try_join!(client_upgrade, upstream_upgrade) {
                if is_ws {
                    relay_ws(state, flow_id, url, client, upstream).await;
                } else {
                    let _ = tokio::io::copy_bidirectional(
                        &mut TokioIo::new(client),
                        &mut TokioIo::new(upstream),
                    )
                    .await;
                }
            }
        });
        let mut out = Response::new(Full::default());
        *out.status_mut() = status;
        *out.headers_mut() = resp.headers().clone();
        Ok((out, RespMsg { status: status.as_u16(), headers, body: Bytes::new() }))
    } else {
        let body = resp.into_body().collect().await?.to_bytes();
        let recorded = RespMsg { status: status.as_u16(), headers, body };
        Ok((build_response(&recorded, false), recorded))
    }
}

// ---------------------------------------------------------------------------
// WebSocket relay with message logging
// ---------------------------------------------------------------------------

async fn relay_ws(state: Arc<AppState>, flow_id: u64, url: String, client: Upgraded, upstream: Upgraded) {
    let (cr, cw) = tokio::io::split(TokioIo::new(client));
    let (ur, uw) = tokio::io::split(TokioIo::new(upstream));
    tokio::join!(
        pump(state.clone(), flow_id, url.clone(), cr, uw, true),
        pump(state, flow_id, url, ur, cw, false),
    );
}

async fn pump<R, W>(state: Arc<AppState>, flow_id: u64, url: String, mut r: R, mut w: W, to_server: bool)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Frames are parsed before forwarding so whole messages can be held for
    // interception. Unedited messages are forwarded byte-for-byte.
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 16384];
    let (mut msg_op, mut msg_raw, mut msg_data): (u8, Vec<u8>, Vec<u8>) = (1, Vec::new(), Vec::new());
    'outer: loop {
        loop {
            match take_frame(&mut buf) {
                Frame::Incomplete => break,
                Frame::TooBig => {
                    // Not worth buffering: forward the rest untouched.
                    if w.write_all(&buf).await.is_err() {
                        break 'outer;
                    }
                    buf.clear();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    break 'outer;
                }
                Frame::Complete { fin, op, payload, raw } => {
                    if op >= 8 {
                        if op == 8 {
                            state.add_ws(flow_id, &url, to_server, 8, payload, false);
                        }
                        if w.write_all(&raw).await.is_err() {
                            break 'outer;
                        }
                        continue;
                    }
                    if op != 0 {
                        msg_op = op;
                        msg_raw.clear();
                        msg_data.clear();
                    }
                    msg_raw.extend_from_slice(&raw);
                    msg_data.extend_from_slice(&payload);
                    if !fin {
                        continue;
                    }
                    let data = std::mem::take(&mut msg_data);
                    let raw_all = std::mem::take(&mut msg_raw);
                    let record = |d: &[u8], edited: bool| {
                        let trunc = d.len() > WS_MAX_RECORD;
                        state.add_ws_ex(flow_id, &url, to_server, msg_op, d[..d.len().min(WS_MAX_RECORD)].to_vec(), trunc, edited)
                    };
                    let mut out = raw_all;
                    if data.len() <= 4 << 20 && state.should_intercept_ws(&url, to_server) {
                        let held = crate::state::WsFrameMsg { url: url.clone(), to_server, opcode: msg_op, data: Bytes::from(data.clone()) };
                        let context = format!("WS {} {url}", if to_server { "→" } else { "←" });
                        match state.hold(flow_id, Message::Ws(held.clone()), context).await {
                            Decision::Forward(Message::Ws(edited), _) if edited != held => {
                                record(&edited.data, true);
                                out = encode_frame(edited.opcode, &edited.data, to_server);
                            }
                            Decision::Forward(..) => record(&data, false),
                            Decision::Drop => {
                                state.log("info", "Proxy", format!("Dropped a WebSocket message on {url}"));
                                continue;
                            }
                        }
                    } else {
                        record(&data, false);
                    }
                    if w.write_all(&out).await.is_err() {
                        break 'outer;
                    }
                }
            }
        }
        let n = match r.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
    }
    let _ = w.shutdown().await;
}

enum Frame {
    Incomplete,
    TooBig,
    Complete { fin: bool, op: u8, payload: Vec<u8>, raw: Vec<u8> },
}

/// Take one complete frame off the front of `buf` (payload unmasked).
fn take_frame(buf: &mut Vec<u8>) -> Frame {
    let b = &buf[..];
    if b.len() < 2 {
        return Frame::Incomplete;
    }
    let fin = b[0] & 0x80 != 0;
    let op = b[0] & 0x0f;
    let masked = b[1] & 0x80 != 0;
    let mut len = (b[1] & 0x7f) as u64;
    let mut off = 2;
    if len == 126 {
        if b.len() < 4 {
            return Frame::Incomplete;
        }
        len = u16::from_be_bytes([b[2], b[3]]) as u64;
        off = 4;
    } else if len == 127 {
        if b.len() < 10 {
            return Frame::Incomplete;
        }
        len = u64::from_be_bytes(b[2..10].try_into().unwrap());
        off = 10;
    }
    if len > 64 << 20 {
        return Frame::TooBig;
    }
    let mask = if masked {
        if b.len() < off + 4 {
            return Frame::Incomplete;
        }
        let m = [b[off], b[off + 1], b[off + 2], b[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    let len = len as usize;
    if b.len() < off + len {
        return Frame::Incomplete;
    }
    let mut payload = b[off..off + len].to_vec();
    if let Some(m) = mask {
        for (i, x) in payload.iter_mut().enumerate() {
            *x ^= m[i % 4];
        }
    }
    let raw: Vec<u8> = buf.drain(..off + len).collect();
    Frame::Complete { fin, op, payload, raw }
}

/// Encode a single-frame message; frames from a client must be masked.
pub fn encode_frame(op: u8, data: &[u8], mask: bool) -> Vec<u8> {
    let mut out = vec![0x80 | (op & 0x0f)];
    let m = if mask { 0x80 } else { 0 };
    match data.len() {
        n if n < 126 => out.push(m | n as u8),
        n if n <= 0xffff => {
            out.push(m | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(m | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    if mask {
        use ring::rand::SecureRandom;
        let mut key = [0u8; 4];
        let _ = ring::rand::SystemRandom::new().fill(&mut key);
        out.extend_from_slice(&key);
        out.extend(data.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        out.extend_from_slice(data);
    }
    out
}

const WS_MAX_RECORD: usize = 1 << 20;

/// Incremental RFC 6455 frame parser that reassembles fragmented messages.
#[derive(Default)]
pub struct WsParser {
    buf: Vec<u8>,
    msg_op: u8,
    msg: Vec<u8>,
    truncated: bool,
    dead: bool,
}

impl WsParser {
    pub fn feed(&mut self, data: &[u8]) -> Vec<(u8, Vec<u8>, bool)> {
        let mut out = Vec::new();
        if self.dead {
            return out;
        }
        self.buf.extend_from_slice(data);
        loop {
            let b = &self.buf;
            if b.len() < 2 {
                break;
            }
            let fin = b[0] & 0x80 != 0;
            let op = b[0] & 0x0f;
            let masked = b[1] & 0x80 != 0;
            let mut len = (b[1] & 0x7f) as u64;
            let mut off = 2;
            if len == 126 {
                if b.len() < 4 {
                    break;
                }
                len = u16::from_be_bytes([b[2], b[3]]) as u64;
                off = 4;
            } else if len == 127 {
                if b.len() < 10 {
                    break;
                }
                len = u64::from_be_bytes(b[2..10].try_into().unwrap());
                off = 10;
            }
            if len > 64 << 20 {
                // Not worth buffering; stop observing this direction.
                self.dead = true;
                self.buf.clear();
                break;
            }
            let mask = if masked {
                if b.len() < off + 4 {
                    break;
                }
                let m = [b[off], b[off + 1], b[off + 2], b[off + 3]];
                off += 4;
                Some(m)
            } else {
                None
            };
            let len = len as usize;
            if b.len() < off + len {
                break;
            }
            let mut payload = b[off..off + len].to_vec();
            if let Some(m) = mask {
                for (i, x) in payload.iter_mut().enumerate() {
                    *x ^= m[i % 4];
                }
            }
            self.buf.drain(..off + len);
            if op >= 8 {
                if op == 8 {
                    out.push((8, payload, false));
                }
                continue;
            }
            if op != 0 {
                self.msg_op = op;
                self.msg.clear();
                self.truncated = false;
            }
            let room = WS_MAX_RECORD.saturating_sub(self.msg.len());
            if payload.len() > room {
                self.truncated = true;
            }
            self.msg.extend_from_slice(&payload[..payload.len().min(room)]);
            if fin {
                out.push((self.msg_op, std::mem::take(&mut self.msg), self.truncated));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_parser_masked_fragmented() {
        let mut p = WsParser::default();
        // "Hel" (text, not fin, masked) + "lo" (continuation, fin, masked)
        let mask = [1u8, 2, 3, 4];
        let enc = |s: &[u8]| s.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]).collect::<Vec<_>>();
        let mut f1 = vec![0x01, 0x80 | 3];
        f1.extend_from_slice(&mask);
        f1.extend(enc(b"Hel"));
        let mut f2 = vec![0x80, 0x80 | 2];
        f2.extend_from_slice(&mask);
        f2.extend(enc(b"lo"));
        let mut all = f1;
        all.extend(f2);
        // feed one byte at a time
        let mut got = Vec::new();
        for b in all {
            got.extend(p.feed(&[b]));
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, 1);
        assert_eq!(got[0].1, b"Hello");
    }

    #[test]
    fn digest_rfc7616_example() {
        // RFC 2617 section 3.5 example (MD5, qop=auth) with a fixed cnonce is
        // not reproducible here, so check structure and the HA1/HA2 path.
        let ch = r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let h = digest_header(ch, "Mufasa", "Circle Of Life", "GET", "/dir/index.html").unwrap();
        assert!(h.starts_with(r#"Digest username="Mufasa", realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", uri="/dir/index.html", algorithm=MD5, response=""#));
        assert!(h.contains("qop=auth, nc=00000001") && h.contains(r#"opaque="5ccc069c403ebaf9f0171e9517f40e41""#));
    }

    #[test]
    fn ws_parser_extended_length() {
        let mut p = WsParser::default();
        let payload = vec![b'x'; 300];
        let mut f = vec![0x82, 126];
        f.extend_from_slice(&(300u16).to_be_bytes());
        f.extend(&payload);
        let got = p.feed(&f);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, 2);
        assert_eq!(got[0].1.len(), 300);
    }
}
