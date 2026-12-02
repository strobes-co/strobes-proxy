//! WebSocket Replay: open a WebSocket connection to a target (reusing a
//! recorded handshake's headers), send messages by hand and record every
//! message in both directions.

use std::{
    collections::BTreeMap,
    sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex},
};

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use bytes::Bytes;
use http_body_util::Empty;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

use crate::{
    proxy::encode_frame,
    state::{now_ms, AppState, ReqMsg, RespMsg},
};

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

pub struct Session {
    pub id: u64,
    pub url: String,
    pub flow_id: u64,
    tx: mpsc::UnboundedSender<(u8, Vec<u8>)>,
    pub open: AtomicBool,
    pub messages: Mutex<Vec<Value>>,
}

impl Session {
    pub fn summary(&self) -> Value {
        json!({"id": self.id, "url": self.url, "flow_id": self.flow_id, "open": self.open.load(Ordering::Relaxed), "messages": self.messages.lock().unwrap().len()})
    }
}

#[derive(Default)]
pub struct Sessions(pub Mutex<BTreeMap<u64, Arc<Session>>>);

fn push(state: &AppState, s: &Session, to_server: bool, op: u8, data: &[u8]) {
    let msg = match std::str::from_utf8(data) {
        Ok(t) => json!({"ts": now_ms(), "to_server": to_server, "opcode": op, "text": t}),
        Err(_) => json!({"ts": now_ms(), "to_server": to_server, "opcode": op, "b64": base64::engine::general_purpose::STANDARD.encode(data)}),
    };
    s.messages.lock().unwrap().push(msg.clone());
    state.add_ws(s.flow_id, &s.url, to_server, op, data.to_vec(), false);
    state.emit_volatile(json!({"type": "wsr", "session": s.id, "message": msg}));
}

/// Connect to `url` (ws/wss/http/https) with extra handshake headers.
pub async fn connect(state: Arc<AppState>, url: &str, headers: Vec<(String, String)>) -> Result<Arc<Session>> {
    let mut u = reqwest::Url::parse(url)?;
    match u.scheme() {
        "ws" => { let _ = u.set_scheme("http"); }
        "wss" => { let _ = u.set_scheme("https"); }
        "http" | "https" => {}
        s => bail!("unsupported scheme {s}"),
    }
    let host = u.host_str().ok_or_else(|| anyhow!("URL has no host"))?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = u.port_or_known_default().unwrap_or(80);
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let io: Box<dyn Io> = if u.scheme() == "https" {
        Box::new(state.tls_connector.connect(ServerName::try_from(host.clone())?, tcp).await?)
    } else {
        Box::new(tcp)
    };
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new().handshake::<_, Empty<Bytes>>(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let mut key = [0u8; 16];
    {
        use ring::rand::SecureRandom;
        let _ = ring::rand::SystemRandom::new().fill(&mut key);
    }
    let authority = match u.port() { Some(p) => format!("{host}:{p}"), None => host.clone() };
    let mut pq = u.path().to_string();
    if let Some(q) = u.query() {
        pq.push('?');
        pq.push_str(q);
    }
    let mut b = Request::builder().method("GET").uri(&pq)
        .header("Host", &authority)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", base64::engine::general_purpose::STANDARD.encode(key));
    let skip = ["host", "connection", "upgrade", "sec-websocket-version", "sec-websocket-key", "sec-websocket-extensions", "content-length"];
    for (k, v) in &headers {
        if !skip.contains(&k.to_ascii_lowercase().as_str()) {
            b = b.header(k.as_str(), v.as_str());
        }
    }
    let req = b.body(Empty::<Bytes>::new())?;
    let recorded = ReqMsg {
        method: "GET".into(),
        url: u.to_string(),
        headers: req.headers().iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect(),
        body: Bytes::new(),
    };
    let flow_id = state.new_flow(recorded, "replay");
    let mut resp = sender.send_request(req).await?;
    let status = resp.status();
    let rhead: Vec<(String, String)> = resp.headers().iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    state.update_flow(flow_id, |f| {
        f.resp = Some(RespMsg { status: status.as_u16(), headers: rhead.clone(), body: Bytes::new() });
        f.state = "done".into();
    });
    if status != StatusCode::SWITCHING_PROTOCOLS {
        bail!("the server answered {status} instead of switching protocols");
    }
    let upgraded = hyper::upgrade::on(&mut resp).await?;
    let (mut rd, mut wr) = tokio::io::split(TokioIo::new(upgraded));
    let (tx, mut rx) = mpsc::unbounded_channel::<(u8, Vec<u8>)>();
    let id = state.next_misc.fetch_add(1, Ordering::Relaxed);
    let session = Arc::new(Session { id, url: url.to_string(), flow_id, tx, open: AtomicBool::new(true), messages: Mutex::new(Vec::new()) });
    state.ws_sessions.0.lock().unwrap().insert(id, session.clone());

    // Writer: client frames are masked.
    let (st, sw) = (state.clone(), session.clone());
    tokio::spawn(async move {
        while let Some((op, data)) = rx.recv().await {
            if wr.write_all(&encode_frame(op, &data, true)).await.is_err() {
                break;
            }
            if op != 9 && op != 10 {
                push(&st, &sw, true, op, &data);
            }
            if op == 8 {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    // Reader: reassemble server messages; answer pings.
    let (st, sr) = (state.clone(), session.clone());
    tokio::spawn(async move {
        let mut parser = crate::proxy::WsParser::default();
        let mut buf = vec![0u8; 16384];
        loop {
            let n = match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            for (op, data, _) in parser.feed(&buf[..n]) {
                push(&st, &sr, false, op, &data);
                if op == 8 {
                    let _ = sr.tx.send((8, Vec::new()));
                }
            }
        }
        sr.open.store(false, Ordering::Relaxed);
        st.emit_volatile(json!({"type": "wsr_closed", "session": sr.id}));
    });
    state.emit_volatile(json!({"type": "wsr_open", "session": session.summary()}));
    Ok(session)
}

pub fn send(s: &Session, text: Option<String>, b64: Option<String>) -> Result<()> {
    if !s.open.load(Ordering::Relaxed) {
        bail!("the connection is closed");
    }
    let (op, data) = match (text, b64) {
        (_, Some(b)) => (2, base64::engine::general_purpose::STANDARD.decode(b)?),
        (Some(t), None) => (1, t.into_bytes()),
        _ => bail!("nothing to send"),
    };
    s.tx.send((op, data)).map_err(|_| anyhow!("the connection is closed"))
}

pub fn close(s: &Session) {
    let _ = s.tx.send((8, vec![0x03, 0xe8]));
}
